package worker

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
	"github.com/pablocolson/k8shark/internal/capturescope"
	"github.com/pablocolson/k8shark/internal/config"
	"github.com/pablocolson/k8shark/pkg/api"
)

// sinkWriteTimeout bounds a single hub WriteMessage so a half-open connection
// can't wedge the pump for the OS TCP timeout (minutes) while the buffer
// silently drops all capture.
const sinkWriteTimeout = 10 * time.Second

const (
	sinkDrainTimeout   = 2 * time.Second  // including an in-flight write
	sinkConnectTimeout = sinkDrainTimeout // an already-running handshake must fit the shutdown bound
	sinkCommandLimit   = 4 << 10          // the hub only sends a pause/resume command
	sinkWireLimit      = 4 << 20          // matches workerReadLimit in internal/hub/server.go
)

// sinkStatsInterval is how often the sink self-reports drop counters and
// capture state to the hub (surfaced at /api/workers).
const sinkStatsInterval = 10 * time.Second

// sinkBatchMaxEntries and sinkBatchMaxBytes bound one MsgEntryBatch frame.
//
// The hub->front leg has coalesced entries into batches for a while; this is
// the same trick on the worker->hub leg, which was the last unbatched hop. The
// batch is drained *opportunistically* — pump only ever takes what is already
// sitting in s.ch — so unlike the hub's timer-driven flush it adds exactly zero
// latency: a quiet node still sends one entry per frame the instant it is
// produced, and batching only kicks in once entries are arriving faster than
// they can be written, which is precisely when the per-frame syscall and
// per-frame json.Unmarshal at the hub start to matter.
//
// sinkBatchMaxBytes is a batching target; sinkWireLimit is the hard frame limit.
const (
	sinkBatchMaxEntries = 64
	sinkBatchMaxBytes   = 512 << 10
)

// sink is a reconnecting WebSocket client that ships entries to the hub. Entries
// are buffered on a channel; if the hub is unreachable the buffer drops the
// newest (incoming) entry rather than blocking capture.
type sink struct {
	seq           atomic.Uint64 // shared by all scope epochs for the lifetime of the worker
	entryIDPrefix string
	scope         *workerScope
	hubURL        string
	hubToken      string // bearer token sent on dial ("" = no auth)
	node          string
	log           *slog.Logger
	dialer        *websocket.Dialer // DefaultDialer unless setHubCA installed a custom root pool

	ch      chan *api.Entry
	carry   atomic.Pointer[api.Entry] // one queued entry that did not fit; scope rotation can purge it
	retry   atomic.Pointer[sinkRetry] // one failed frame, ahead of carry and channel
	dropped atomic.Uint64             // entries dropped on a full buffer
	sent    atomic.Uint64             // entries successfully written to the hub

	stopEnqueue atomic.Bool
	shutdownBy  atomic.Pointer[time.Time]

	// capture state, set by worker.Run / captureLoop and self-reported to the
	// hub so a dead capture source is visible cluster-side, not just in logs.
	captureLive atomic.Bool // AF_PACKET source active
	captureTLS  atomic.Bool // eBPF TLS capture active

	// capturePaused is set remotely by the hub (MsgWorkerCommand, see
	// reader()) via POST /api/workers/capture. eBPF stays attached either
	// way — consumeTLS checks this and drops what it reads before doing any
	// reassembly/dissection work. AF_PACKET is different: captureLoop closes
	// the live source on pause and reopens it on resume (see pauseChanged),
	// so the kernel ring genuinely stops filling and its ~48MB mmap is
	// freed — resume costs a fresh socket+mmap+BPF-filter setup instead of
	// being instant, which is the tradeoff for the CPU/RAM actually going
	// down while paused.
	capturePaused atomic.Bool

	// pauseChanged wakes captureLoop the moment capturePaused actually flips,
	// instead of polling it once per packet/tick. Buffered 1 and drained
	// non-blocking on send: only the latest state matters, so a burst of
	// commands collapses to a single wakeup rather than queuing every edge.
	pauseChanged chan struct{}

	// ringPackets/ringDrops mirror the AF_PACKET kernel ring's own cumulative
	// counters (captureLoop probes capture.PacketSource.Stats periodically).
	// Distinct from dropped above, which only counts entries lost after the
	// pipeline already turned them into dissected output — a rising
	// ringDrops means traffic was lost before the worker ever saw it.
	ringPackets atomic.Uint64
	ringDrops   atomic.Uint64

	// flowsEvicted counts generic L4 flows dropped by dissect_l4.go's
	// maxFlows cap (a burst of new connections between flushFlows cycles),
	// set directly by the pipeline via p.sink.flowsEvicted.
	flowsEvicted atomic.Uint64

	// tlsLagDrops counts eBPF TLS streams abandoned because backpressure
	// dropped one of their interior chunks (see ebpf.TLSRecord.Lagged) —
	// closed with a clean truncation instead of misparsing past a hole.
	tlsLagDrops    atomic.Uint64
	tlsBudgetDrops atomic.Uint64

	trim entryTrim // applied to every entry queued (capture profile); set before use

	// queuedBytes includes the channel, carry, and retained retry frame. The
	// latter can temporarily exceed the budget by at most one bounded batch;
	// new entries are rejected until the retained bytes are released. queueBudget bounds
	// it (see budget.go). pendingHighWater/pendingBudgetDrops are the same
	// report for the pipeline's pairing maps, set from there.
	queueBudget        int64
	queuedBytes        atomic.Int64
	queueHighWater     atomic.Uint64
	queueBudgetDrops   atomic.Uint64
	pendingHighWater   atomic.Uint64
	pendingBudgetDrops atomic.Uint64

	// tcpLossEvents counts AF_PACKET TCP stream directions truncated after a
	// lost segment surfaced as tcpreader.DataLost (LossErrors): the
	// connection's pending requests are purged and the direction dropped, so
	// the FIFO request/response pairing can't silently desync across the hole
	// (see pipeline.go lossReader). Set by the pipeline via p.sink.tcpLossEvents.
	tcpLossEvents atomic.Uint64

	tcpAdmissionDrops atomic.Uint64 // rejected opening SYNs; still tracked at L4
}

type sinkRetry struct {
	frame   []byte
	entries []*api.Entry
}

func newSink(hubURL, hubToken, node string, log *slog.Logger) *sink {
	return &sink{
		entryIDPrefix: node + "-" + rand.Text() + "~",
		hubURL:        hubURL,
		hubToken:      hubToken,
		node:          node,
		log:           log,
		dialer:        websocket.DefaultDialer,
		ch:            make(chan *api.Entry, 1024),
		pauseChanged:  make(chan struct{}, 1),
		queueBudget:   config.DefaultQueueBudgetBytes,
	}
}

// nextEntryID uses a per-worker random prefix and a sequence shared by all
// emitters. The suffix contains a tilde to distinguish it from legacy IDs,
// whose final dash-separated component was always base 36.
func (s *sink) nextEntryID() string {
	return s.entryIDPrefix + strconv.FormatUint(s.seq.Add(1), 36)
}

// setHubCA installs a custom CA (PEM file) for verifying a wss:// hub
// certificate — needed when the hub's cert is issued by a private CA
// (cert-manager) rather than one in the system roots. Must be called before
// run.
func (s *sink) setHubCA(path string) error {
	pem, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return fmt.Errorf("no CA certificates found in %s", path)
	}
	d := *websocket.DefaultDialer
	d.TLSClientConfig = &tls.Config{RootCAs: pool}
	s.dialer = &d
	return nil
}

// paused reports whether the hub has told this worker to stop turning
// capture into entries. Checked by route() / consumeTLS on every
// packet/record, so it stays a plain atomic load.
func (s *sink) paused() bool {
	return s.capturePaused.Load()
}

// emit applies the capture profile before queuing a new entry.
func (s *sink) emit(e *api.Entry) {
	s.trim.apply(e)
	s.enqueue(e)
}

// enqueue drops the newest entry if the buffer is full by count or by bytes.
func (s *sink) enqueue(e *api.Entry) {
	if s.stopEnqueue.Load() {
		return
	}
	size := entryBytes(e)
	if c := s.scope; c != nil {
		c.mu.Lock()
		defer c.mu.Unlock()
		if !s.entryInScope(e) {
			return
		}
	}
	var queued int64
	for {
		current := s.queuedBytes.Load()
		if size > s.queueBudget-current {
			s.queueBudgetDrops.Add(1)
			s.countDrop("byte budget")
			return
		}
		queued = current + size
		if s.queuedBytes.CompareAndSwap(current, queued) {
			break
		}
	}
	select {
	case s.ch <- e:
		raiseHighWater(&s.queueHighWater, uint64(queued))
	default:
		s.queuedBytes.Add(-size)
		s.countDrop("queue full")
	}
}

func (s *sink) countDrop(reason string) {
	if n := s.dropped.Add(1); n == 1 || n%1000 == 0 {
		s.log.Warn("hub sink dropping entries", "dropped", n, "reason", reason)
	}
}

// dequeued returns an entry's bytes to the queue budget; call it for every
// entry received from s.ch.
func (s *sink) dequeued(e *api.Entry) {
	if e != nil {
		s.queuedBytes.Add(-entryBytes(e))
	}
}

// run maintains the connection and drains the buffer until ctx is cancelled.
func (s *sink) run(ctx context.Context) {
	for {
		if ctx.Err() != nil || s.shutdownBy.Load() != nil {
			return
		}
		conn, err := s.connect(ctx)
		if err != nil {
			s.log.Debug("hub connect failed, retrying", "url", s.hubURL, "err", err)
			if !sleepCtx(ctx, 2*time.Second) {
				return
			}
			continue
		}
		s.log.Info("connected to hub", "url", s.hubURL)
		s.pump(ctx, conn)
		if ctx.Err() != nil {
			return
		}
		s.log.Debug("hub connection lost, reconnecting")
		if !sleepCtx(ctx, time.Second) {
			return
		}
	}
}

// sleepCtx waits d, returning false if ctx was cancelled first.
func sleepCtx(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}

func (s *sink) connect(ctx context.Context) (*websocket.Conn, error) {
	deadline := time.Now().Add(sinkConnectTimeout)
	if shutdownBy := s.shutdownBy.Load(); shutdownBy != nil && shutdownBy.Before(deadline) {
		deadline = *shutdownBy
	}
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	hdr := make(http.Header)
	if s.scope != nil {
		hdr.Set(capturescope.WorkerHeader, "true")
	}
	if s.hubToken != "" {
		hdr.Set("Authorization", "Bearer "+s.hubToken)
	}
	conn, _, err := s.dialer.DialContext(ctx, s.hubURL, hdr)
	if err != nil {
		return nil, err
	}
	conn.SetReadLimit(sinkCommandLimit)

	hello, _ := json.Marshal(api.Envelope{
		Type:  api.MsgHello,
		Hello: &api.Hello{Node: s.node, Version: config.Ver()},
	})
	if len(hello) > sinkWireLimit {
		_ = conn.Close()
		return nil, fmt.Errorf("worker hello is %d bytes; hub limit is %d", len(hello), sinkWireLimit)
	}
	deadline, _ = ctx.Deadline()
	_ = conn.SetWriteDeadline(deadline)
	if err := conn.WriteMessage(websocket.TextMessage, hello); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

// reader consumes control frames (currently just pause/resume) from the hub
// on conn until it closes. Runs concurrently with pump's writes — gorilla's
// websocket.Conn supports one concurrent reader alongside one concurrent
// writer, which is exactly this split.
func (s *sink) reader(conn *websocket.Conn) {
	for {
		_, data, err := conn.ReadMessage()
		if err != nil {
			return
		}
		var env api.Envelope
		if err := json.Unmarshal(data, &env); err != nil {
			continue
		}
		if env.Type == api.MsgWorkerCommand && env.WorkerCommand != nil {
			prev := s.capturePaused.Swap(env.WorkerCommand.Paused)
			s.log.Info("capture pause state set by hub", "paused", env.WorkerCommand.Paused)
			if prev != env.WorkerCommand.Paused {
				select {
				case s.pauseChanged <- struct{}{}:
				default: // captureLoop hasn't drained the last wakeup yet — it'll re-check paused() then anyway
				}
			}
		}
	}
}

// assembleBatch marshals first plus whatever else is *already* queued on s.ch
// into a single frame, and returns that frame together with the entries it
// covers so a failed write can requeue exactly those and nothing else. It never
// blocks waiting for more: the drain stops at the first empty read.
//
// A lone entry goes out as a plain MsgEntry frame, byte-identical to what the
// worker sent before batching existed. That costs nothing to keep and means a
// version-skewed pair — a worker newer than its hub, which is what a rolling
// upgrade looks like for a few seconds — still delivers at low traffic instead
// of silently discarding everything into the hub's unknown-message default.
//
// Entries are marshaled individually and spliced, rather than marshaling one
// Envelope holding the slice, so the byte budget can be enforced as the batch
// grows. A first entry larger than the batching target is sent by itself if
// it fits the hard wire limit, including the envelope and capture generation.
func (s *sink) assembleBatch(first *api.Entry) ([]byte, []*api.Entry) {
	if first == nil {
		return nil, nil
	}
	var generation []byte
	if c := s.scope; c != nil {
		lease := c.lease.Load()
		if c.closed.Load() || !lease.allows(first.CaptureEpoch, time.Now()) {
			return nil, nil
		}
		encoded, _ := json.Marshal(lease.generation)
		generation = append([]byte(`,"captureGeneration":`), encoded...)
	}
	const (
		entryPrefix   = `{"type":"entry","entry":`
		batchPrefix   = `{"type":"entryBatch","entries":[`
		updatesPrefix = `],"httpUpdates":[`
	)
	marshalEntry := func(e *api.Entry) []byte {
		raw, err := json.Marshal(e)
		if err != nil {
			s.countDrop("invalid entry JSON")
			return nil
		}
		overhead := len(entryPrefix) + len(generation) + 1
		if e.HTTPStreamFinal {
			overhead = len(batchPrefix) + len(updatesPrefix) + len(generation) + 2
		}
		if len(raw) > sinkWireLimit-overhead {
			s.countDrop("entry exceeds hub frame limit")
			return nil
		}
		return raw
	}
	b := marshalEntry(first)
	if b == nil {
		return nil, nil
	}
	var raws, updates [][]byte
	add := func(e *api.Entry, raw []byte) {
		if e.HTTPStreamFinal {
			updates = append(updates, raw)
		} else {
			raws = append(raws, raw)
		}
	}
	add(first, b)
	entries := []*api.Entry{first}
	size := len(b)

	for i := 1; i < sinkBatchMaxEntries && size < sinkBatchMaxBytes; i++ {
		e, ok := s.takeBatchEntry(first)
		if !ok {
			break // nothing else queued — send now rather than wait for more
		}
		if e == nil {
			continue
		}
		eb := marshalEntry(e)
		if eb == nil {
			s.dequeued(e)
			continue
		}
		// Allow for a comma per candidate and for both arrays. Preserve FIFO
		// and keep the entry charged to the queue until its own frame.
		overhead := len(batchPrefix) + len(updatesPrefix) + len(generation) + 2 + len(entries)
		if size+len(eb)+overhead > sinkWireLimit {
			s.stashCarry(e)
			break
		}
		s.dequeued(e)
		add(e, eb)
		entries = append(entries, e)
		size += len(eb)
	}

	if len(entries) == 1 && len(updates) == 0 {
		frame := make([]byte, 0, len(entryPrefix)+len(raws[0])+len(generation)+1)
		frame = append(frame, entryPrefix...)
		frame = append(frame, raws[0]...)
		frame = append(frame, generation...)
		return append(frame, '}'), entries
	}
	frame := make([]byte, 0, len(batchPrefix)+len(updatesPrefix)+size+len(entries)+len(generation)+2)
	frame = append(frame, batchPrefix...)
	frame = appendEntriesJSON(frame, raws)
	if len(updates) != 0 {
		frame = append(frame, updatesPrefix...)
		frame = appendEntriesJSON(frame, updates)
	}
	frame = append(frame, ']')
	frame = append(frame, generation...)
	return append(frame, '}'), entries
}

func (s *sink) takeBatchEntry(first *api.Entry) (*api.Entry, bool) {
	if c := s.scope; c != nil {
		c.mu.Lock()
		defer c.mu.Unlock()
		// Don't take entries of a newer epoch while assembling an old frame.
		if !s.entryInScope(first) {
			return nil, false
		}
	}
	select {
	case e := <-s.ch:
		return e, true
	default:
		return nil, false
	}
}

func (s *sink) takeCarry() *api.Entry {
	return s.carry.Swap(nil)
}

func (s *sink) stashCarry(e *api.Entry) {
	if c := s.scope; c != nil {
		c.mu.Lock()
		defer c.mu.Unlock()
		if !s.entryInScope(e) {
			s.dequeued(e)
			return
		}
	}
	s.carry.Store(e)
}

func appendEntriesJSON(dst []byte, raws [][]byte) []byte {
	for i, r := range raws {
		if i > 0 {
			dst = append(dst, ',')
		}
		dst = append(dst, r...)
	}
	return dst
}

// stats is the periodic self-report sent to the hub.
func (s *sink) stats() *api.WorkerStats {
	return &api.WorkerStats{
		Node:           s.node,
		EntriesSent:    s.sent.Load(),
		Dropped:        s.dropped.Load(),
		CaptureLive:    s.captureLive.Load(),
		CaptureTLS:     s.captureTLS.Load(),
		CapturePaused:  s.capturePaused.Load(),
		RingPackets:    s.ringPackets.Load(),
		RingDrops:      s.ringDrops.Load(),
		FlowsEvicted:   s.flowsEvicted.Load(),
		TLSLagDrops:    s.tlsLagDrops.Load(),
		TLSBudgetDrops: s.tlsBudgetDrops.Load(),
		TCPLossEvents:  s.tcpLossEvents.Load(),

		PendingBytesHighWater: s.pendingHighWater.Load(),
		PendingBudgetDrops:    s.pendingBudgetDrops.Load(),
		QueueBytesHighWater:   s.queueHighWater.Load(),
		QueueBudgetDrops:      s.queueBudgetDrops.Load(),
	}
}

// pump writes buffered entries (plus a periodic self-report frame) to the
// current connection until it errors. Cancellation drains the queue and
// closes the connection within the shutdown budget.
func (s *sink) pump(ctx context.Context, conn *websocket.Conn) {
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		s.reader(conn)
	}()
	defer func() {
		_ = conn.Close()
		<-readerDone
	}()

	// A write already in progress may have the longer normal write deadline.
	// Close the socket if it outlives the shutdown budget.
	pumpDone := make(chan struct{})
	defer close(pumpDone)
	stopWatch := context.AfterFunc(ctx, func() {
		timer := time.NewTimer(time.Until(s.drainDeadline()))
		defer timer.Stop()
		select {
		case <-pumpDone:
		case <-timer.C:
			_ = conn.Close()
		}
	})
	defer stopWatch()

	stats := time.NewTicker(sinkStatsInterval)
	defer stats.Stop()
	ready := make(chan struct{})
	close(ready)

	for {
		if ctx.Err() != nil {
			s.drain(conn, s.drainDeadline())
			return
		}
		entries := (<-chan *api.Entry)(s.ch)
		var carryReady <-chan struct{}
		if s.retry.Load() != nil || s.carry.Load() != nil {
			entries = nil // preserve queue order before accepting another channel entry
			carryReady = ready
		}
		select {
		case <-ctx.Done():
			continue
		case <-readerDone:
			return
		case <-stats.C:
			b, err := json.Marshal(api.Envelope{Type: api.MsgWorkerStats, WorkerStats: s.stats()})
			if err != nil || len(b) > sinkWireLimit {
				s.log.Warn("worker stats could not be sent", "bytes", len(b), "err", err)
				continue
			}
			_ = conn.SetWriteDeadline(time.Now().Add(sinkWriteTimeout))
			if conn.WriteMessage(websocket.TextMessage, b) != nil {
				return
			}
		case e := <-entries:
			s.dequeued(e)
			if err := s.writeEntries(conn, e, time.Now().Add(sinkWriteTimeout)); err != nil {
				return
			}
		case <-carryReady:
			if err := s.writePending(conn, time.Now().Add(sinkWriteTimeout)); err != nil {
				return
			}
		}
	}
}

func (s *sink) drainDeadline() time.Time {
	if deadline := s.shutdownBy.Load(); deadline != nil {
		return *deadline
	}
	return time.Now().Add(sinkDrainTimeout)
}

func (s *sink) entryInScope(e *api.Entry) bool {
	return s.scope == nil || (!s.scope.closed.Load() && s.scope.lease.Load().allows(e.CaptureEpoch, time.Now()))
}

func (s *sink) writeEntries(conn *websocket.Conn, first *api.Entry, deadline time.Time) error {
	frame, batched := s.assembleBatch(first)
	if len(batched) == 0 {
		return nil
	}
	return s.writeFrame(conn, &sinkRetry{frame: frame, entries: batched}, deadline, false)
}

// writeFrame retains a failed batch ahead of newer entries. Only the pump
// writes frames; scope rotation may concurrently discard a retained frame.
func (s *sink) writeFrame(conn *websocket.Conn, batch *sinkRetry, deadline time.Time, retained bool) error {
	first := batch.entries[0]
	if c := s.scope; c != nil {
		c.mu.Lock()
		lease := c.lease.Load()
		if c.closed.Load() || !lease.allows(first.CaptureEpoch, time.Now()) {
			if retained && s.retry.CompareAndSwap(batch, nil) {
				s.releaseRetry(batch)
			}
			c.mu.Unlock()
			return nil
		}
		c.writing = conn
		c.mu.Unlock()
		defer func() {
			c.mu.Lock()
			if c.writing == conn {
				c.writing = nil
			}
			c.mu.Unlock()
		}()
		if lease.expires.Before(deadline) {
			deadline = lease.expires
		}
	}
	_ = conn.SetWriteDeadline(deadline)
	if err := conn.WriteMessage(websocket.TextMessage, batch.frame); err != nil {
		if !retained {
			if c := s.scope; c != nil {
				c.mu.Lock()
				defer c.mu.Unlock()
			}
			if s.entryInScope(first) {
				for _, e := range batch.entries {
					queued := s.queuedBytes.Add(entryBytes(e))
					raiseHighWater(&s.queueHighWater, uint64(queued))
				}
				s.retry.Store(batch)
			}
		}
		return err
	}
	if retained && s.retry.CompareAndSwap(batch, nil) {
		s.releaseRetry(batch)
	}
	s.sent.Add(uint64(len(batch.entries)))
	return nil
}

func (s *sink) releaseRetry(batch *sinkRetry) {
	for _, e := range batch.entries {
		s.dequeued(e)
	}
}

func (s *sink) writePending(conn *websocket.Conn, deadline time.Time) error {
	if batch := s.retry.Load(); batch != nil {
		return s.writeFrame(conn, batch, deadline, true)
	}
	e := s.takeCarry()
	s.dequeued(e)
	return s.writeEntries(conn, e, deadline)
}

func (s *sink) drain(conn *websocket.Conn, deadline time.Time) {
	defer func() {
		_ = conn.WriteControl(websocket.CloseMessage,
			websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""), deadline)
	}()
	for time.Now().Before(deadline) {
		if s.retry.Load() != nil || s.carry.Load() != nil {
			if err := s.writePending(conn, deadline); err != nil {
				return
			}
			continue
		}
		select {
		case e := <-s.ch:
			s.dequeued(e)
			if err := s.writeEntries(conn, e, deadline); err != nil {
				return
			}
		default:
			return
		}
	}
}
