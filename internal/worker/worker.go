// Package worker runs on every node. It captures packets (AF_PACKET on Linux),
// reassembles TCP streams, dissects L7 protocols and ships paired entries to the
// hub. A synthetic feed is available in demo mode.
package worker

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync/atomic"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/tcpassembly"
	"github.com/pablocolson/k8shark/internal/worker/capture"
	"github.com/pablocolson/k8shark/pkg/api"
)

// Options configures a worker run.
type Options struct {
	Targeted bool
	HubURL   string // ws:// (or wss://, when the hub serves TLS) URL of the hub worker endpoint
	HubToken string // bearer token for the hub connection ("" = no auth)
	HubCA    string // PEM file with the CA verifying a wss:// hub cert ("" = system roots)
	Node     string // node name this worker reports as
	NodeIP   string // node's host IP this worker reports as ("" = omitted from entries)
	Iface    string // capture interface ("" = any)
	Demo     bool   // force synthetic traffic instead of live capture
	DemoRPS  int    // synthetic entries/sec in demo mode
	// PcapFile, when set, replays a pcap file through the dissectors instead of
	// capturing live (offline analysis / dev without a cluster). Pure Go, so it
	// works on any platform, unlike live AF_PACKET capture.
	PcapFile string

	// RESP (Redis wire protocol) port labelling. Valkey and Redis are wire
	// identical, so the label is operator-supplied config, not wire-detected.
	// Default (both empty) is port 6379 -> redis, matching prior behavior.
	RedisPorts     []int // extra RESP ports labelled "redis" (in addition to the 6379 default)
	ValkeyPorts    []int // RESP ports labelled "valkey"
	AMQPPorts      []int // extra AMQP 0-9-1 ports (in addition to the 5672 default)
	MemcachedPorts []int // extra Memcached text ports (in addition to 11211)

	// Capture-depth bounds (all per-direction). Defaults preserve prior behavior.
	CaptureBodies bool // capture & render request/response bodies (default true)
	BodyBytes     int  // per-direction body cap (0 => DefaultBodyCaptureBytes)
	RawBytes      int  // per-direction raw hex cap (0 => DefaultRawCaptureBytes; <0 disables raw)

	// CaptureProfile ("" = full) and CaptureHeaders ("" = the profile's) are
	// resolved by ApplyCaptureProfile, see profile.go.
	CaptureProfile string
	CaptureHeaders string

	// Byte budgets (0 => the config defaults), see budget.go.
	PendingBudgetBytes int64 // request data held while awaiting replies
	QueueBudgetBytes   int64 // entries queued for the hub

	// RedactHeaders scrubs the values of well-known credential-bearing HTTP
	// headers (authorization, cookie, ...), sensitive HTTP query params
	// (token, api_key, ...) and RESP auth command arguments (AUTH, HELLO's
	// AUTH clause, CONFIG SET requirepass/masterauth) from captured entries.
	// Note the raw hex view still contains the original bytes — set
	// RawBytes < 0 to close that path too.
	RedactHeaders bool

	// RedactPGParams replaces every Postgres Bind parameter value with
	// [REDACTED]. Off by default, unlike RedactHeaders: Bind params carry no
	// name at the wire level, so redaction can't target just the sensitive
	// ones — it's all params or none, which trades away query-value
	// visibility that's usually the point of watching Postgres traffic.
	RedactPGParams bool

	// eBPF TLS uprobe capture (hybrid layer, additive to AF_PACKET). Off by
	// default: AF_PACKET alone is unaffected either way. Linux-only; a
	// non-Linux worker logs a warning and continues on AF_PACKET alone.
	EnableTLS   bool   // attach uprobes to OpenSSL/boringssl libssl/libcrypto
	EnableGoTLS bool   // Phase 2b, not yet implemented — logs a warning if set
	ProcRoot    string // "" => "/proc"; use "/host/proc" when hostPID mounts proc elsewhere
}

// Run starts the worker and blocks until ctx is cancelled or live capture fails.
func Run(ctx context.Context, log *slog.Logger, opts Options) error {
	if opts.Targeted && (opts.Demo || opts.PcapFile != "" || opts.EnableTLS || opts.EnableGoTLS) {
		return errors.New("targeted capture requires AF_PACKET alone")
	}
	if opts.PendingBudgetBytes < 0 {
		return fmt.Errorf("--pending-budget-bytes must be non-negative")
	}
	if opts.QueueBudgetBytes < 0 {
		return fmt.Errorf("--queue-budget-bytes must be non-negative")
	}
	if opts.DemoRPS <= 0 {
		opts.DemoRPS = 25
	}
	s := newSink(opts.HubURL, opts.HubToken, opts.Node, log)
	if opts.QueueBudgetBytes > 0 {
		s.queueBudget = opts.QueueBudgetBytes
	}
	s.trim = opts.entryTrim()
	if opts.CaptureProfile == ProfileMetadata {
		log.Info("metadata capture profile", "bodies", opts.CaptureBodies, "raw", opts.RawBytes >= 0, "headers", opts.CaptureHeaders)
	}
	if opts.HubCA != "" {
		if err := s.setHubCA(opts.HubCA); err != nil {
			return fmt.Errorf("loading --hub-ca: %w", err)
		}
	}
	if opts.Targeted {
		scope, err := newWorkerScope(s)
		if err != nil {
			return err
		}
		s.scope = scope
	}
	captureCtx, stopCapture := context.WithCancel(context.WithoutCancel(ctx))
	var scopeDone <-chan struct{}
	if s.scope != nil {
		done := make(chan struct{})
		scopeDone = done
		go func() {
			defer close(done)
			s.scope.run(captureCtx, s)
		}()
	}
	sinkCtx, stopSink := context.WithCancel(context.WithoutCancel(ctx))
	sinkDone := make(chan struct{})
	go func() {
		defer close(sinkDone)
		s.run(sinkCtx)
	}()
	captureDone := make(chan error, 1)
	captureFailed := make(chan error, 1)
	go func() {
		captureDone <- runCaptureSources(captureCtx, log, opts, s, captureFailed)
	}()

	var err error
	select {
	case <-ctx.Done():
	case err = <-captureDone:
		captureDone = nil
	case err = <-captureFailed:
	}
	shutdownBy := time.Now().Add(sinkDrainTimeout)
	s.shutdownBy.Store(&shutdownBy)
	if s.scope != nil {
		s.closeScope()
	}
	stopCapture()
	producerTimeout := time.NewTimer(time.Until(shutdownBy.Add(-sinkDrainTimeout / 2)))
	waiting := true
	for waiting && (captureDone != nil || scopeDone != nil) {
		select {
		case captureErr := <-captureDone:
			if err == nil {
				err = captureErr
			}
			captureDone = nil
		case <-scopeDone:
			scopeDone = nil
		case <-producerTimeout.C:
			log.Warn("capture producers exceeded shutdown budget")
			waiting = false
		}
	}
	producerTimeout.Stop()
	s.stopEnqueue.Store(true)
	stopSink()
	timer := time.NewTimer(time.Until(shutdownBy))
	defer timer.Stop()
	select {
	case <-sinkDone:
	case <-timer.C:
		log.Warn("hub sink exceeded shutdown budget")
	}
	return err
}

func runCaptureSources(ctx context.Context, log *slog.Logger, opts Options, s *sink, captureFailed chan<- error) error {
	return runCaptureSourcesWithFactories(ctx, log, opts, s, captureFailed, capture.NewFileSource, capture.NewLive, startTLSCapture)
}

func runCaptureSourcesWithFactories(ctx context.Context, log *slog.Logger, opts Options, s *sink, captureFailed chan<- error,
	openFile func(string) (capture.PacketSource, error),
	newLive func(string, int, *slog.Logger, func(gopacket.Packet) bool) (capture.PacketSource, error),
	startTLS func(context.Context, *slog.Logger, *pipeline, Options) <-chan struct{},
) error {
	if opts.Demo && opts.PcapFile == "" {
		log.Info("worker started (demo mode)", "node", opts.Node, "rps", opts.DemoRPS)
		runDemo(s, opts.Node, opts.NodeIP, opts.DemoRPS, ctx.Done())
		return nil
	}

	// AF_PACKET and eBPF TLS both feed one pipeline and are independent: either
	// can be unavailable without disabling the other. Build the pipeline first.
	p := configuredPipeline(s, log, opts)
	// AF_PACKET ring geometry (see afpacketComputeSize) — reused verbatim by
	// reopenLive below so a post-pause reopen matches the startup config.
	const snaplen = 65536
	var admit func(gopacket.Packet) bool
	if s.scope != nil {
		admit = s.scope.admitPacket
	}
	openLive := func() (capture.PacketSource, error) {
		return newLive(opts.Iface, snaplen, log, admit)
	}

	// Offline pcap ingest (EXT-2) takes precedence over live capture and needs
	// no privileges — replay a file through the same dissectors.
	var src capture.PacketSource
	// reopenLive recreates the AF_PACKET source exactly as it was opened
	// below; nil unless that succeeds. captureLoop calls it to reopen the
	// kernel ring on resume after closing it on pause (see captureLoop and
	// sink.pauseChanged) — pcap replay and demo have no such source to
	// toggle, so they leave this nil and keep today's instant pause/resume.
	var reopenLive func() (capture.PacketSource, error)
	if opts.PcapFile != "" {
		fs, err := openFile(opts.PcapFile)
		if err != nil {
			return fmt.Errorf("opening --pcap-file: %w", err)
		}
		src = fs
		defer src.Close()
		s.captureLive.Store(true)
		log.Info("pcap file ingest started", "node", opts.Node, "path", opts.PcapFile)
	} else if live, err := openLive(); err != nil {
		// AF_PACKET (plaintext L3/L4/L7) — best effort. A failure here does NOT
		// fall back to synthetic traffic: demo is opt-in (--demo) only, so a
		// broken capture surfaces loudly instead of masquerading as realistic
		// data (which once hid a non-root worker silently emitting a fake
		// "shop" namespace).
		log.Error("AF_PACKET capture unavailable", "err", err,
			"hint", "worker likely not root or missing NET_RAW; pass --demo for synthetic traffic")
	} else {
		src = live
		// Owned by captureLoop from here on (including at shutdown): it may
		// replace src with a freshly reopened one across a pause/resume
		// cycle, so this function no longer knows which handle is live by
		// the time Run() returns — no defer src.Close() here.
		s.captureLive.Store(true)
		log.Info("AF_PACKET capture started", "node", opts.Node, "iface", opts.Iface)
		reopenLive = openLive
	}

	// eBPF TLS (decrypted plaintext) — independent of AF_PACKET, so it still
	// starts even when AF_PACKET above failed. Feeds the same pipeline p.
	tlsCtx, stopTLS := context.WithCancel(ctx)
	defer stopTLS()
	var tlsDone <-chan struct{}
	if opts.EnableTLS && opts.PcapFile == "" {
		tlsDone = startTLS(tlsCtx, log, p, opts)
	}

	if src == nil && tlsDone == nil {
		log.Error("no capture source available — worker idle, no traffic will be reported",
			"hint", "check privileges (root, NET_RAW, BPF) or pass --demo for synthetic traffic")
	}
	err := captureLoopWithFailure(ctx, log, p, src, reopenLive, captureFailed)
	stopTLS()
	if tlsDone != nil {
		<-tlsDone
	}
	return err
}

func configuredPipeline(s *sink, log *slog.Logger, opts Options) *pipeline {
	p := newPipeline(s, opts.Node, opts.NodeIP, log)
	p.captureOpts = opts
	if len(opts.RedisPorts) > 0 || len(opts.ValkeyPorts) > 0 {
		p.respPorts = buildRespPorts(opts.RedisPorts, opts.ValkeyPorts)
	}
	if len(opts.AMQPPorts) > 0 {
		p.amqpPorts = buildAMQPPorts(opts.AMQPPorts)
	}
	if len(opts.MemcachedPorts) > 0 {
		p.memcachedPorts = make(map[int]bool, len(opts.MemcachedPorts))
		for _, port := range opts.MemcachedPorts {
			p.memcachedPorts[port] = true
		}
	}
	p.applyCaptureOpts(opts)

	return p
}

// Bounds on tcpassembly's out-of-order reassembly buffer (gopacket pages are
// ~1900 bytes each). Left at the library default (0 = unlimited), a lossy
// capture — dropped ring-buffer segments, a node-wide packet storm — makes
// out-of-order pages accumulate for up to the flush window with no ceiling,
// which can OOMKill the worker DaemonSet well before FlushOlderThan ever
// runs. maxBufferedPagesTotal (~95 MB) leaves headroom under the chart's
// default 512Mi worker memory limit for flow maps and everything else the
// process holds; maxBufferedPagesPerConnection (~7.5 MB) keeps one noisy or
// lossy connection from consuming that whole budget by itself. Past either
// bound, tcpassembly degrades to discarding the oldest buffered page instead
// of growing further — the affected stream is truncated, not the process.
const (
	maxBufferedPagesTotal         = 50000
	maxBufferedPagesPerConnection = 4000
	maxTCPDirections              = 4096
)

type tcpDirectionKey [2]gopacket.Flow

type tcpDirectionState uint8

const (
	tcpUnseen tcpDirectionState = iota
	tcpActive
	tcpClosed
)

type admittedTCP struct {
	first  tcpDirectionKey
	states [2]tcpDirectionState
}

func (c *admittedTCP) side(key tcpDirectionKey) int {
	if key == c.first {
		return 0
	}
	return 1
}

type tcpAdmission struct {
	limit      int
	directions map[tcpDirectionKey]*admittedTCP
	sink       *sink
}

type workerAssembler struct {
	*tcpassembly.Assembler
	admission *tcpAdmission
}

func reverseTCPDirection(key tcpDirectionKey) tcpDirectionKey {
	return tcpDirectionKey{key[0].Reverse(), key[1].Reverse()}
}

// Admission and the factory's completion callbacks run on the capture loop,
// never on parser goroutines. Reserve both directions before giving gopacket
// a SYN: even a factory that returned a no-op stream would allocate state.
func (a *workerAssembler) AssembleWithTimestamp(netFlow gopacket.Flow, tcp *layers.TCP, ts time.Time) bool {
	key := tcpDirectionKey{netFlow, tcp.TransportFlow()}
	entry := a.admission.directions[key]
	if entry == nil {
		reverse := reverseTCPDirection(key)
		if !tcp.SYN || tcp.ACK || key == reverse {
			return false // never start dissecting a rejected or unseen connection midstream
		}
		if len(a.admission.directions)+2 > a.admission.limit {
			if dropped := a.admission.sink.tcpAdmissionDrops.Add(1); dropped == 1 || dropped%1000 == 0 {
				a.admission.sink.log.Warn("TCP reassembly direction limit reached; keeping L4 only",
					"limit", a.admission.limit, "rejectedSYNs", dropped)
			}
			return false
		}
		entry = &admittedTCP{first: key}
		a.admission.directions[key] = entry
		a.admission.directions[reverse] = entry
	}
	state := entry.states[entry.side(key)]
	if state != tcpActive && (state == tcpClosed || !tcp.SYN) {
		return false // never reopen a closed half of a still-live pairing
	}
	a.Assembler.AssembleWithTimestamp(netFlow, tcp, ts)
	return true
}

func (a *workerAssembler) Assemble(netFlow gopacket.Flow, tcp *layers.TCP) {
	a.AssembleWithTimestamp(netFlow, tcp, time.Now())
}

func (a *tcpAdmission) start(key tcpDirectionKey) {
	entry := a.directions[key]
	entry.states[entry.side(key)] = tcpActive
}

func (a *tcpAdmission) complete(key tcpDirectionKey) {
	entry := a.directions[key]
	entry.states[entry.side(key)] = tcpClosed
	if entry.states[0] != tcpActive && entry.states[1] != tcpActive {
		delete(a.directions, key)
		delete(a.directions, reverseTCPDirection(key))
	}
}

// captureLoop drives packet consumption plus the periodic flush/gc tickers.
// src may be nil (AF_PACKET unavailable): the gc/flush loop still runs so an
// eBPF-TLS-only worker prunes its pipeline state, and it blocks until ctx is
// cancelled rather than exiting.
//
// reopen recreates src exactly as it was first opened; non-nil only for a
// live AF_PACKET source (see Run). When set, a hub pause/resume command
// (p.sink.pauseChanged) closes src — actually stopping the kernel ring and
// freeing its mmap, not just gating route() — and reopens it on resume.
// pcap replay and demo pass reopen == nil and keep the prior instant-toggle
// behavior: pausing them wouldn't free any comparable resource, and a pcap
// file's channel closing on EOF must still read as "done", not "paused".
func captureLoop(ctx context.Context, log *slog.Logger, p *pipeline, src capture.PacketSource, reopen func() (capture.PacketSource, error)) error {
	return captureLoopWithFailure(ctx, log, p, src, reopen, nil)
}

func captureLoopWithFailure(ctx context.Context, log *slog.Logger, p *pipeline, src capture.PacketSource, reopen func() (capture.PacketSource, error), failed chan<- error) error {
	var liveStreams atomic.Int64
	var streamCreates atomic.Uint64
	assembler := newWorkerAssembler(p, &liveStreams, &streamCreates)
	assemblerCreated := streamCreates.Load()
	var scopeChanged <-chan struct{}
	if p.sink.scope != nil {
		scopeChanged = p.sink.scope.changed
	}
	syncScope := func() {
		if p.sink.scope == nil {
			return
		}
		lease := p.sink.scope.lease.Load()
		if lease != nil && lease.epoch != p.scopeEpoch {
			p = rotateScopePipeline(p, assembler, lease.epoch)
			assembler = newWorkerAssembler(p, &liveStreams, &streamCreates)
			assemblerCreated = streamCreates.Load()
		}
	}
	defer func() {
		p.sink.captureLive.Store(false)
		if scopeChanged != nil {
			p.sink.closeScope()
			retireScopePipeline(p, assembler)
		} else {
			assembler.FlushAll()
			p.scopeReaders.Wait()
		}
	}()

	var packets <-chan gopacket.Packet
	if src != nil {
		packets = src.Packets()
	}
	if reopen != nil {
		defer func() {
			if src != nil {
				_ = src.Close()
			}
		}()
	}

	offline := p.captureOpts.PcapFile != ""
	var replay replayClock
	flush := time.NewTicker(30 * time.Second)
	defer flush.Stop()
	gc := time.NewTicker(15 * time.Second)
	defer gc.Stop()

	for {
		if ctx.Err() != nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-scopeChanged:
			syncScope()
		case <-p.sink.pauseChanged:
			if reopen == nil {
				continue // nothing to close/reopen for this source kind
			}
			if p.sink.paused() {
				if src == nil {
					continue // already closed (e.g. a coalesced duplicate wakeup)
				}
				log.Info("capture paused by hub — closing the AF_PACKET source")
				_ = src.Close()
				src, packets = nil, nil
				p.sink.captureLive.Store(false)
			} else {
				if src != nil {
					continue // already open
				}
				newSrc, err := reopen()
				if err != nil {
					// Stays closed until the next pause/resume edge retries —
					// captureLive=false at /api/workers makes this visible
					// cluster-side rather than only in this log line.
					log.Error("failed to reopen AF_PACKET capture on resume", "err", err)
					continue
				}
				log.Info("capture resumed by hub — reopened the AF_PACKET source")
				src = newSrc
				packets = src.Packets()
				p.sink.captureLive.Store(true)
			}
		case <-flush.C:
			syncScope()
			if !offline {
				assembler.FlushOlderThan(time.Now().Add(-2 * time.Minute))
			}
			// tcpassembly's page cache retains its peak allocation for the
			// lifetime of an Assembler. Retire it only after the normal stale
			// flush has closed every stream; active connections keep their
			// reassembly state and stay on the same assembler.
			assembler = reclaimWorkerAssembler(assembler, p, &liveStreams, &streamCreates, &assemblerCreated)
			// Piggyback the ring-stats probe on the same 30s ticker rather
			// than adding a dedicated one — this is a coarse "is the kernel
			// dropping packets" gauge, not something that needs tighter
			// freshness than the sink's own 10s self-report cadence.
			if src != nil {
				if rs, ok := src.Stats(); ok {
					p.sink.ringPackets.Store(rs.Packets)
					p.sink.ringDrops.Store(rs.Drops)
				}
			}
		case <-gc.C:
			syncScope()
			p.gc()
			if !offline {
				p.flushFlows(20 * time.Second)
			}
		case pkt, ok := <-packets:
			if !ok {
				p.sink.captureLive.Store(false)
				if reopen != nil {
					if ctx.Err() != nil {
						return nil
					}
					log.Error("AF_PACKET packet stream ended unexpectedly; exiting worker")
					err := errors.New("AF_PACKET packet stream ended unexpectedly")
					if failed != nil {
						failed <- err
					}
					return err
				}
				// A file source whose stream ended on a read error (a
				// truncated or garbled record) must fail the worker, not
				// read as a finished replay. Sources without ErrorSource
				// keep the clean-EOF behavior below.
				if es, isErrSource := src.(capture.ErrorSource); isErrSource {
					if rerr := es.Err(); rerr != nil {
						if ctx.Err() != nil {
							return nil // shutdown racing the failure: not an error
						}
						// Finish the valid prefix before Run starts its shutdown deadline.
						assembler.FlushAll()
						p.scopeReaders.Wait()
						// Generic L4 flows (every UDP flow, and TCP flows
						// that never saw FIN/RST) only reach the sink via
						// flushFlows' idle sweep, which never runs again
						// once this loop exits — finalize them here so a
						// valid datagram read just before the corruption is
						// not lost with the process.
						p.finalizeFlows()
						if failed != nil {
							failed <- rerr
						}
						return rerr
					}
				}
				assembler.FlushAll() // pcap EOF: finish incomplete streams without waiting for wall-clock expiry
				if offline {
					p.scopeReaders.Wait()
					p.gcCorrelations(time.Time{}, true)
					p.flushFlowsAt(0, replay.now.Add(time.Nanosecond))
				}
				packets = nil // keep the hub connection and periodic flow flushes alive
				continue
			}
			syncScope()
			if offline {
				replay.advance(p, assembler, pkt.Metadata().Timestamp)
			}
			p.route(assembler, pkt)
		}
	}
}

// replayClock advances monotonically even when capture timestamps arrive out of order.
// Sweeps follow capture time, so replay speed cannot change flow expiry.
type replayClock struct {
	now, flowSweep, tcpSweep, correlationSweep time.Time
}

func (c *replayClock) advance(p *pipeline, assembler *workerAssembler, ts time.Time) {
	if !ts.After(c.now) {
		return
	}
	c.now = ts
	if c.tcpSweep.IsZero() || ts.Sub(c.tcpSweep) >= 30*time.Second {
		assembler.FlushOlderThan(ts.Add(-2 * time.Minute))
		c.tcpSweep = ts
	}
	if c.flowSweep.IsZero() || ts.Sub(c.flowSweep) >= 15*time.Second {
		p.flushFlowsAt(20*time.Second, ts)
		c.flowSweep = ts
	}
	if c.correlationSweep.IsZero() || ts.Sub(c.correlationSweep) >= 15*time.Second {
		p.gcCorrelations(ts, false)
		c.correlationSweep = ts
	}
}

func retireScopePipeline(p *pipeline, assembler *workerAssembler) {
	assembler.FlushAll()
	p.scopeReaders.Wait()
	p.conns, p.dns, p.mongo, p.kafka = nil, nil, nil, nil
	p.flows, p.pairingStreams = nil, nil
	p.pendingBytes = 0
}

func rotateScopePipeline(p *pipeline, assembler *workerAssembler, epoch uint64) *pipeline {
	// FlushAll signals EOF; it does not join the parsers. Don't start a second
	// budget-bearing pipeline until the old readers have finished.
	retireScopePipeline(p, assembler)
	next := configuredPipeline(p.sink, p.log, p.captureOpts)
	next.scopeEpoch = epoch
	return next
}

func newWorkerAssembler(p *pipeline, liveStreams *atomic.Int64, streamCreates *atomic.Uint64) *workerAssembler {
	admission := &tcpAdmission{limit: maxTCPDirections, directions: make(map[tcpDirectionKey]*admittedTCP), sink: p.sink}
	a := tcpassembly.NewAssembler(tcpassembly.NewStreamPool(&tcpStreamFactory{
		p: p, liveStreams: liveStreams, streamCreates: streamCreates, admission: admission,
	}))
	a.MaxBufferedPagesTotal = maxBufferedPagesTotal
	a.MaxBufferedPagesPerConnection = maxBufferedPagesPerConnection
	return &workerAssembler{Assembler: a, admission: admission}
}

func reclaimWorkerAssembler(a *workerAssembler, p *pipeline, liveStreams *atomic.Int64, streamCreates *atomic.Uint64, assemblerCreated *uint64) *workerAssembler {
	if liveStreams.Load() != 0 || streamCreates.Load() == *assemblerCreated {
		return a
	}
	newAssembler := newWorkerAssembler(p, liveStreams, streamCreates)
	*assemblerCreated = streamCreates.Load()
	return newAssembler
}

// buildRespPorts merges the default RESP port (6379 -> redis) with operator
// overrides. RedisPorts entries are applied first, then ValkeyPorts, so a port
// listed in both wins as "valkey".
func buildRespPorts(redisPorts, valkeyPorts []int) map[int]api.Protocol {
	respPorts := map[int]api.Protocol{redisPort: api.ProtocolRedis}
	for _, port := range redisPorts {
		respPorts[port] = api.ProtocolRedis
	}
	for _, port := range valkeyPorts {
		respPorts[port] = api.ProtocolValkey
	}
	return respPorts
}

// buildAMQPPorts merges the default AMQP port (5672) with operator-supplied
// extra ports.
func buildAMQPPorts(extra []int) map[int]bool {
	ports := map[int]bool{amqpPort: true}
	for _, port := range extra {
		ports[port] = true
	}
	return ports
}

// route dispatches a packet: TCP goes to the L7 assembler and the L4 flow
// tracker; UDP goes to the DNS handler or the L4 flow tracker; ICMP is emitted
// per-packet. Anything L7-dissected is flagged so it isn't double-counted as a
// generic flow.
func (p *pipeline) route(assembler *workerAssembler, pkt gopacket.Packet) {
	if p.sink.paused() {
		return // hub told this worker to stop turning capture into entries
	}
	if scope := p.sink.scope; scope != nil {
		lease := scope.lease.Load()
		if scope.closed.Load() || !lease.allows(p.scopeEpoch, time.Now()) || !lease.matches(pkt) {
			return
		}
	}
	net := pkt.NetworkLayer()
	if net == nil {
		return
	}
	ts := pkt.Metadata().Timestamp
	length := pkt.Metadata().Length
	if length == 0 {
		length = len(pkt.Data())
	}

	if tl := pkt.Layer(layers.LayerTypeTCP); tl != nil {
		tcp, _ := tl.(*layers.TCP)
		meta := extractL4Meta(pkt)
		meta.noPayload = !assembler.AssembleWithTimestamp(net.NetworkFlow(), tcp, ts)
		p.trackTCP(net.NetworkFlow(), tcp.TransportFlow(), tcp, length, ts, meta)
		return
	}
	if ul := pkt.Layer(layers.LayerTypeUDP); ul != nil {
		udp, _ := ul.(*layers.UDP)
		if dl := pkt.Layer(layers.LayerTypeDNS); dl != nil {
			dns, _ := dl.(*layers.DNS)
			p.handleDNS(net.NetworkFlow(), udp, dns, dl.LayerContents(), ts)
			return
		}
		p.trackUDP(net.NetworkFlow(), udp.TransportFlow(), length, ts, udp.Payload)
		return
	}
	if il := pkt.Layer(layers.LayerTypeICMPv4); il != nil {
		icmp, _ := il.(*layers.ICMPv4)
		p.handleICMP(net.NetworkFlow(), icmp, length, ts)
		return
	}
	if il := pkt.Layer(layers.LayerTypeICMPv6); il != nil {
		icmp, _ := il.(*layers.ICMPv6)
		p.handleICMPv6(net.NetworkFlow(), icmp, length, ts)
	}
}

// l4meta is the per-packet L3/L4 header data trackTCP needs to build L4Info.
// It is extracted in route() while the raw packet layers are still available
// (the reassembled L7 stream the dissectors see has already lost them).
//
// It deliberately carries the *unrendered* header bytes rather than a finished
// hexdump, and leaves the MAC / fragment-flag strings unformatted. Every one of
// those values is copied into the flow exactly once (trackTCP's `if f.X == ""`
// guards) and is dropped entirely for a packet the CAP-8 dedup rejects — but
// extractL4Meta runs for *every* TCP packet, so formatting them here meant
// rendering a hexdump and three strings per packet to keep one per flow.
// Rendering now happens inside those guards instead (see renderHeaderHex).
//
// eth/ip4/ip6/tcp point into the capture buffer's packet data and are only
// valid for the duration of the route() call that produced them. That is safe
// because route() hands the l4meta straight to trackTCP, which renders
// everything it needs synchronously and retains none of the slices — the same
// contract route() already relies on when it passes *layers.TCP through.
type l4meta struct {
	eth       *layers.Ethernet
	ip4       *layers.IPv4
	ip6       *layers.IPv6
	tcp       *layers.TCP
	ipVersion int
	ttl       int
	noPayload bool // fallback must not bypass protocol-aware redaction with a raw TCP sample
}

// extractL4Meta picks the Ethernet/IP/TCP layers out of a packet and reads the
// two cheap scalar fields (IP version, TTL). Everything string-shaped is left
// to trackTCP — see the l4meta doc comment.
func extractL4Meta(pkt gopacket.Packet) l4meta {
	var m l4meta
	if eth, ok := pkt.Layer(layers.LayerTypeEthernet).(*layers.Ethernet); ok {
		m.eth = eth
	}
	if ip4, ok := pkt.Layer(layers.LayerTypeIPv4).(*layers.IPv4); ok {
		m.ip4 = ip4
		m.ipVersion = 4
		m.ttl = int(ip4.TTL)
	} else if ip6, ok := pkt.Layer(layers.LayerTypeIPv6).(*layers.IPv6); ok {
		m.ip6 = ip6
		m.ipVersion = 6
		m.ttl = int(ip6.HopLimit)
	}
	if tcp, ok := pkt.Layer(layers.LayerTypeTCP).(*layers.TCP); ok {
		m.tcp = tcp
	}
	return m
}

// macStrings renders the Ethernet source/destination MACs, or ("", "") when the
// packet had no Ethernet layer (e.g. a raw-IP capture interface).
func (m l4meta) macStrings() (src, dst string) {
	if m.eth == nil {
		return "", ""
	}
	return m.eth.SrcMAC.String(), m.eth.DstMAC.String()
}

// ipFlagStr renders the IPv4 DF/MF fragment flags ("" for IPv6 or no IP layer,
// matching what the old eager extraction stored).
func (m l4meta) ipFlagStr() string {
	if m.ip4 == nil {
		return ""
	}
	return ipv4Flags(m.ip4.Flags)
}

// renderHeaderHex builds the bounded eth+ip+tcp header hexdump, capped at
// capBytes (<=0 or no header layers => ""). This is the expensive half of the
// old extractL4Meta and is now called once per flow, from trackTCP, instead of
// once per packet. The concatenation buffer is sized to what will actually be
// dumped so the cap bounds the allocation too.
func (m l4meta) renderHeaderHex(capBytes int) string {
	if capBytes <= 0 {
		return ""
	}
	var parts [3][]byte
	if m.eth != nil {
		parts[0] = m.eth.LayerContents()
	}
	switch {
	case m.ip4 != nil:
		parts[1] = m.ip4.LayerContents()
	case m.ip6 != nil:
		parts[1] = m.ip6.LayerContents()
	}
	if m.tcp != nil {
		parts[2] = m.tcp.LayerContents()
	}
	total := len(parts[0]) + len(parts[1]) + len(parts[2])
	if total == 0 {
		return ""
	}
	if total > capBytes {
		total = capBytes
	}
	hdr := make([]byte, 0, total)
	for _, part := range parts {
		room := total - len(hdr)
		if room <= 0 {
			break
		}
		if len(part) > room {
			part = part[:room]
		}
		hdr = append(hdr, part...)
	}
	return hexDump(hdr, capBytes)
}

// ipv4Flags renders the DF/MF fragment flags.
func ipv4Flags(f layers.IPv4Flag) string {
	var out []string
	if f&layers.IPv4DontFragment != 0 {
		out = append(out, "DF")
	}
	if f&layers.IPv4MoreFragments != 0 {
		out = append(out, "MF")
	}
	return strings.Join(out, ",")
}
