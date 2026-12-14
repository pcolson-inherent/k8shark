package worker

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pablocolson/k8shark/internal/worker/ebpf"
	"github.com/pablocolson/k8shark/pkg/api"
)

const (
	maxTLSStreams           = 4096
	maxTLSQueuedBytes int64 = 64 << 20
)

type tlsByteBudget struct {
	mu            sync.Mutex
	used          int64
	limit         int64
	drops         atomic.Uint64
	reportedDrops *atomic.Uint64
}

func newTLSByteBudget(limit int64) *tlsByteBudget {
	if limit <= 0 {
		limit = maxTLSQueuedBytes
	}
	return &tlsByteBudget{limit: limit}
}

func (b *tlsByteBudget) reserve(n int) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.used+int64(n) > b.limit {
		b.drops.Add(1)
		if b.reportedDrops != nil {
			b.reportedDrops.Add(1)
		}
		return false
	}
	b.used += int64(n)
	return true
}
func (b *tlsByteBudget) release(n int) { b.mu.Lock(); b.used -= int64(n); b.mu.Unlock() }

// startTLSCapture returns a completion signal for the source and its readers.
// A loaded eBPF source is not active until discovery attaches TLS uprobes.
func startTLSCapture(ctx context.Context, log *slog.Logger, p *pipeline, opts Options) <-chan struct{} {
	procRoot := opts.ProcRoot
	if procRoot == "" {
		procRoot = "/proc"
	}
	if opts.EnableGoTLS {
		log.Warn("--enable-go-tls is not implemented yet (WS1 Phase 2b); ignoring — OpenSSL/boringssl uprobes are unaffected")
	}

	src, err := ebpf.New(ebpf.Config{ProcRoot: procRoot, Log: log, OnActive: p.sink.captureTLS.Store})
	if err != nil {
		log.Warn("eBPF TLS capture unavailable", "err", err)
		return nil
	}
	if err := src.Attach(); err != nil {
		log.Warn("eBPF TLS capture attach failed", "err", err)
		_ = src.Close()
		return nil
	}
	log.Info("eBPF TLS source ready; waiting for library discovery", "procRoot", procRoot)

	done := make(chan struct{})
	readersDone := make(chan struct{})
	go func() {
		defer close(readersDone)
		p.consumeTLS(context.WithoutCancel(ctx), src)
	}()
	go func() {
		defer close(done)
		select {
		case <-ctx.Done():
		case <-readersDone:
		}
		_ = src.Close()
		<-readersDone
	}()
	return done
}

// tlsIdleTimeout matches the AF_PACKET flow GC cadence (worker.go's gc
// ticker) so an idle synthetic TLS connection doesn't outlive its AF_PACKET
// counterpart in memory.
const tlsIdleTimeout = 30 * time.Second

// consumeTLS maps decrypted TLS records from the eBPF uprobe layer onto the
// same connID-keyed dissectors AF_PACKET uses (see conn.go, consumeStreamID).
// It is the single reader of src.Records() and owns the streams map
// exclusively, so no locking is needed here.
func (p *pipeline) consumeTLS(ctx context.Context, src ebpf.Source) {
	budget := newTLSByteBudget(maxTLSQueuedBytes)
	budget.reportedDrops = &p.sink.tlsBudgetDrops
	p.consumeTLSBounded(ctx, src, maxTLSStreams, budget)
}

func (p *pipeline) consumeTLSBounded(ctx context.Context, src ebpf.Source, streamLimit int, budget *tlsByteBudget) {
	streams := map[ebpf.TLSConnKey]*tlsStream{}
	lagged := map[ebpf.TLSConnKey]bool{}
	var readers sync.WaitGroup
	var sourceLost bool
	gc := time.NewTicker(15 * time.Second)
	defer gc.Stop()
	defer func() {
		for _, st := range streams {
			if sourceLost {
				st.fail()
			} else {
				st.close()
			}
		}
		readers.Wait()
	}()
	quarantine := func(key ebpf.TLSConnKey) bool {
		if len(lagged) >= maxTLSStreams {
			sourceLost = true
			p.log.Error("TLS loss ledger saturated; stopping TLS capture until restart")
			return false
		}
		lagged[key] = true
		if st := streams[key]; st != nil {
			st.fail()
			delete(streams, key)
		}
		return true
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-gc.C:
			cutoff := time.Now().Add(-tlsIdleTimeout)
			for k, st := range streams {
				if st.lastSeen.Before(cutoff) {
					st.close()
					delete(streams, k)
				}
			}
		case rec, ok := <-src.Records():
			if !ok {
				sourceLost = src.LossDetected()
				return
			}
			key := rec.ConnectionKey()
			if lagged[key] {
				continue
			}
			if rec.Lagged {
				p.sink.tlsLagDrops.Add(1)
				if !quarantine(key) {
					return
				}
				continue
			}
			if p.sink.paused() {
				continue // hub told this worker to stop turning capture into entries
			}
			st := streams[key]
			if st == nil {
				if len(streams) >= streamLimit {
					p.sink.tlsBudgetDrops.Add(1)
					if !quarantine(key) {
						return
					}
					continue
				}
				st = newTLSStream(p, rec, budget, &readers)
				streams[key] = st
			}
			st.lastSeen = time.Now()
			st.feed(rec)
			if st.write.lagged.Load() || st.read.lagged.Load() {
				p.sink.tlsLagDrops.Add(1)
				if !quarantine(key) {
					return
				}
			}
		}
	}
}

// tlsStream fans one eBPF-observed SSL connection out into its two directional
// byte streams (mirroring how AF_PACKET hands the TCP reassembler two
// gopacket.Flow directions). Both directions share one connID, so request and
// response pair through the same p.conns/p.flows key.
//
// Dispatch is by content-sniff (consumeSniffedID / sniffTLS), NOT by port:
// the synthetic connID has no real port, so the AF_PACKET port dispatch would
// send everything to HTTP. The request/response role
// is taken from the stream's content (Postgres/Redis message direction, HTTP
// self-detection) so capture works whether the traced process is the CLIENT
// or the SERVER — e.g. hooking a CNPG Postgres server's OpenSSL captures every
// client's queries decrypted regardless of the client's TLS library. The
// write/read direction is only a fallback hint for the few message bytes that
// are ambiguous between the two directions.
type tlsStream struct {
	write, read *chanPipe
	lastSeen    time.Time
}

func newTLSStream(p *pipeline, rec ebpf.TLSRecord, budget *tlsByteBudget, readers *sync.WaitGroup) *tlsStream {
	// Give each unresolved stream a private pairing key independent of the
	// thread and without leaking the SSL pointer or folding it into a port.
	var c connID
	if rec.SrcIP != "" && rec.DstIP != "" {
		c = connID{
			srcIP:   rec.SrcIP,
			dstIP:   rec.DstIP,
			srcPort: int(rec.SrcPort),
			dstPort: int(rec.DstPort),
		}
	} else {
		c = connID{
			srcIP: "pid:" + strconv.FormatUint(uint64(rec.PID), 10),
			dstIP: "tls-peer:" + strconv.FormatUint(p.seq.Add(1), 36),
		}
	}
	st := &tlsStream{write: newChanPipe(64, budget), read: newChanPipe(64, budget)}
	key := c.key()
	p.addPairingStream(key, false)
	p.addPairingStream(key, false)
	// Both readers belong to this SSL object. Keep their HTTP/2 state
	// independent of AF_PACKET bindings and other SSL objects.
	h2 := p.newH2Pair(c)
	consume := func(c connID, pipe *chanPipe, isWrite bool, side int) {
		d := &h2Direction{pair: h2, side: side}
		defer d.finish()
		defer p.removePairingStream(key, false)
		defer pipe.discard()
		p.consumeSniffedStream(c, pipe, isWrite, d)
	}
	reversed := connID{srcIP: c.dstIP, dstIP: c.srcIP, srcPort: c.dstPort, dstPort: c.srcPort}
	readers.Go(func() { consume(c, st.write, true, 0) })
	readers.Go(func() { consume(reversed, st.read, false, 1) })
	return st
}

// consumeSniffedID dispatches one direction of a stream to the right
// dissector by sniffing its opening bytes instead of its port. Used by two
// callers with no usable port to key on: the eBPF TLS path above (decrypted
// records carry a synthetic connID) and, from pipeline.go's consumeStreamID,
// the AF_PACKET fallback for a well-known protocol remapped onto a
// non-standard port. isRequest is the direction hint (see tlsStream doc for
// the eBPF case; consumeStreamID derives it from the ephemeral/higher-port
// heuristic instead) — sniffTLS only falls back to it for the handful of
// message types ambiguous from content alone.
func (p *pipeline) consumeSniffedID(c connID, r io.Reader, isRequest bool) {
	p.consumeSniffedStream(c, r, isRequest, nil)
}

func (p *pipeline) consumeSniffedStream(c connID, r io.Reader, isRequest bool, h2 *h2Direction) {
	wire := tcpHTTPWireReader(r)
	if wire != nil {
		r = wire
		h2 = wire.stream.h2
	}
	br := bufio.NewReaderSize(r, httpReadBuffer)
	if (wire != nil || h2 != nil) && p.sniffHTTP2(br, wire, h2) {
		return
	}
	proto, req := sniffTLS(br, isRequest)
	if proto == api.ProtocolRedis {
		// An array may be either a command or a reply. A queued request
		// supplies stronger direction evidence than the array marker.
		if first, _ := br.Peek(1); len(first) == 1 && first[0] == '*' {
			req = isRequest
			queued := false
			p.mu.Lock()
			if cs := p.conns[c.key()]; cs != nil && len(cs.reqs) > 0 && cs.reqs[0].protocol == api.ProtocolRedis {
				src, _ := c.endpoints()
				req = cs.reqs[0].src.IP == src.IP && cs.reqs[0].src.Port == src.Port
				queued = true
			}
			p.mu.Unlock()
			// TLS direction is process-relative. When no request is queued,
			// recognize commands even if the capture is on the server side.
			if !queued && h2 != nil && wire == nil && redisArrayStartsCommand(br) {
				req = true
			}
		}
	}
	switch proto {
	case api.ProtocolPostgres:
		p.consumePostgresID(c, br, req)
	case api.ProtocolRedis:
		p.consumeRedisID(c, br, req, api.ProtocolRedis)
	case api.ProtocolAMQP:
		p.consumeAMQPID(c, br, req)
	default:
		// HTTP self-detects request vs. response from its own first bytes
		// (consumeHTTPID's "HTTP/" peek), and cleanly discards anything it
		// can't parse — so it is also the safe fallback for unrecognized data.
		p.consumeHTTPWithTiming(c, br, wire, br)
	}
}

// redisArrayStartsCommand recognizes common command names without consuming
// bytes or waiting for the rest of a potentially large array.
func redisArrayStartsCommand(br *bufio.Reader) bool {
	for n := 1; n <= 128; n++ {
		b, err := br.Peek(n)
		if err != nil {
			return false
		}
		first := strings.Index(string(b), "\r\n")
		if first < 0 {
			continue
		}
		count, err := strconv.Atoi(string(b[1:first]))
		if err != nil || count <= 0 {
			return false
		}
		if len(b) <= first+2 {
			continue
		}
		if b[first+2] != '$' {
			return false
		}
		second := strings.Index(string(b[first+2:]), "\r\n")
		if second < 0 {
			continue
		}
		start := first + 2 + second + 2
		length, err := strconv.Atoi(string(b[first+3 : first+2+second]))
		if err != nil || length < 1 || length > 32 {
			return false
		}
		if len(b) < start+length+2 {
			continue
		}
		if string(b[start+length:start+length+2]) != "\r\n" {
			return false
		}
		switch strings.ToUpper(string(b[start : start+length])) {
		case "PING", "GET", "SET", "MGET", "MSET", "DEL", "EXISTS", "INCR", "TTL", "AUTH", "HELLO", "SELECT", "SUBSCRIBE", "PSUBSCRIBE", "SSUBSCRIBE", "UNSUBSCRIBE", "PUNSUBSCRIBE", "SUNSUBSCRIBE", "PUBLISH", "SPUBLISH", "LRANGE", "HGET", "HGETALL", "HSET", "SCAN", "MULTI", "EXEC", "QUIT", "COMMAND", "CLIENT", "CONFIG", "INFO", "EVAL", "EVALSHA":
			return true
		}
		return false
	}
	return false
}

// sniffTLS peeks the head of a decrypted stream and returns the L7 protocol
// plus whether this direction is the request side. Peek-only: the bytes stay
// buffered for the dissector. Role is taken from content for the unambiguous
// client markers (a Postgres StartupMessage/SSLRequest or an AMQP protocol
// header can only be the client), otherwise from dirHint.
func sniffTLS(br *bufio.Reader, dirHint bool) (api.Protocol, bool) {
	first, _ := br.Peek(1)
	if len(first) == 0 {
		return api.ProtocolHTTP, dirHint
	}
	switch first[0] {
	case '*':
		return api.ProtocolRedis, true
	case '$', '>', '~', '%', '_', '#', ',', '(', '=':
		return api.ProtocolRedis, dirHint
	case '+', '-', ':':
		return api.ProtocolRedis, false
	}
	// AMQP client opens with the literal 8-byte protocol header.
	if first[0] == 'A' {
		if b, _ := br.Peek(4); len(b) == 4 && string(b) == "AMQP" {
			return api.ProtocolAMQP, true
		}
	}
	var b []byte
	if first[0] == 0 || first[0] == amqpFrameMethod {
		b, _ = br.Peek(8)
	} else if isPGTypeByte(first[0]) {
		b, _ = br.Peek(2)
	}
	if len(b) == 8 && b[0] == amqpFrameMethod {
		if header, _ := br.Peek(11); len(header) == 11 {
			size := binary.BigEndian.Uint32(header[3:7])
			channel := binary.BigEndian.Uint16(header[1:3])
			class := binary.BigEndian.Uint16(header[7:9])
			method := binary.BigEndian.Uint16(header[9:11])
			if size >= 4 && size <= amqpMaxFrame && (channel == 0) == (class == amqpClassConnection) {
				if class == amqpClassConnection && method == 10 { // broker's Connection.Start
					return api.ProtocolAMQP, false
				}
				if class == amqpClassConnection && (method == 11 || method == 21) { // client SASL
					return api.ProtocolAMQP, true
				}
				if name, _ := amqpMethodName(class, method); name != "" {
					return api.ProtocolAMQP, dirHint
				}
			}
		}
	}
	if len(b) >= 8 {
		// Postgres untyped StartupMessage/SSLRequest: [int32 len][int32 code],
		// code 0x00030000 (protocol 3.0), 80877103 (SSLRequest) or 80877102
		// (CancelRequest). len's high byte is 0 for any realistic size.
		if b[0] == 0x00 {
			switch binary.BigEndian.Uint32(b[4:8]) {
			case 0x00030000, 80877103, 80877102:
				return api.ProtocolPostgres, true // only the client sends these
			}
		}
	}
	if len(b) >= 2 {
		// Postgres typed message (either direction, e.g. mid-stream capture):
		// an ASCII type byte followed by an int32 length whose high byte is 0.
		// The b[1]==0x00 guard rejects HTTP methods ("GET ", "POST").
		if isPGTypeByte(b[0]) && b[1] == 0x00 {
			// Prefer the role the type byte itself implies (frontend vs
			// backend) — this is what makes SERVER-side capture work: the
			// server's SSL_write carries backend messages (R/K/Z/T...) so it's
			// the response side even though it's the "write" direction. Fall
			// back to dirHint only for the bytes shared by both directions.
			if role, ok := pgRole(b[0]); ok {
				return api.ProtocolPostgres, role
			}
			return api.ProtocolPostgres, dirHint
		}
	}
	return api.ProtocolHTTP, dirHint
}

// isPGTypeByte reports whether b is a PostgreSQL message type byte we key on
// (frontend Q/P/B/E/D/C/S/X + backend R/S/K/Z/T/D/C/E/I/N), used only as a
// weak signal alongside the length-high-byte==0 check.
func isPGTypeByte(b byte) bool {
	switch b {
	case 'Q', 'P', 'B', 'E', 'D', 'C', 'S', 'X', 'R', 'K', 'Z', 'T', 'I', 'N':
		return true
	default:
		return false
	}
}

// pgRole classifies a Postgres message type byte as request (frontend) or
// response (backend) when it is unambiguous. Several bytes are shared by both
// directions (D=Describe/DataRow, C=Close/CommandComplete, S=Sync/
// ParameterStatus, E=Execute/ErrorResponse) — for those ok is false and the
// caller keeps the direction hint. The first message on a fresh connection is
// always unambiguous (client: StartupMessage/Query; server: Authentication
// 'R'), so a connection captured from its start is oriented correctly on both
// directions regardless of whether the client or the server process is traced.
func pgRole(b byte) (isRequest bool, ok bool) {
	switch b {
	case 'Q', 'P', 'B', 'X': // Query, Parse, Bind, Terminate — frontend only
		return true, true
	case 'R', 'K', 'Z', 'T', 'I', 'N': // Auth, BackendKeyData, ReadyForQuery, RowDescription, EmptyQuery, NoticeResponse — backend only
		return false, true
	default: // D/C/S/E shared, or not classified
		return false, false
	}
}

func (st *tlsStream) feed(rec ebpf.TLSRecord) {
	if len(rec.Data) == 0 {
		return
	}
	switch rec.Direction {
	case ebpf.TLSDirWrite:
		st.write.push(rec.Data)
	case ebpf.TLSDirRead:
		st.read.push(rec.Data)
	}
}

func (st *tlsStream) close() {
	st.write.Close()
	st.read.Close()
}

func (st *tlsStream) fail() {
	st.write.lagged.Store(true)
	st.read.lagged.Store(true)
	st.close()
}

var errTLSCaptureGap = errors.New("decrypted TLS capture gap")

// chanPipe is a bounded, non-blocking io.Reader fed by discrete []byte chunks.
// Standard io.Pipe blocks the writer until a reader drains it; here the writer
// (the eBPF ring-buffer drain loop, indirectly) must never block on a
// slow/stuck dissector goroutine.
//
// On overflow it does NOT drop an interior chunk: for a byte-stream dissector a
// hole in the middle desyncs the parser and yields garbled entries for the rest
// of the connection. Instead the pipe marks itself lagged and, once the
// already-buffered chunks drain, Read reports capture loss — a truncated
// prefix beats corruption. (sink.go's emit() can drop whole entries because
// each is self-contained; a stream chunk is not.)
type chanPipe struct {
	mu        sync.Mutex
	ch        chan []byte
	closed    chan struct{}
	done      bool
	lagged    atomic.Bool
	buf       []byte
	bufCharge int
	budget    *tlsByteBudget
}

func newChanPipe(size int, budget ...*tlsByteBudget) *chanPipe {
	var b *tlsByteBudget
	if len(budget) > 0 {
		b = budget[0]
	}
	return &chanPipe{ch: make(chan []byte, size), closed: make(chan struct{}), budget: b}
}

// push appends a chunk without ever blocking. If the buffer is full the pipe
// marks itself lagged (rather than dropping an interior chunk, which would
// desync the stream parser); Read then reports loss once the buffered chunks
// drain. Single-writer: only the consumeTLS goroutine calls push per pipe.
func (c *chanPipe) push(b []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.done {
		return
	}
	if c.lagged.Load() {
		return
	}
	if c.budget != nil && !c.budget.reserve(len(b)) {
		c.lagged.Store(true)
		if !c.done {
			c.done = true
			close(c.closed)
		}
		return
	}
	select {
	case c.ch <- b:
	default:
		if c.budget != nil {
			c.budget.release(len(b))
		}
		c.lagged.Store(true)
		c.done = true
		close(c.closed)
	}
}

func (c *chanPipe) Read(p []byte) (int, error) {
	for {
		c.mu.Lock()
		if len(c.buf) > 0 {
			n := copy(p, c.buf)
			if n == len(c.buf) {
				if c.budget != nil {
					c.budget.release(c.bufCharge)
				}
				c.buf = nil
				c.bufCharge = 0
			} else {
				c.buf = c.buf[n:]
			}
			c.mu.Unlock()
			return n, nil
		}
		c.mu.Unlock()
		// Prefer draining a buffered chunk over observing lag/close, so the
		// already-enqueued prefix is always delivered in full.
		select {
		case b := <-c.ch:
			c.mu.Lock()
			c.buf, c.bufCharge = b, len(b)
			c.mu.Unlock()
			continue
		default:
		}
		if c.lagged.Load() {
			return 0, errTLSCaptureGap
		}
		select {
		case b := <-c.ch:
			c.mu.Lock()
			c.buf, c.bufCharge = b, len(b)
			c.mu.Unlock()
		case <-c.closed:
			// A writer may have queued a final chunk before Close won the
			// blocking select. Deliver that prefix before returning EOF.
			select {
			case b := <-c.ch:
				c.mu.Lock()
				c.buf, c.bufCharge = b, len(b)
				c.mu.Unlock()
			default:
				if c.lagged.Load() {
					return 0, errTLSCaptureGap
				}
				return 0, io.EOF
			}
		}
	}
}

// Close unblocks any in-progress or future Read with io.EOF. Safe to call
// more than once.
func (c *chanPipe) Close() {
	c.mu.Lock()
	if c.done {
		c.mu.Unlock()
		return
	}
	c.done = true
	close(c.closed)
	c.mu.Unlock()
}

// discard is called by the reader owner after its parser returns.
func (c *chanPipe) discard() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.done {
		c.done = true
		close(c.closed)
	}
	if c.budget != nil {
		if c.bufCharge > 0 {
			c.budget.release(c.bufCharge)
		}
	}
	c.buf = nil
	c.bufCharge = 0
	for {
		select {
		case b := <-c.ch:
			if c.budget != nil {
				c.budget.release(len(b))
			}
		default:
			return
		}
	}
}
