package worker

import (
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/tcpassembly"
	"github.com/google/gopacket/tcpassembly/tcpreader"
	"github.com/pablocolson/k8shark/internal/config"
	"github.com/pablocolson/k8shark/pkg/api"
)

// Well-known service ports used to pick a TCP dissector.
const (
	redisPort = 6379
	pgPort    = 5432
	amqpPort  = 5672
	dnsPort   = 53
	mysqlPort = 3306
	mongoPort = 27017
	kafkaPort = 9092
)

// pipeline turns reassembled TCP streams and UDP datagrams into paired L7
// entries. It owns the request/response correlation state, including the
// shared FIFO used by request-ordered protocols.
type pipeline struct {
	scopeEpoch  uint64
	captureOpts Options
	sink        *sink
	node        string
	nodeIP      string
	log         *slog.Logger

	seq          *atomic.Uint64
	scopeReaders sync.WaitGroup

	mu         sync.Mutex
	conns      map[connTuple]*connState // request/response pairing, keyed by canonical conn
	dns        map[dnsPairKey]*dnsPending
	mongo      map[reqKey]*mongoPending // MongoDB pairing, keyed by conn+requestID (see dissect_mongo.go)
	kafka      map[reqKey]*kafkaPending // Kafka pairing, keyed by conn+correlationID (see dissect_kafka.go)
	maxPending int                      // per-map cap, set before capture starts

	// Bytes retained by the four maps above and their cap (see budget.go).
	pendingBytes, pendingBudget int64
	// While set in the future, new DNS queries only pair with a reply echoing
	// their question: a refused or evicted query may share their transaction ID.
	dnsStrictUntil        time.Time
	dnsUntimedStrictUntil time.Time // wall-clock deadline for eviction by untimestamped queries
	// Recently expired DNS keys remain ambiguous for one unanswered timeout.
	dnsExpired map[dnsPairKey]time.Time

	// Live dissectors keep a pairing quarantine even if the bounded pending
	// map evicts the connection. AF_PACKET directions also suppress TLS retries.
	pairingStreams map[connTuple]*pairingStream

	h2Mu    sync.Mutex
	h2Pairs map[connTuple]*h2Pair
	h2Slots chan struct{}

	flowMu sync.Mutex
	flows  map[connTuple]*flowState // generic L4 flow accounting, keyed by canonical conn

	// respPorts maps a RESP (Redis wire protocol) port to the protocol label it
	// should be emitted under (redis|valkey). Defaults to {6379: redis}.
	respPorts map[int]api.Protocol

	// amqpPorts is the set of ports carrying AMQP 0-9-1 (RabbitMQ). Defaults to
	// {5672: true}.
	amqpPorts map[int]bool

	memcachedPorts map[int]bool // extra Memcached text dispatch ports

	// Capture-depth bounds (per direction). Defaults from config; overridden by
	// applyCaptureOpts from the worker Options.
	captureBodies bool
	bodyCap       int // max body bytes per direction
	rawCap        int // max raw hex bytes per direction (<0 disables raw capture)
	headerHexCap  int // max L2/L3/L4 header hexdump bytes

	// redactHeaders scrubs credential-bearing HTTP header values, query
	// params and RESP auth command arguments (the raw hex view is separate —
	// disable it via rawCap < 0 for full scrubbing).
	redactHeaders bool

	// redactPGParams replaces every Postgres Bind parameter value with
	// [REDACTED] (see pgResponses' 'E' case) when set. Unlike redactHeaders,
	// this defaults off: Bind params are positional wire values with no
	// name attached, so there's no way to redact just the sensitive ones —
	// only a blanket replace-everything is possible, which throws away
	// query-value visibility that's usually the whole point of watching
	// Postgres traffic. Opt in when queries in your cluster do carry
	// unparameterized secrets in bind values.
	redactPGParams bool

	// essentialHeadersOnly drops other headers at the source (see profile.go).
	essentialHeadersOnly bool
}

func newPipeline(s *sink, node, nodeIP string, log *slog.Logger) *pipeline {
	return &pipeline{
		sink:           s,
		node:           node,
		nodeIP:         nodeIP,
		log:            log,
		seq:            &s.seq,
		conns:          map[connTuple]*connState{},
		dns:            map[dnsPairKey]*dnsPending{},
		dnsExpired:     map[dnsPairKey]time.Time{},
		mongo:          map[reqKey]*mongoPending{},
		kafka:          map[reqKey]*kafkaPending{},
		maxPending:     defaultMaxPending,
		pendingBudget:  config.DefaultPendingBudgetBytes,
		flows:          map[connTuple]*flowState{},
		pairingStreams: map[connTuple]*pairingStream{},
		h2Pairs:        make(map[connTuple]*h2Pair),
		h2Slots:        make(chan struct{}, h2MaxConnections),
		respPorts:      map[int]api.Protocol{redisPort: api.ProtocolRedis},
		amqpPorts:      map[int]bool{amqpPort: true},
		captureBodies:  true,
		bodyCap:        config.DefaultBodyCaptureBytes,
		rawCap:         config.DefaultRawCaptureBytes,
		headerHexCap:   config.DefaultHeaderHexBytes,
	}
}

func (p *pipeline) emit(e *api.Entry) {
	if scope := p.sink.scope; scope != nil {
		if !scope.lease.Load().allows(p.scopeEpoch, time.Now()) {
			return
		}
		e.CaptureEpoch = p.scopeEpoch
	}
	p.sink.emit(e)
}

// applyCaptureOpts overrides the capture-depth bounds from the worker Options.
// A BodyBytes/RawBytes of 0 keeps the default; a negative RawBytes disables raw
// capture entirely.
func (p *pipeline) applyCaptureOpts(opts Options) {
	p.captureBodies = opts.CaptureBodies
	p.redactHeaders = opts.RedactHeaders
	p.redactPGParams = opts.RedactPGParams
	if opts.BodyBytes > 0 {
		p.bodyCap = opts.BodyBytes
	}
	if opts.PendingBudgetBytes > 0 {
		p.pendingBudget = opts.PendingBudgetBytes
	}
	p.essentialHeadersOnly = opts.CaptureHeaders == HeadersEssential
	if opts.entryTrim().raw {
		p.headerHexCap = 0
	}
	switch {
	case opts.RawBytes < 0:
		p.rawCap = -1
	case opts.RawBytes > 0:
		p.rawCap = opts.RawBytes
	}
}

// connState holds requests awaiting their response on one TCP connection.
// HTTP/1.x, RESP and the Postgres protocol are all request-ordered per
// connection, so FIFO pairing is correct.
type connState struct {
	reqs     []*pendingReq
	unsynced string
}

type pairingStream struct {
	refs, afPacket int
	unsynced       string
}

type pendingReq struct {
	protocol           api.Protocol
	req                api.Payload
	src, dst           api.Endpoint
	ts                 time.Time
	wireStart, wireEnd time.Time

	// filled reports whether req is complete. Every dissector but HTTP builds
	// the whole payload before enqueueing it, so it lands here already filled;
	// consumeHTTPID reserves its slot before reading the request body (see
	// reserveRequest) and flips this in fillRequest once the body is in. resp
	// is the hand-off in the other direction: a response that arrived while
	// this slot was still unfilled is parked here for the request goroutine to
	// emit. Both fields are guarded by pipeline.mu — the request goroutine
	// writes them, the response goroutine reads/writes them.
	filled         bool
	resp           *pendingResp
	unpairedReason string
	charge         int // bytes counted against the pending budget while queued
}

// pendingResp is a response that reached completeResponse before its own
// request's body finished being read, parked on the pending request for the
// request goroutine to emit (see completeResponse / fillRequest).
type pendingResp struct {
	payload            api.Payload
	statusCode         int
	status             string
	firstByte          time.Time
	wireStart, wireEnd time.Time
	finished           time.Time
	stream             *httpStreamCapture
}

// reqBacklogCap bounds the per-connection pending-request queue.
const reqBacklogCap = 1024

const (
	pairingBacklog   = "request backlog overflow"
	pairingExpired   = "pending request expired"
	pairingEvicted   = "pending connection evicted"
	pairingNoRequest = "no request observed"
)

// enqueueRequest records a request awaiting its response and flags the
// connection as L7-dissected.
//
// Dissectors that flag the connection themselves (the Mongo, Kafka and
// DNS-over-TCP paths hoist markL7 out of their parse loop; consumeHTTPID calls
// it per request but also reserves its pending slot early) call
// enqueueRequestOnly instead. Note that hoisting markL7 out of a parse loop is
// only safe for connections that don't sit idle: flushFlows reaps an idle flow
// regardless of its l7 flag, and a flow recreated after that reap needs
// re-flagging — see the comment on the markL7 call in consumeHTTPID.
func (p *pipeline) enqueueRequest(key connTuple, proto api.Protocol, req api.Payload, src, dst api.Endpoint) {
	p.enqueueRequestOnly(key, proto, req, src, dst)

	// Flag this connection as L7-dissected so the generic L4 flow tracker does
	// not also emit a redundant flow entry for it.
	p.markL7(key)
}

// enqueueRequestOnly is enqueueRequest without the markL7 call — for callers
// that flag the connection themselves. It must never be called while holding
// flowMu (markL7 takes flowMu, and flowMu must never nest inside mu).
func (p *pipeline) enqueueRequestOnly(key connTuple, proto api.Protocol, req api.Payload, src, dst api.Endpoint) {
	p.appendPending(key, &pendingReq{protocol: proto, req: req, src: src, dst: dst, ts: time.Now(), filled: true})
}

// reserveRequest enqueues a request whose payload is not complete yet and
// returns the slot, to be completed with fillRequest.
//
// It exists because of a reassembly-ordering hazard that a "wait a moment for
// the request to show up" retry in completeResponse cannot fix. A
// tcpreader.ReaderStream releases the assembler as soon as its reader asks for
// bytes it doesn't have yet, so once an HTTP request body spans more than one
// reassembly the assembler is free to hand the *response* direction its data
// while this goroutine is still blocked inside readHTTPBody. The response
// goroutine then reaches completeResponse first — and the request it is
// looking for cannot possibly be enqueued until that goroutine returns and
// lets the assembler feed the request direction again. Enqueueing after the
// body was read therefore doesn't just race: it drops the response, and any
// retry there would sleep through a state that provably cannot change.
// Reserving the slot the moment the request line and headers are parsed closes
// the window entirely, with no sleeping and no throughput cost.
func (p *pipeline) reserveRequest(key connTuple, req api.Payload, src, dst api.Endpoint, wireStart time.Time) *pendingReq {
	pr := &pendingReq{protocol: api.ProtocolHTTP, req: req, src: src, dst: dst, ts: time.Now(), wireStart: wireStart}
	p.appendPending(key, pr)
	return pr
}

// fillRequest completes a slot taken by reserveRequest with the fields only
// knowable once the body has been read, and returns the response that arrived
// in the meantime, if any — completeResponse already popped the request in that
// case, so the caller owns pr outright and must emit the pair itself.
func (p *pipeline) fillRequest(key connTuple, pr *pendingReq, body httpBody, trailers http.Header, raw *api.RawView, wireEnd time.Time) *pendingResp {
	p.mu.Lock()
	body.apply(&pr.req, trailers)
	pr.req.Raw = raw
	if body.state != api.HTTPBodyIncomplete {
		pr.wireEnd = wireEnd
		setHTTPPhase(&pr.req.HTTP.UploadMs, pr.wireStart, pr.wireEnd)
	}
	pr.filled = true
	resp := pr.resp
	pr.resp = nil
	reason := pr.unpairedReason
	// A charged slot is still queued, so its body now counts too.
	var retired []*pendingReq
	if pr.charge > 0 {
		if n := len(body.preview) + rawBytes(raw) + mapBytes(pr.req.HTTP.Trailers); p.reservePendingLocked(n) {
			pr.charge += n
		} else if cs := p.conns[key]; cs != nil {
			retired = p.invalidatePairingLocked(key, cs, pairingBudget)
		}
	}
	p.mu.Unlock()
	if reason != "" {
		p.emitUnpairedRequest(pr, reason, p.snapshotL4(key))
	}
	p.emitUnpairedRequests(key, retired, pairingBudget)
	return resp
}

// appendPending queues pr on its connection, bounding both the per-connection
// backlog and the map itself.
func (p *pipeline) appendPending(key connTuple, pr *pendingReq) {
	charge := pendingOverhead + payloadBytes(&pr.req) // pr is not shared yet
	p.mu.Lock()
	if reason := p.unsyncedLocked(key); reason != "" {
		p.mu.Unlock()
		p.emitUnpairedRequests(key, []*pendingReq{pr}, reason)
		return
	}
	cs := p.conns[key]
	if cs == nil {
		cs = &connState{}
		p.conns[key] = cs
	}
	// No room for this request: its reply could no longer be told apart from
	// the replies to the queued ones, so the whole connection stops pairing.
	if !p.reservePendingLocked(charge) {
		retired := append(p.invalidatePairingLocked(key, cs, pairingBudget), pr)
		p.mu.Unlock()
		p.emitUnpairedRequests(key, retired, pairingBudget)
		return
	}
	pr.charge = charge
	// PipelineDepth = requests already outstanding ahead of this one. Set through
	// the shared *RedisDetail pointer under the lock (before the pending request
	// becomes visible to the response goroutine) so it is race-free.
	if pr.req.Redis != nil {
		pr.req.Redis.PipelineDepth = len(cs.reqs)
	}
	cs.reqs = append(cs.reqs, pr)
	if len(cs.reqs) > reqBacklogCap {
		retired := p.invalidatePairingLocked(key, cs, pairingBacklog)
		p.mu.Unlock()
		p.emitUnpairedRequests(key, retired, pairingBacklog)
		return
	}
	if len(p.conns) > p.maxPending {
		for evictedKey, evicted := range p.conns {
			retired := p.invalidatePairingLocked(evictedKey, evicted, pairingEvicted)
			delete(p.conns, evictedKey)
			p.mu.Unlock()
			p.emitUnpairedRequests(evictedKey, retired, pairingEvicted)
			return
		}
	}
	p.mu.Unlock()
}

func (p *pipeline) unsyncedLocked(key connTuple) string {
	if stream := p.pairingStreams[key]; stream != nil && stream.unsynced != "" {
		return stream.unsynced
	}
	if cs := p.conns[key]; cs != nil {
		return cs.unsynced
	}
	return ""
}

// No protocol-independent way exists to tell which reply comes after a hole.
// Retire the entire queue and keep its capture stream unpaired until it ends.
func (p *pipeline) invalidatePairingLocked(key connTuple, cs *connState, reason string) []*pendingReq {
	retired := cs.reqs
	cs.reqs = nil
	for _, pr := range retired {
		p.releasePendingLocked(&pr.charge)
	}
	if stream := p.pairingStreams[key]; stream != nil {
		stream.unsynced = reason
		delete(p.conns, key)
	} else {
		cs.unsynced = reason
	}
	return retired
}

// completeResponsePairRetries/Delay bound how long completeResponse waits for
// a request that hasn't been enqueued *yet*. The eBPF TLS path
// (tls_pipeline.go) needs it: consumeTLS feeds both directions back-to-back
// from in-memory records with no real network delay between them, so its two
// independently-scheduled per-direction goroutines can legitimately race —
// completeResponse observed before the matching enqueueRequest — dropping
// every entry on that connection. This bounded retry (worst case ~8ms) closes
// that race.
//
// It is applied ONLY to connections that are not known to be AF_PACKET-fed
// (see pipeline.pairingStreams), for two independent reasons.
//
// First, waiting there does not work. The one genuine ordering hazard on
// AF_PACKET — the response direction overtaking a request goroutine that is
// still reading its body — is a hazard the wait provably cannot resolve, since
// the request direction is blocked on a reassembler this very goroutine is
// holding up; that window is closed structurally instead, by reserving the
// pending slot before the body is read (see reserveRequest).
//
// Second, with that window closed, an empty pending queue on AF_PACKET is not
// a race at all, it is the normal answer — purgePending just dropped
// everything after a lost segment (see lossReader), capture started
// mid-connection on a keep-alive (routine at DaemonSet start), the client sent
// a bare MySQL COM_QUIT, or the request direction is simply not visible from
// this node. Sleeping 4x2ms on every one of those caps the affected direction
// at ~125 messages/second, and because the sleeping goroutine is the one
// draining a tcpassembly ReaderStream, that back-pressure propagates into the
// reassembler and shows up as page exhaustion and silently truncated streams —
// a far worse failure than marking the unpairable response the wait was never
// going to find anyway.
const (
	completeResponsePairRetries = 4
	completeResponsePairDelay   = 2 * time.Millisecond
)

func (p *pipeline) addPairingStream(key connTuple, afPacket bool) {
	p.mu.Lock()
	stream := p.pairingStreams[key]
	if stream == nil {
		stream = &pairingStream{}
		p.pairingStreams[key] = stream
	}
	stream.refs++
	if afPacket {
		stream.afPacket++
	}
	p.mu.Unlock()
}

func (p *pipeline) removePairingStream(key connTuple, afPacket bool) {
	p.mu.Lock()
	stream := p.pairingStreams[key]
	stream.refs--
	if afPacket {
		stream.afPacket--
	}
	if stream.refs == 0 {
		delete(p.pairingStreams, key)
	}
	p.mu.Unlock()
}

// peekPendingMethod returns the HTTP method of the oldest pending request on
// key without consuming it (completeResponse does the actual pop once the
// full response is parsed). Returns "" if there is no pending request yet
// (e.g. capture started mid-response), in which case http.ReadResponse falls
// back to its nil-request/GET behavior, matching prior behavior.
func (p *pipeline) peekPendingMethod(key connTuple) (method string, unsynced bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.unsyncedLocked(key) != "" {
		return "", true
	}
	if cs := p.conns[key]; cs != nil && len(cs.reqs) > 0 {
		return cs.reqs[0].req.Method, false
	}
	return "", false
}

// peekPendingRequest returns a copy of the oldest pending request's payload on
// key without consuming it, for dissectors whose response framing depends on
// what was asked (a MySQL COM_STMT_PREPARE reply, a Postgres simple query
// spanning several statements). ok=false when nothing is pending yet.
func (p *pipeline) peekPendingRequest(key connTuple) (req api.Payload, ok bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if cs := p.conns[key]; cs != nil && len(cs.reqs) > 0 {
		return cs.reqs[0].req, true
	}
	return api.Payload{}, false
}

// isInterimStatus reports whether code is a 1xx informational response (100
// Continue, 103 Early Hints, ...). 101 Switching Protocols is excluded: it is
// the final response to its Upgrade request (and ends HTTP framing on the
// connection), not an interim one to be skipped.
func isInterimStatus(code int) bool {
	return code >= 100 && code <= 199 && code != http.StatusSwitchingProtocols
}

// completeResponse pairs a response with the oldest pending request on the same
// connection and emits the finished entry.
//
// FIFO is exact for these protocols in lossless capture. Detected holes in
// the request queue disable pairing; undetected wire or dissector loss can
// still shift the queue.
//
// HTTP supplies its byte boundaries through completeTimedResponse instead.
func (p *pipeline) completeResponse(flow responseFlow, resp api.Payload, statusCode int, status string, firstByteTime time.Time) {
	p.completeTimedResponse(flow, pendingResp{payload: resp, statusCode: statusCode, status: status, firstByte: firstByteTime})
}

func (p *pipeline) completeTimedResponse(flow responseFlow, resp pendingResp) {
	key := flow.key
	var pr *pendingReq
	for attempt := 0; ; attempt++ {
		p.mu.Lock()
		if reason := p.unsyncedLocked(key); reason != "" {
			p.mu.Unlock()
			p.emitUnpairedResponse(flow, resp, reason)
			return
		}
		cs := p.conns[key]
		if cs != nil && len(cs.reqs) > 0 {
			pr = cs.reqs[0]
			cs.reqs[0] = nil
			cs.reqs = cs.reqs[1:]
			p.releasePendingLocked(&pr.charge)
			if !pr.filled {
				// The request goroutine reserved this slot but is still reading
				// the body (see reserveRequest), so pr.req isn't complete and
				// isn't ours to read. Park the response on it instead: that
				// goroutine emits the pair as soon as fillRequest hands this
				// back to it. Waiting here would be worse than useless — the
				// request direction usually cannot make progress until this
				// goroutine returns to the reassembler.
				pr.resp = &resp
				p.mu.Unlock()
				return
			}
			p.mu.Unlock()
			break
		}
		// Nothing pending. Whether that is a race worth waiting out or just an
		// unpairable response depends on which capture path fed this connection
		// — read under the same lock we already hold.
		stream := p.pairingStreams[key]
		waitForPair := stream == nil || stream.afPacket == 0
		p.mu.Unlock()
		if !waitForPair || attempt >= completeResponsePairRetries {
			p.emitUnpairedResponse(flow, resp, pairingNoRequest)
			return
		}
		time.Sleep(completeResponsePairDelay)
	}

	p.emitPair(key, pr, resp)
}

func (p *pipeline) emitUnpairedRequests(key connTuple, reqs []*pendingReq, reason string) {
	if len(reqs) == 0 {
		return
	}
	l4 := p.snapshotL4(key)
	for _, pr := range reqs {
		p.mu.Lock()
		if !pr.filled {
			// The HTTP reader still owns the body; let it emit when ready.
			pr.unpairedReason = reason
			p.mu.Unlock()
			continue
		}
		p.mu.Unlock()
		p.emitUnpairedRequest(pr, reason, l4)
	}
}

func (p *pipeline) emitUnpairedRequest(pr *pendingReq, reason string, l4 *api.L4Info) {
	p.emit(&api.Entry{
		ID: p.sink.nextEntryID(), Protocol: pr.protocol,
		Timestamp: requestTimestamp(pr), Node: p.node, NodeIP: p.nodeIP,
		Source: pr.src, Destination: pr.dst, Request: pr.req, Status: "warning",
		Pairing: api.PairingUnpairedRequest, PairingReason: reason,
		TraceID: correlationID(pr.req.Headers), L4: l4,
	})
}

func (p *pipeline) emitUnpairedResponse(flow responseFlow, resp pendingResp, reason string) {
	p.publishHTTPResponse(resp, func(resp pendingResp) *api.Entry {
		return p.unpairedResponse(flow, resp, reason)
	})
}

func (p *pipeline) unpairedResponse(flow responseFlow, resp pendingResp, reason string) *api.Entry {
	ts := resp.wireStart
	if ts.IsZero() {
		ts = resp.firstByte
	}
	if ts.IsZero() {
		ts = time.Now()
	}
	return &api.Entry{
		ID: p.sink.nextEntryID(), Protocol: flow.protocol,
		Timestamp: ts, Node: p.node, NodeIP: p.nodeIP,
		Source: flow.client, Destination: flow.server, Response: resp.payload, StatusCode: resp.statusCode, Status: resp.status,
		Pairing: api.PairingUnpairedResponse, PairingReason: reason, L4: p.snapshotL4(flow.key),
	}
}

// emitPair builds and emits the finished entry for an already-paired
// request/response. Split out of completeResponse because the pairing can also
// be resolved on the request goroutine — when the response arrived while the
// request body was still being read, fillRequest hands it back there (see
// reserveRequest).
func requestTimestamp(pr *pendingReq) time.Time {
	if !pr.wireStart.IsZero() {
		return pr.wireStart
	}
	return pr.ts
}

func (p *pipeline) emitPair(key connTuple, pr *pendingReq, resp pendingResp) {
	if resp.stream == nil {
		p.emit(p.pairedEntry(key, pr, resp))
		return
	}
	p.publishHTTPResponse(resp, func(resp pendingResp) *api.Entry {
		return p.pairedEntry(key, pr, resp)
	})
}

func (p *pipeline) pairedEntry(key connTuple, pr *pendingReq, resp pendingResp) *api.Entry {
	entry := &api.Entry{
		ID:          p.sink.nextEntryID(),
		Protocol:    pr.protocol,
		Timestamp:   requestTimestamp(pr),
		ElapsedMs:   time.Since(pr.ts).Milliseconds(),
		Node:        p.node,
		NodeIP:      p.nodeIP,
		Source:      pr.src,
		Destination: pr.dst,
		Request:     pr.req,
		Response:    resp.payload,
		StatusCode:  resp.statusCode,
		Status:      resp.status,
	}
	applyHTTPTiming(entry, pr, resp)
	if resp.stream != nil {
		entry.ElapsedMs = 0
	}
	// EXT-3: surface an end-to-end correlation id (W3C traceparent trace-id /
	// x-request-id / x-correlation-id) from the request headers as a top-level
	// Entry field, so a request can be followed across services. Only the HTTP
	// path populates Payload.Headers (see flattenHeaders), so this is a no-op
	// for the other protocols.
	entry.TraceID = correlationID(pr.req.Headers)
	// Snapshot L4 after p.mu is released (snapshotL4 takes only flowMu, never
	// nested inside mu). May be nil for a capture that started mid-connection.
	entry.L4 = p.snapshotL4(key)
	return entry
}

// --- TCP dispatch -----------------------------------------------------------

type tcpStreamFactory struct {
	p             *pipeline
	liveStreams   *atomic.Int64
	streamCreates *atomic.Uint64
	admission     *tcpAdmission
}

func (f *tcpStreamFactory) New(netFlow, transport gopacket.Flow) tcpassembly.Stream {
	key := tcpDirectionKey{netFlow, transport}
	f.admission.start(key)
	if f.liveStreams != nil {
		f.liveStreams.Add(1)
	}
	if f.streamCreates != nil {
		f.streamCreates.Add(1)
	}
	stream := &trackedTCPStream{
		batches: make(chan []tcpassembly.Reassembly),
		done:    make(chan struct{}),
		h2:      f.p.trackH2Direction(connIDFromFlows(netFlow, transport)),
	}
	p := f.p
	parsed := make(chan struct{})
	p.scopeReaders.Go(func() {
		defer close(parsed)
		p.consumeStream(netFlow, transport, stream)
	})
	return &admittedTCPStream{trackedTCPStream: stream, parsed: parsed, factory: f, key: key}
}

type admittedTCPStream struct {
	*trackedTCPStream
	parsed  <-chan struct{}
	factory *tcpStreamFactory
	key     tcpDirectionKey
}

func (s *admittedTCPStream) ReassemblyComplete() {
	s.trackedTCPStream.ReassemblyComplete()
	// Do not reuse the slot while its dissector still owns parser or pairing state.
	<-s.parsed
	s.factory.admission.complete(s.key)
	if s.factory.liveStreams != nil {
		s.factory.liveStreams.Add(-1)
	}
}

// consumeStream routes one direction of an AF_PACKET-discovered TCP connection
// to the right dissector. It is a thin wrapper: consumeStreamID does the real
// work, keyed off connID rather than gopacket flows, so the same dispatch also
// serves eBPF-decrypted TLS streams (see tls_pipeline.go), which have no
// gopacket.Flow to offer.
//
// The AF_PACKET reader is wrapped in a lossReader so a dropped TCP segment
// (the ReaderStream has LossErrors enabled) purges this connection's pending
// requests and truncates the direction rather than desyncing the FIFO pairing.
// The eBPF TLS path calls consumeStreamID directly (it has its own Lagged
// handling, see tls_pipeline.go) and so is unaffected.
func (p *pipeline) consumeStream(netFlow, transport gopacket.Flow, r io.Reader) {
	c := connIDFromFlows(netFlow, transport)
	key := c.key()
	// Registered for as long as this direction is being read: it tells
	// completeResponse that an empty pending queue on this connection is a real
	// answer, not the eBPF TLS scheduling race, so it must not sleep on it.
	p.addPairingStream(key, true)
	defer p.removePairingStream(key, true)
	var h2 *h2Direction
	if stream, ok := r.(*trackedTCPStream); ok {
		h2 = stream.h2
		defer h2.finish()
	}
	// A parser can stop before EOF (e.g. malformed HTTP). Keep acknowledging
	// the underlying reassembler, including after DataLost, so one bad flow
	// cannot block capture of every other connection.
	defer drainTCPStream(r)
	lr := &lossReader{r: r, onLoss: func() {
		p.purgePending(key)
		p.sink.tcpLossEvents.Add(1)
		if h2 != nil {
			h2.pair.stop("TCP reassembly gap")
		}
	}}
	p.consumeStreamID(c, lr)
}

// Use a private buffer: multiple abandoned streams can drain concurrently.
func drainTCPStream(r io.Reader) {
	var buf [4096]byte
	for {
		_, err := r.Read(buf[:])
		if err != nil && !errors.Is(err, tcpreader.DataLost) {
			return
		}
	}
}

// lossReader wraps an AF_PACKET tcpreader.ReaderStream (with LossErrors
// enabled) and converts a lost TCP segment — which tcpassembly would otherwise
// skip over silently, desyncing the FIFO request/response pairing for the rest
// of the connection — into a clean, loud truncation of the direction:
//
//  1. onLoss purges the connection's pending requests (better to drop a few
//     pairs than emit every subsequent one mispaired — see completeResponse's
//     documented FIFO limitation) and counts the event (surfaced at
//     /api/workers and /metrics as k8shark_worker_tcp_loss_events_total),
//  2. whatever remains on the stream is drained to EOF (so tcpassembly's
//     Reassembled never blocks on an unread stream), and
//  3. io.EOF is returned to the dissector, which stops this direction cleanly
//     instead of parsing across the hole.
//
// We deliberately truncate rather than attempt an in-band resync: the single
// consumeStreamID dispatch feeds the HTTP, Postgres, Redis, AMQP, DNS-over-TCP
// and WebSocket dissectors, and a robust "scan to the next message boundary"
// differs per protocol and is easy to get subtly wrong in one pass. Dropping
// the rest of the direction is the conservative choice that upholds the
// invariant: never emit a mispaired entry after a known gap. Because the
// bufio.Reader each dissector wraps around this reader still holds any bytes it
// buffered *before* the gap, those valid pre-gap messages are parsed as usual;
// only post-gap bytes are discarded.
type lossReader struct {
	r      io.Reader
	onLoss func()
	done   bool
}

func (l *lossReader) Read(p []byte) (int, error) {
	if l.done {
		return 0, io.EOF
	}
	n, err := l.r.Read(p)
	if errors.Is(err, tcpreader.DataLost) {
		if l.onLoss != nil {
			l.onLoss()
		}
		// Drain the rest of the stream past the gap so reassembly isn't blocked
		// on an unread stream; DiscardBytesToEOF (unlike io.Copy) reads through
		// any further DataLost errors until the real EOF.
		tcpreader.DiscardBytesToEOF(l.r)
		l.done = true
		if n > 0 {
			// tcpreader always reports DataLost with n==0, but stay correct if a
			// wrapper ever returns pre-gap bytes alongside it: deliver them now
			// and report EOF on the next call (the l.done guard above).
			return n, nil
		}
		return 0, io.EOF
	}
	return n, err
}

// purgePending drops every pending (unanswered) request on a connection. It is
// called when a lost TCP segment is detected on either direction: FIFO pairing
// (completeResponse) cannot survive a hole, so each still-outstanding request
// is discarded rather than risk pairing it — and every later response — against
// the wrong message.
func (p *pipeline) purgePending(key connTuple) {
	p.mu.Lock()
	if cs := p.conns[key]; cs != nil {
		for _, pr := range cs.reqs {
			p.releasePendingLocked(&pr.charge)
		}
	}
	delete(p.conns, key)
	p.mu.Unlock()
}

// consumeStreamID routes one direction of a TCP connection to the right
// dissector, chosen by the well-known server port (falling back to HTTP
// sniffing). Shared dispatch point for consumeStream (AF_PACKET) and
// consumeTLS (eBPF-decrypted plaintext).
func (p *pipeline) consumeStreamID(c connID, r io.Reader) {
	src, dst := c.srcPort, c.dstPort
	// Valkey and Redis are wire-identical (same RESP2/RESP3 protocol, usually the
	// same port), so the label emitted here is config-driven (an operator-supplied
	// port list, see Options.RedisPorts/ValkeyPorts in worker.go) rather than
	// something detected from the bytes on the wire.
	if proto, ok := p.respPorts[dst]; ok {
		p.consumeRedisID(c, r, true, proto)
		return
	}
	if proto, ok := p.respPorts[src]; ok {
		p.consumeRedisID(c, r, false, proto)
		return
	}
	if p.amqpPorts[dst] {
		p.consumeAMQPID(c, r, true)
		return
	}
	if p.amqpPorts[src] {
		p.consumeAMQPID(c, r, false)
		return
	}
	switch {
	case p.isMemcachedPort(dst) || p.isMemcachedPort(src):
		p.consumeMemcachedID(c, r, p.isMemcachedPort(dst))
	case dst == pgPort || src == pgPort:
		p.consumePostgresID(c, r, dst == pgPort)
	case dst == mysqlPort || src == mysqlPort:
		p.consumeMySQLID(c, r, dst == mysqlPort)
	case dst == mongoPort || src == mongoPort:
		p.consumeMongoID(c, r, dst == mongoPort)
	case dst == kafkaPort || src == kafkaPort:
		p.consumeKafkaID(c, r, dst == kafkaPort)
	case dst == dnsPort || src == dnsPort:
		p.consumeDNSTCPID(c, r, dst == dnsPort)
	default:
		// No well-known port matched (Redis/Postgres/AMQP remapped onto a
		// non-standard port is common with k8s Services): content-sniff
		// instead of assuming HTTP, reusing the same sniffTLS-based dispatch
		// the eBPF TLS path uses (tls_pipeline.go) since it has no port to
		// key on either. dirHint follows newFlow's (dissect_l4.go)
		// "ephemeral/higher port is the client" heuristic; sniffTLS only
		// falls back to it for the few message types ambiguous from content
		// alone.
		p.consumeSniffedID(c, r, src > dst)
	}
}

// --- HTTP over TCP ----------------------------------------------------------

// consumeHTTP reads one direction of an AF_PACKET-discovered TCP connection
// and parses HTTP messages. Thin wrapper over consumeHTTPID (see conn.go).
func (p *pipeline) consumeHTTP(netFlow, transport gopacket.Flow, r io.Reader) {
	p.consumeHTTPID(connIDFromFlows(netFlow, transport), r)
}

// consumeHTTPID reads one direction of a TCP connection (identified by c) and
// parses HTTP messages. The direction (request vs response) is auto-detected
// from the first bytes. Fed by both AF_PACKET (via consumeHTTP) and eBPF TLS
// uprobes (via consumeTLS/tls_pipeline.go), which is the whole point of the
// hybrid capture layer: decrypted HTTPS lands in the exact same dissector as
// plaintext HTTP.
func (p *pipeline) consumeHTTPID(c connID, r io.Reader) {
	p.consumeHTTPWithTiming(c, r, nil, nil)
}

func (p *pipeline) consumeHTTPWithTiming(c connID, r io.Reader, wire *httpWireReader, sniff *bufio.Reader) {
	r, cr := p.capture(r, p.rawScrubberFor(api.ProtocolHTTP, true))
	// The head budget sits below br, so br never aliases the sniff reader;
	// wire.boundary accounts for bytes buffered in both.
	lim := newHTTPHeadLimiter(r)
	br := bufio.NewReaderSize(lim, httpReadBuffer)
	timingSource := "parser"
	if wire != nil {
		timingSource = "capture"
	}
	peek, err := br.Peek(5)
	if err != nil {
		_, _ = io.Copy(io.Discard, br)
		return
	}
	key := c.key()

	if string(peek) == "HTTP/" {
		// Server -> client: a stream of responses.
		flow := c.responseFlow(api.ProtocolHTTP)
		for {
			lim.arm(br.Buffered())
			if _, err := br.Peek(1); err != nil {
				return
			}
			firstByte := time.Now()
			wireStart := wire.boundary(br, sniff, false)
			// The oldest pending request's method decides whether a body is
			// expected: net/http only skips a HEAD response's (possibly
			// non-zero) Content-Length when told the request method — a nil
			// req defaults to "a body may follow", which desyncs the rest of
			// the connection onto the wrong request/response pairs.
			method, unsynced := p.peekPendingMethod(key)
			resp, err := http.ReadResponse(br, &http.Request{Method: method})
			if err != nil {
				if lim.exceeded {
					lim.abandon(br)
				}
				return
			}
			lim.disarm()
			if isInterimStatus(resp.StatusCode) {
				// 1xx informational responses (100 Continue, 103 Early
				// Hints, ...) precede the real response to the same
				// request; pairing them here would consume the pending
				// request early and shift every later response onto the
				// wrong request for the rest of the connection.
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				continue
			}
			if resp.StatusCode == http.StatusSwitchingProtocols && isWebSocketUpgradeResponse(resp) {
				// The server accepted an Upgrade: after a 101 the connection
				// stops speaking HTTP and carries RFC 6455 frames. Emit the
				// handshake as a normal HTTP entry (it pairs with the pending
				// GET). A 101 has no HTTP body (net/http leaves br positioned
				// right after the response headers, at the first frame), so we
				// hand that same br straight to the frame parser instead of
				// looping back into http.ReadResponse (which would misparse the
				// frames and abandon the connection — the bug this fixes).
				payload := api.Payload{
					StatusCode: resp.StatusCode,
					Headers:    p.flattenHeaders(resp.Header),
					Raw:        rawOf(cr),
					HTTP:       &api.HTTPDetail{Version: resp.Proto, TimingSource: timingSource, BodyState: api.HTTPBodyComplete, ObservedBytes: new(int64(0))},
					Summary:    "101 Switching Protocols",
				}
				p.finishHTTPResponse(flow, payload, firstByte, wireStart, wire.boundary(br, sniff, true))
				// Both directions are WebSocket now; this goroutine owns the
				// server -> client direction (on the response flow Src is the
				// server).
				srv, cli := c.endpoints()
				p.consumeWSFrames(br, srv, cli)
				return
			}
			// Without the method, a HEAD response can appear to have a
			// body even if the next bytes belong to another response.
			ambiguousBody := unsynced && resp.Body != http.NoBody
			ct := resp.Header.Get("Content-Type")
			payload := api.Payload{
				StatusCode:  resp.StatusCode,
				Headers:     p.flattenHeaders(resp.Header),
				ContentType: ct,
				HTTP:        &api.HTTPDetail{Version: resp.Proto, ContentType: ct, TimingSource: timingSource, TransferEncoding: resp.TransferEncoding},
				Summary:     strconv.Itoa(resp.StatusCode) + " " + http.StatusText(resp.StatusCode),
			}
			body := httpBody{state: api.HTTPBodyIncomplete}
			finish := func(final pendingResp) { p.completeTimedResponse(flow, final) }
			if !ambiguousBody {
				sse := isEventStream(ct)
				if resp.Body != http.NoBody && (sse || len(resp.TransferEncoding) > 0) {
					finish = p.watchHTTPBody(flow, httpResponseSnapshot(payload, firstByte, wireStart, time.Time{}), sse)
				}
				body = p.readHTTPBody(resp.Body, resp.Header.Get("Content-Encoding"), resp.ContentLength < 0 && len(resp.TransferEncoding) == 0)
			}
			body.apply(&payload, resp.Trailer)
			h2Upgrade := resp.StatusCode == http.StatusSwitchingProtocols && headerHasToken(resp.Header.Get("Upgrade"), "h2c")
			if !h2Upgrade {
				payload.Raw = rawOf(cr)
			}
			finish(httpResponseSnapshot(payload, firstByte, wireStart, wire.boundary(br, sniff, true)))
			if body.state == api.HTTPBodyIncomplete || h2Upgrade {
				return
			}
		}
	}
	// Client -> server: a stream of requests.
	src, dst := c.endpoints()
	for {
		lim.arm(br.Buffered())
		if _, err := br.Peek(1); err != nil {
			return
		}
		wireStart := wire.boundary(br, sniff, false)
		req, err := http.ReadRequest(br)
		if err != nil && lim.exceeded {
			lim.abandon(br)
			return
		}
		if err != nil || (req.Method == "PRI" && req.RequestURI == "*" && req.Proto == "HTTP/2.0") {
			return
		}
		lim.disarm()
		// L7-dissected: don't also emit a generic L4 flow for this conn.
		//
		// Deliberately per request, not latched in a local "already flagged"
		// bool: flushFlows *deletes* an idle flow whatever its l7 flag (the
		// !f.l7 test there only suppresses the emit, the key is still reaped),
		// and the idle timeout is 20s while an HTTP keep-alive connection lives
		// far longer than that (Go's IdleConnTimeout is 90s, nginx's
		// keepalive_timeout 75s). With a latch, the first request after any 20s
		// gap would recreate the flowState unflagged and never re-flag it, so
		// every later idle period — and the eventual FIN — would emit a generic
		// TCP entry duplicating traffic already reported as HTTP entries, for
		// the rest of the connection's life. Re-flagging costs one uncontended
		// flowMu acquisition per request, orders of magnitude less than the
		// recurring bogus entries it prevents.
		p.markL7(key)
		ct := req.Header.Get("Content-Type")
		target, query := requestTarget(req, p.redactHeaders)
		// Reserve the pending slot *before* reading the body — see
		// reserveRequest. Once readHTTPBody has to ask the reassembler for more
		// bytes, the response direction can overtake this goroutine, and a
		// response that finds nothing pending is dropped outright.
		pr := p.reserveRequest(key, api.Payload{
			Method:      req.Method,
			Path:        target,
			Host:        req.Host,
			Headers:     p.flattenHeaders(req.Header),
			ContentType: ct,
			HTTP:        &api.HTTPDetail{Version: req.Proto, ContentType: ct, Query: query, TimingSource: timingSource, TransferEncoding: req.TransferEncoding},
			Summary:     req.Method + " " + target,
		}, src, dst, wireStart)
		body := p.readHTTPBody(req.Body, req.Header.Get("Content-Encoding"), false)
		// rawOf is read here rather than at reserve time so the Raw view still
		// covers the body bytes the tee saw while draining. On h2c upgrade,
		// buffered reads could have already crossed into binary frames.
		var raw *api.RawView
		if !headerHasToken(req.Header.Get("Upgrade"), "h2c") || !headerHasToken(req.Header.Get("Connection"), "upgrade") {
			raw = rawOf(cr)
		}
		if resp := p.fillRequest(key, pr, body, req.Trailer, raw, wire.boundary(br, sniff, true)); resp != nil {
			// The response beat us to it and was parked on the pending request;
			// completeResponse already popped it, so emitting is now our job.
			p.emitPair(key, pr, *resp)
		}
		if body.state == api.HTTPBodyIncomplete {
			return
		}
		if isWebSocketUpgradeRequest(req) {
			// The client asked to switch protocols. Its half of the connection
			// carries WebSocket frames from here on (the server's 101 is seen
			// and paired on the response goroutine); switch this direction to
			// frame parsing. readHTTPBody read nothing for the bodyless upgrade
			// GET, so br is positioned at the first client frame.
			p.consumeWSFrames(br, src, dst)
			return
		}
	}
}

func (p *pipeline) finishHTTPResponse(flow responseFlow, resp api.Payload, firstByte, wireStart, wireEnd time.Time) {
	p.completeTimedResponse(flow, httpResponseSnapshot(resp, firstByte, wireStart, wireEnd))
}

func httpResponseSnapshot(resp api.Payload, firstByte, wireStart, wireEnd time.Time) pendingResp {
	setHTTPPhase(&resp.HTTP.DownloadMs, wireStart, wireEnd)
	return pendingResp{
		payload: resp, statusCode: resp.StatusCode, status: classifyHTTP(resp.StatusCode),
		firstByte: firstByte, wireStart: wireStart, wireEnd: wireEnd, finished: time.Now(),
	}
}

// --- WebSocket (RFC 6455) ---------------------------------------------------

// isWebSocketUpgradeRequest reports whether req is an HTTP/1.1 Upgrade to
// WebSocket (Upgrade: websocket + a Connection token of "upgrade").
func isWebSocketUpgradeRequest(req *http.Request) bool {
	return strings.EqualFold(strings.TrimSpace(req.Header.Get("Upgrade")), "websocket") &&
		headerHasToken(req.Header.Get("Connection"), "upgrade")
}

// isWebSocketUpgradeResponse reports whether resp (already known to be a 101)
// completes a WebSocket upgrade (Upgrade: websocket).
func isWebSocketUpgradeResponse(resp *http.Response) bool {
	return strings.EqualFold(strings.TrimSpace(resp.Header.Get("Upgrade")), "websocket")
}

// headerHasToken reports whether a comma-separated header value contains token
// (case-insensitive), e.g. Connection: "keep-alive, Upgrade".
func headerHasToken(value, token string) bool {
	for _, part := range strings.Split(value, ",") {
		if strings.EqualFold(strings.TrimSpace(part), token) {
			return true
		}
	}
	return false
}

// RFC 6455 frame opcodes.
const (
	wsOpcodeContinuation byte = 0x0
	wsOpcodeText         byte = 0x1
	wsOpcodeBinary       byte = 0x2
	wsOpcodeClose        byte = 0x8
	wsOpcodePing         byte = 0x9
	wsOpcodePong         byte = 0xA
)

const (
	// wsMaxPayload bounds a single frame's declared payload length. A frame
	// claiming more is treated as desynced/garbled framing (an attacker or a
	// misparse can put an arbitrary 64-bit length on the wire) and ends the
	// direction rather than trying to consume it — 8 MiB is far above any
	// realistic control/text frame while staying a safe ceiling.
	wsMaxPayload = 8 << 20
	// wsPreviewBytes bounds how many payload bytes are read into memory for the
	// frame preview; the remainder is discarded so the stream stays
	// frame-aligned regardless of frame size (cf. redisMaxValueDisplay).
	wsPreviewBytes = 256
	// wsSummaryPreview bounds the preview text embedded in an entry's summary.
	wsSummaryPreview = 120
)

// consumeWSFrames parses RFC 6455 frames from one direction of an
// already-upgraded WebSocket connection, emitting a standalone api.Entry per
// frame (the async, unpaired model dissect_redis.go's emitRedisPush uses). It
// is deliberately minimal: it decodes the FIN/opcode/mask bit and the 7/16/64-
// bit payload length, unmasks with the 4-byte key, and renders a bounded
// preview. It never panics on a short or garbled frame — any read error or
// oversize length ends the direction cleanly (discarding the rest so the
// stream advances), never a partial re-read that could desync further.
func (p *pipeline) consumeWSFrames(br *bufio.Reader, src, dst api.Endpoint) {
	var hdr [2]byte
	for {
		if _, err := io.ReadFull(br, hdr[:]); err != nil {
			_, _ = io.Copy(io.Discard, br)
			return
		}
		opcode := hdr[0] & 0x0f
		masked := hdr[1]&0x80 != 0
		payloadLen := uint64(hdr[1] & 0x7f)
		switch payloadLen {
		case 126:
			var ext [2]byte
			if _, err := io.ReadFull(br, ext[:]); err != nil {
				_, _ = io.Copy(io.Discard, br)
				return
			}
			payloadLen = uint64(binary.BigEndian.Uint16(ext[:]))
		case 127:
			var ext [8]byte
			if _, err := io.ReadFull(br, ext[:]); err != nil {
				_, _ = io.Copy(io.Discard, br)
				return
			}
			payloadLen = binary.BigEndian.Uint64(ext[:])
		}
		if payloadLen > wsMaxPayload {
			_, _ = io.Copy(io.Discard, br) // desynced or absurd length — stop cleanly
			return
		}
		var maskKey [4]byte
		if masked {
			if _, err := io.ReadFull(br, maskKey[:]); err != nil {
				_, _ = io.Copy(io.Discard, br)
				return
			}
		}
		// Read only a bounded prefix for the preview; discard the remainder so
		// the reader stays aligned on the next frame boundary.
		previewN := payloadLen
		if previewN > wsPreviewBytes {
			previewN = wsPreviewBytes
		}
		preview := make([]byte, int(previewN))
		if _, err := io.ReadFull(br, preview); err != nil {
			_, _ = io.Copy(io.Discard, br) // truncated frame — stop, don't misparse
			return
		}
		if masked {
			for i := range preview {
				preview[i] ^= maskKey[i%4]
			}
		}
		if remaining := payloadLen - previewN; remaining > 0 {
			if _, err := io.CopyN(io.Discard, br, int64(remaining)); err != nil {
				p.emitWSFrame(src, dst, opcode, preview, payloadLen)
				_, _ = io.Copy(io.Discard, br)
				return
			}
		}
		p.emitWSFrame(src, dst, opcode, preview, payloadLen)
		if opcode == wsOpcodeClose {
			_, _ = io.Copy(io.Discard, br) // no frames follow a close
			return
		}
	}
}

// emitWSFrame emits one WebSocket frame as a standalone entry.
func (p *pipeline) emitWSFrame(src, dst api.Endpoint, opcode byte, payload []byte, fullLen uint64) {
	name := wsOpcodeName(opcode)
	var summary, body string
	switch opcode {
	case wsOpcodeClose:
		if code, reason := wsCloseInfo(payload); code != 0 {
			summary = "close " + strconv.Itoa(code)
			if reason != "" {
				summary += " " + reason
			}
			body = summary
		} else {
			summary = "close"
		}
	case wsOpcodePing, wsOpcodePong:
		summary = name
		if len(payload) > 0 {
			body = safeBody(string(payload))
		}
	default: // text / binary / continuation — safeBody renders binary via binaryPreview
		body = safeBody(string(payload))
		if body != "" {
			summary = name + " " + truncate(body, wsSummaryPreview)
		} else {
			summary = name
		}
	}
	p.emit(&api.Entry{
		ID:             p.sink.nextEntryID(),
		Protocol:       api.ProtocolWS,
		LatencyUnknown: true,
		Timestamp:      time.Now(),
		Node:           p.node,
		NodeIP:         p.nodeIP,
		Source:         src,
		Destination:    dst,
		Request: api.Payload{
			WSOpcode:  name,
			Summary:   summary,
			Body:      body,
			Size:      int(fullLen),
			Truncated: fullLen > uint64(len(payload)),
		},
		Status: "success",
	})
}

// wsCloseInfo decodes a close frame's payload: a 2-byte big-endian status code
// (RFC 6455 §7.4) optionally followed by a UTF-8 reason. Returns (0, "") when
// no code is present (an empty close payload is valid).
func wsCloseInfo(payload []byte) (code int, reason string) {
	if len(payload) < 2 {
		return 0, ""
	}
	code = int(binary.BigEndian.Uint16(payload[:2]))
	if len(payload) > 2 {
		reason = safeBody(string(payload[2:]))
	}
	return code, reason
}

// wsOpcodeName renders an RFC 6455 opcode as a short name (fed to the ws.opcode
// filter field and the UI).
func wsOpcodeName(op byte) string {
	switch op {
	case wsOpcodeContinuation:
		return "continuation"
	case wsOpcodeText:
		return "text"
	case wsOpcodeBinary:
		return "binary"
	case wsOpcodeClose:
		return "close"
	case wsOpcodePing:
		return "ping"
	case wsOpcodePong:
		return "pong"
	default:
		return "opcode-" + strconv.Itoa(int(op))
	}
}

// --- DNS over UDP -----------------------------------------------------------

type dnsPairKey struct {
	clientIP, serverIP     string
	clientPort, serverPort int
	transport              string
	id                     uint16
}

func dnsKey(client, server api.Endpoint, transport string, id uint16) dnsPairKey {
	return dnsPairKey{client.IP, server.IP, client.Port, server.Port, transport, id}
}

type dnsPending struct {
	req             api.Payload
	questions       []dnsQuestion
	src, dst        api.Endpoint
	ts              time.Time
	fallbackAge     time.Time // insertion time when the wire timestamp is absent
	requireQuestion bool
	charge          int // see pendingReq.charge
}

type dnsQuestion struct {
	name  string
	typ   layers.DNSType
	class layers.DNSClass
}

// DNS folds ASCII letters only; other octets in labels are significant.
func dnsNameEqual(a string, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	fold := func(c byte) byte {
		if c >= 'A' && c <= 'Z' {
			return c + ('a' - 'A')
		}
		return c
	}
	for i := range b {
		if fold(a[i]) != fold(b[i]) {
			return false
		}
	}
	return true
}

func dnsQuestionsMatch(want []dnsQuestion, got []layers.DNSQuestion) bool {
	if len(want) != len(got) {
		return false
	}
	for i, q := range got {
		if want[i].typ != q.Type || want[i].class != q.Class || !dnsNameEqual(want[i].name, q.Name) {
			return false
		}
	}
	return true
}

func dnsWireQuestions(qs []layers.DNSQuestion) []dnsQuestion {
	out := make([]dnsQuestion, len(qs))
	for i, q := range qs {
		out[i] = dnsQuestion{name: string(q.Name), typ: q.Type, class: q.Class}
	}
	return out
}

// handleDNS processes a single UDP packet that carries a DNS layer. raw is
// the undecoded DNS message bytes (gopacket Layer.LayerContents()) for the
// Raw tab — DNS has no bufio.Reader-based capture path like the TCP
// dissectors, so it's captured directly from the packet layer instead.
func (p *pipeline) handleDNS(netFlow gopacket.Flow, udp *layers.UDP, dns *layers.DNS, raw []byte, ts time.Time) {
	srcIP, dstIP := netFlow.Src().String(), netFlow.Dst().String()
	if !dns.QR {
		// Query: the sender is the client.
		p.dnsQuery(
			api.Endpoint{IP: srcIP, Port: int(udp.SrcPort)},
			api.Endpoint{IP: dstIP, Port: int(udp.DstPort), Name: "dns"},
			"udp", dns, raw, ts)
		return
	}
	// Response: the client is now the destination.
	p.dnsResponse(
		api.Endpoint{IP: dstIP, Port: int(udp.DstPort)},
		api.Endpoint{IP: srcIP, Port: int(udp.SrcPort), Name: "dns"},
		"udp", dns, raw, ts)
}

func (p *pipeline) dnsQuery(client, server api.Endpoint, transport string, dns *layers.DNS, raw []byte, ts time.Time) {
	key := dnsKey(client, server, transport, dns.ID)
	detail := &api.DNSDetail{ID: int(dns.ID), Questions: dnsQuestions(dns.Questions), Transport: transport, Truncated: dns.TC}
	req := api.Payload{DNS: detail, Raw: rawViewFromBytes(raw, p.rawCap), Summary: "DNS query"}
	if len(detail.Questions) > 0 {
		q := detail.Questions[0]
		req.Question, req.Summary = q.Name, q.Type+"? "+q.Name
	}
	pend := &dnsPending{req: req, questions: dnsWireQuestions(dns.Questions), src: client, dst: server, ts: ts}
	charge := pendingOverhead + payloadBytes(&req)
	now := time.Now()
	age := ts
	if ts.IsZero() {
		pend.fallbackAge = now
		if p.captureOpts.PcapFile == "" {
			age = now
		}
	}
	p.mu.Lock()
	previous := p.dns[key]
	expired := false
	if previous != nil {
		// Capture timestamps age timestamped queries; missing timestamps use
		// the insertion clock, independently of replay capture time.
		if previous.ts.IsZero() {
			expired = previous.fallbackAge.Before(now.Add(-unansweredTimeout))
		} else if !age.IsZero() {
			expired = previous.ts.Before(age.Add(-unansweredTimeout))
		}
	}
	if previous != nil && !expired && dnsQuestionsMatch(previous.questions, dns.Questions) {
		p.mu.Unlock()
		return // retransmission of the same transaction
	}
	pend.requireQuestion = previous != nil || age.Before(p.dnsStrictUntil) ||
		age.Before(p.dnsExpired[key]) || now.Before(p.dnsUntimedStrictUntil)
	if previous != nil {
		delete(p.dns, key)
		p.releasePendingLocked(&previous.charge)
	}
	if !p.reservePendingLocked(charge) {
		p.extendDNSStrictLocked(age, now)
		p.mu.Unlock()
		if previous != nil {
			p.emitDNSNoReply(previous, dnsReplacedReason(expired))
		}
		p.emitDNSQueryOnly(pend, pairingBudget) // not "no-reply": we stop looking
		return
	}
	pend.charge = charge
	p.dns[key] = pend
	evicted := evictOverCapLocked(p.dns, p.maxPending, nil)
	if evicted != nil {
		p.releasePendingLocked(&evicted.charge)
		// Count eviction drops the key without the strict window a budget
		// refusal sets: a late questionless reply for the evicted query could
		// otherwise pair with a new query reusing its transaction id.
		p.extendDNSStrictLocked(age, now)
	}
	p.mu.Unlock()
	if previous != nil {
		p.emitDNSNoReply(previous, dnsReplacedReason(expired))
	}
	if evicted != nil {
		p.emitDNSNoReply(evicted, "pending query evicted; no reply observed")
	}
}

func dnsReplacedReason(expired bool) string {
	if expired {
		return "no reply observed"
	}
	return "transaction ID reused; no reply observed"
}

// Keep untimestamped replay evictions on a separate clock so they cannot
// shorten or extend capture-time ambiguity windows.
func (p *pipeline) extendDNSStrictLocked(age, now time.Time) {
	if age.IsZero() {
		until := now.Add(unansweredTimeout)
		if until.After(p.dnsUntimedStrictUntil) {
			p.dnsUntimedStrictUntil = until
		}
	} else if until := age.Add(unansweredTimeout); until.After(p.dnsStrictUntil) {
		p.dnsStrictUntil = until
	}
}

func (p *pipeline) dnsResponse(client, server api.Endpoint, transport string, dns *layers.DNS, raw []byte, ts time.Time) {
	key := dnsKey(client, server, transport, dns.ID)
	now := time.Now()
	age := ts
	if age.IsZero() && p.captureOpts.PcapFile == "" {
		age = now
	}
	p.mu.Lock()
	pend := p.dns[key]
	var expired *dnsPending
	if pend != nil && (pend.ts.IsZero() || !age.IsZero()) &&
		correlationExpired(pend.ts, pend.fallbackAge, age.Add(-unansweredTimeout), now.Add(-unansweredTimeout)) {
		expired = pend
		p.expireDNSLocked(key, pend, age, now)
		pend = nil
	}
	reason := pairingNoRequest
	if pend != nil {
		switch {
		case len(dns.Questions) == 0 && pend.requireQuestion:
			reason = "ambiguous transaction ID without echoed question"
			pend = nil
		case len(dns.Questions) != 0 && !dnsQuestionsMatch(pend.questions, dns.Questions):
			reason = "echoed DNS question does not match"
			pend = nil
		default:
			delete(p.dns, key)
			p.releasePendingLocked(&pend.charge)
		}
	}
	p.mu.Unlock()
	if expired != nil {
		p.emitDNSNoReply(expired, "no reply observed")
	}

	var questions []dnsQuestion
	if pend != nil {
		questions = pend.questions
	} else if len(dns.Questions) > 0 {
		questions = dnsWireQuestions(dns.Questions)
	}
	outcome, status := dnsOutcome(dns, questions)
	answer := ""
	for _, a := range dns.Answers {
		if a.IP != nil {
			answer = a.IP.String()
			break
		}
	}
	respDetail := &api.DNSDetail{
		ID:            int(dns.ID),
		Questions:     dnsQuestions(dns.Questions),
		Answers:       dnsRecords(dns.Answers),
		Authority:     dnsRecords(dns.Authorities),
		Additional:    dnsRecords(dns.Additionals),
		Rcode:         dnsRcodeName(dns.ResponseCode),
		Authoritative: dns.AA,
		RecursionAvl:  dns.RA,
		Outcome:       outcome,
		Transport:     transport,
		Truncated:     dns.TC,
	}
	summary := respDetail.Rcode
	if outcome == "nodata" {
		summary = "no data"
	} else if dns.TC {
		summary += " (truncated)"
	}
	entry := &api.Entry{
		ID:          p.sink.nextEntryID(),
		Protocol:    api.ProtocolDNS,
		Timestamp:   captureTimestamp(ts),
		Node:        p.node,
		NodeIP:      p.nodeIP,
		Source:      client,
		Destination: server,
		Response:    api.Payload{Answer: answer, Summary: summary, DNS: respDetail, Raw: rawViewFromBytes(raw, p.rawCap)},
		Status:      status,
	}
	if pend == nil {
		entry.Pairing, entry.PairingReason = api.PairingUnpairedResponse, reason
	} else {
		setCaptureLatency(entry, pend.ts, ts)
		if !pend.ts.IsZero() {
			entry.Timestamp = pend.ts
		}
		entry.Request = pend.req
	}
	p.emit(entry)
}

func (p *pipeline) emitDNSNoReply(pend *dnsPending, reason string) {
	if pend.req.DNS != nil {
		pend.req.DNS.Outcome = "no-reply"
	}
	p.emitDNSQueryOnly(pend, reason)
}

func (p *pipeline) emitDNSQueryOnly(pend *dnsPending, reason string) {
	p.emit(&api.Entry{
		ID: p.sink.nextEntryID(), Protocol: api.ProtocolDNS,
		Timestamp: captureTimestamp(pend.ts), Node: p.node, NodeIP: p.nodeIP,
		Source: pend.src, Destination: pend.dst, Request: pend.req, Status: "warning",
		Pairing: api.PairingUnpairedRequest, PairingReason: reason,
	})
}

// --- DNS over TCP -----------------------------------------------------------

// consumeDNSTCPID dissects one direction of a TCP port-53 connection.
// Resolvers retry over TCP whenever a UDP answer is truncated (TC bit), which
// large records (SVCB/HTTPS, DNSSEC) make common. Framing (RFC 1035 §4.2.2)
// is a 2-byte big-endian length prefix per message — inherently bounded at
// 64KiB — each carrying a standard DNS payload. Decoded messages feed the
// same pending map as UDP (dnsQuery/dnsResponse), so TCP queries and answers
// pair, and entries are tagged, exactly like UDP ones. isRequest means
// client -> server (queries); the server -> client direction carries answers.
func (p *pipeline) consumeDNSTCPID(c connID, r io.Reader, isRequest bool) {
	// On the client -> server direction src is the client; flipped otherwise.
	cli, srv := c.endpoints()
	if !isRequest {
		srv, cli = cli, srv
	}
	srv.Name = "dns"

	wire := tcpHTTPWireReader(r)
	if wire != nil {
		r = wire
	}
	br := bufio.NewReaderSize(r, httpReadBuffer)
	marked := false
	var lenBuf [2]byte
	for {
		start := wire.frameStart(br)
		if _, err := io.ReadFull(br, lenBuf[:]); err != nil {
			_, _ = io.Copy(io.Discard, r)
			return
		}
		n := int(binary.BigEndian.Uint16(lenBuf[:]))
		if n == 0 {
			// A zero-length frame is never valid DNS; the framing is broken.
			_, _ = io.Copy(io.Discard, r)
			return
		}
		msg := make([]byte, n)
		if _, err := io.ReadFull(br, msg); err != nil {
			return // stream ended mid-message
		}
		var dns layers.DNS
		if err := decodeDNS(&dns, msg); err != nil {
			_, _ = io.Copy(io.Discard, r)
			return // not DNS after all — drop the rest of this direction
		}
		if !marked {
			// L7-dissected: don't also emit a generic L4 flow for this conn.
			p.markL7(c.key())
			marked = true
		}
		if !dns.QR {
			p.dnsQuery(cli, srv, "tcp", &dns, msg, start)
			continue
		}
		p.dnsResponse(cli, srv, "tcp", &dns, msg, wire.boundary(br, nil, true))
	}
}

// decodeDNS is dns.DecodeFromBytes behind a recover. gopacket's DNS decoder
// (v1.1.19) can panic on crafted input — a question name ending past the
// message slices out of range — and DNS-over-TCP calls it directly on stream
// bytes, unlike the packet path where gopacket.NewPacket already converts a
// decoder panic into a DecodeFailure layer. Unrecovered, one malformed
// message would kill the node's whole capture.
func decodeDNS(dns *layers.DNS, msg []byte) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("dns decode panic: %v", r)
		}
	}()
	return dns.DecodeFromBytes(msg, gopacket.NilDecodeFeedback)
}

// gcDeleteBatch bounds how many keys one sweep (gc here, flushFlows in
// dissect_l4.go) deletes per lock acquisition. Both run on a 15s ticker over
// maps that can hold tens of thousands of entries, and the packet path —
// enqueueRequest, completeResponse, dnsQuery, trackTCP — blocks on those very
// same mutexes. Holding one across a whole sweep stalls capture for as long as
// the sweep takes, which at cap is milliseconds and is enough to back
// tcpassembly up into page exhaustion. Collecting the victims first and then
// deleting them in batches, releasing the lock in between, bounds any single
// stall to one batch.
const gcDeleteBatch = 512

// defaultMaxPending bounds each pairing map between the timestamp sweeps in gc.
const defaultMaxPending = 100000

// sweepStale removes every entry of m for which expired reports true, without
// ever holding mu for the whole map. The scan does need the lock (iterating a
// map while another goroutine writes it is a fatal error), but the deletions
// are batched — see gcDeleteBatch.
//
// expired is re-evaluated per key at delete time, and that re-check is what
// makes releasing the lock safe: between the scan and the delete the entry may
// have been refreshed, or the key reused by a brand-new connection, and
// neither must be reaped.
func sweepStale[K comparable, V any](mu *sync.Mutex, m map[K]V, expired func(V) bool, onExpired func(V)) {
	mu.Lock()
	var stale []K
	for k, v := range m {
		if expired(v) {
			stale = append(stale, k)
		}
	}
	mu.Unlock()

	for i := 0; i < len(stale); i += gcDeleteBatch {
		end := i + gcDeleteBatch
		if end > len(stale) {
			end = len(stale)
		}
		var removed []V
		mu.Lock()
		for _, k := range stale[i:end] {
			if v, ok := m[k]; ok && expired(v) {
				delete(m, k)
				if onExpired != nil {
					removed = append(removed, v)
				}
			}
		}
		mu.Unlock()
		for _, v := range removed {
			onExpired(v)
		}
	}
}

// expireDNSLocked removes one pending query and protects its key from reuse.
func (p *pipeline) expireDNSLocked(key dnsPairKey, d *dnsPending, age, now time.Time) {
	delete(p.dns, key)
	markerTime := age
	if p.captureOpts.PcapFile == "" {
		markerTime = now
	}
	if markerTime.IsZero() {
		p.extendDNSStrictLocked(markerTime, now)
	} else {
		until := markerTime.Add(unansweredTimeout)
		if _, ok := p.dnsExpired[key]; ok || len(p.dnsExpired) < p.maxPending {
			p.dnsExpired[key] = until
		} else if until.After(p.dnsStrictUntil) {
			p.dnsStrictUntil = until
		}
	}
	p.releasePendingLocked(&d.charge)
}

// sweepDNS records ambiguity while holding the same lock as deletion, so a
// reused key cannot slip between expiry and the marker. Markers are capped;
// overflow falls back to the existing global strict interval.
func (p *pipeline) sweepDNS(now, cutoff, fallbackCutoff time.Time) {
	p.mu.Lock()
	for key, until := range p.dnsExpired {
		if !now.Before(until) {
			delete(p.dnsExpired, key)
		}
	}
	var stale []dnsPairKey
	for key, d := range p.dns {
		if correlationExpired(d.ts, d.fallbackAge, cutoff, fallbackCutoff) {
			stale = append(stale, key)
		}
	}
	p.mu.Unlock()
	for i := 0; i < len(stale); i += gcDeleteBatch {
		end := i + gcDeleteBatch
		if end > len(stale) {
			end = len(stale)
		}
		var removed []*dnsPending
		p.mu.Lock()
		for _, key := range stale[i:end] {
			if d := p.dns[key]; d != nil && correlationExpired(d.ts, d.fallbackAge, cutoff, fallbackCutoff) {
				p.expireDNSLocked(key, d, now, time.Now())
				removed = append(removed, d)
			}
		}
		p.mu.Unlock()
		for _, d := range removed {
			p.emitDNSNoReply(d, "no reply observed")
		}
	}
}

// gcCorrelations ages the protocols whose pending timestamps come from packets.
func (p *pipeline) gcCorrelations(now time.Time, eof bool) {
	cutoff := now.Add(-unansweredTimeout)
	fallbackCutoff := cutoff
	if p.captureOpts.PcapFile != "" {
		fallbackCutoff = time.Now().Add(-unansweredTimeout)
	}
	if eof {
		sweepStale(&p.mu, p.dns, func(*dnsPending) bool { return true },
			func(d *dnsPending) {
				p.releasePending(&d.charge)
				p.emitDNSNoReply(d, "no reply observed")
			})
	} else {
		p.sweepDNS(now, cutoff, fallbackCutoff)
	}
	sweepStale(&p.mu, p.mongo, func(m *mongoPending) bool {
		return eof || correlationExpired(m.ts, m.fallbackAge, cutoff, fallbackCutoff)
	}, func(m *mongoPending) { p.releasePending(&m.charge) })
	sweepStale(&p.mu, p.kafka, func(m *kafkaPending) bool {
		return eof || correlationExpired(m.ts, m.fallbackAge, cutoff, fallbackCutoff)
	}, func(m *kafkaPending) { p.releasePending(&m.charge) })
}

func correlationExpired(wireTime, fallbackAge, cutoff, fallbackCutoff time.Time) bool {
	if wireTime.IsZero() {
		return fallbackAge.Before(fallbackCutoff)
	}
	return wireTime.Before(cutoff)
}

// gc drops stale pending state so a lossy capture can't leak memory.
func (p *pipeline) gc() {
	now := time.Now()
	if p.captureOpts.PcapFile == "" {
		p.gcCorrelations(now, false)
	}
	cutoff := now.Add(-unansweredTimeout)

	// Requests are append-ordered: once the oldest expires there is a hole,
	// so even the newer requests on that connection are no longer pairable.
	//
	// A connection whose capture stream is still open is not a hole, though:
	// its oldest request is just slow (a long-poll, a 45s SQL query, a
	// BLPOP 60). Invalidating it would leave a pooled connection unpaired for
	// the rest of its life over one slow call, and its memory is already
	// bounded by reqBacklogCap. Live streams therefore only expire past
	// livePendingTimeout, a backstop against a dissector that stopped reading
	// responses; the 30s cutoff stays for connections no stream feeds.
	liveCutoff := now.Add(-livePendingTimeout)
	p.mu.Lock()
	var stale []connTuple
	for k, cs := range p.conns {
		if cs.unsynced != "" {
			continue
		}
		if len(cs.reqs) == 0 || cs.reqs[0].ts.Before(p.pendingCutoffLocked(k, cutoff, liveCutoff)) {
			stale = append(stale, k)
		}
	}
	p.mu.Unlock()
	for i := 0; i < len(stale); i += gcDeleteBatch {
		end := i + gcDeleteBatch
		if end > len(stale) {
			end = len(stale)
		}
		var retired []struct {
			key  connTuple
			reqs []*pendingReq
		}
		p.mu.Lock()
		for _, k := range stale[i:end] {
			cs := p.conns[k]
			if cs == nil || cs.unsynced != "" {
				continue
			}
			if len(cs.reqs) == 0 {
				delete(p.conns, k)
			} else if cs.reqs[0].ts.Before(p.pendingCutoffLocked(k, cutoff, liveCutoff)) {
				retired = append(retired, struct {
					key  connTuple
					reqs []*pendingReq
				}{k, p.invalidatePairingLocked(k, cs, pairingExpired)})
			}
		}
		p.mu.Unlock()
		for _, conn := range retired {
			p.emitUnpairedRequests(conn.key, conn.reqs, pairingExpired)
		}
	}
}

// unansweredTimeout is how long gc waits for a reply before giving up on it.
const unansweredTimeout = 30 * time.Second

// livePendingTimeout is how long a request may wait for its response on a
// connection whose capture stream is still open before gc treats it as a hole.
const livePendingTimeout = 10 * time.Minute

// pendingCutoffLocked picks gc's expiry cutoff for one connection: the long
// live-stream backstop while a capture stream still feeds it, the normal
// cutoff otherwise. Caller holds p.mu.
func (p *pipeline) pendingCutoffLocked(key connTuple, cutoff, liveCutoff time.Time) time.Time {
	if stream := p.pairingStreams[key]; stream != nil && stream.refs > 0 {
		return liveCutoff
	}
	return cutoff
}

// --- helpers ----------------------------------------------------------------

// connKey is the connTuple of one packet or stream direction, taken from the
// raw endpoint bytes so the per-packet path never formats a string.
func connKey(netFlow, transport gopacket.Flow) connTuple {
	srcIP, dstIP := netFlow.Endpoints()
	srcPort, dstPort := transport.Endpoints()
	return newConnTuple(addrPortOf(srcIP, srcPort), addrPortOf(dstIP, dstPort))
}

func addrPortOf(ip, port gopacket.Endpoint) netip.AddrPort {
	addr, _ := netip.AddrFromSlice(ip.Raw()) // always 4 or 16 bytes for an IP layer
	var n uint16
	if raw := port.Raw(); len(raw) == 2 {
		n = binary.BigEndian.Uint16(raw)
	}
	return netip.AddrPortFrom(addr.Unmap(), n)
}

func flowEndpoints(netFlow, transport gopacket.Flow) (src, dst api.Endpoint) {
	src = api.Endpoint{IP: netFlow.Src().String(), Port: portOf(transport.Src().String())}
	dst = api.Endpoint{IP: netFlow.Dst().String(), Port: portOf(transport.Dst().String())}
	return
}

func portOf(s string) int {
	n, _ := strconv.Atoi(s)
	return n
}

// decompressBody transparently inflates a gzip/deflate-encoded HTTP body so
// it's readable in the UI and matchable by request.body/response.body
// filters, which otherwise never see anything but opaque compressed bytes —
// the majority of real-world HTTP APIs respond compressed. body is the
// already bodyCap-bounded raw (compressed) bytes readHTTPBody produced, so
// decompression only ever processes at most bodyCap input bytes; the output
// is separately capped at limit bytes as a zip-bomb guard, since a small
// compressed payload can still expand enormously. A body that was itself cut
// off mid-stream, or that isn't actually valid gzip/deflate despite the
// header, falls back to the original bytes unchanged rather than erroring.
func decompressBody(body string, truncated bool, contentEncoding string, limit int) (string, bool) {
	if body == "" || limit <= 0 {
		return body, truncated
	}
	var zr io.Reader
	switch strings.ToLower(strings.TrimSpace(contentEncoding)) {
	case "gzip":
		gr, err := acquireGzipReader(strings.NewReader(body))
		if err != nil {
			return body, truncated
		}
		defer releaseGzipReader(gr)
		zr = gr
	case "deflate":
		fr := acquireFlateReader(strings.NewReader(body))
		defer releaseFlateReader(fr)
		zr = fr
	default:
		return body, truncated
	}

	var out bytes.Buffer
	n, err := io.CopyN(&out, zr, int64(limit)+1)
	if n == 0 && err != nil && err != io.EOF {
		return body, truncated // header claimed gzip/deflate but the body isn't
	}
	decompressed := out.String()
	if int64(len(decompressed)) > int64(limit) {
		decompressed = decompressed[:limit]
		truncated = true
	}
	return decompressed, truncated
}

// gzipReaderPool / flateReaderPool recycle the decompressors decompressBody
// uses. A fresh gzip.Reader (and the flate decompressor inside it) carries a
// ~32 KiB sliding-window dictionary plus Huffman tables — on the order of 57 KB
// of fresh garbage for every compressed HTTP response, and compressed is the
// norm for real APIs.
//
// Reuse is safe regardless of how the previous user left the reader: both
// Reset implementations reinitialise the decompressor's whole state (window,
// tables, error, step) before touching the new input, so a reader abandoned
// mid-stream — which is exactly what the zip-bomb guard below does, since
// io.CopyN(limit+1) stops without draining — is indistinguishable from a fresh
// one after Reset. Nothing may be read from a pooled reader before Reset.
var (
	gzipReaderPool  sync.Pool // *gzip.Reader
	flateReaderPool sync.Pool // io.ReadCloser, also a flate.Resetter
)

// acquireGzipReader returns a gzip reader positioned on r, recycled when
// possible. An error means the body isn't valid gzip after all; the reader is
// still returned to the pool (a failed Reset leaves it reusable — Reset clears
// the state before it parses the header).
func acquireGzipReader(r io.Reader) (*gzip.Reader, error) {
	gr, _ := gzipReaderPool.Get().(*gzip.Reader)
	if gr == nil {
		return gzip.NewReader(r)
	}
	if err := gr.Reset(r); err != nil {
		gzipReaderPool.Put(gr)
		return nil, err
	}
	return gr, nil
}

func releaseGzipReader(gr *gzip.Reader) {
	_ = gr.Close() // no-op for resources, but keep the original Close-before-reuse
	gzipReaderPool.Put(gr)
}

// acquireFlateReader returns a flate reader positioned on r, recycled when
// possible. flate's Resetter never fails in practice (no header to parse, and
// a nil dictionary is always valid), but a reader we could not reset is
// discarded rather than reused.
func acquireFlateReader(r io.Reader) io.ReadCloser {
	fr, _ := flateReaderPool.Get().(io.ReadCloser)
	if fr == nil {
		return flate.NewReader(r)
	}
	if rs, ok := fr.(flate.Resetter); ok {
		if err := rs.Reset(r, nil); err == nil {
			return fr
		}
	}
	return flate.NewReader(r)
}

func releaseFlateReader(fr io.ReadCloser) {
	fr.Close()
	flateReaderPool.Put(fr)
}

// safeBody replaces a non-printable body with a bounded hex preview plus its
// true byte length, instead of storing raw bytes that would corrupt JSON/UI
// rendering. Printable UTF-8 passes through unchanged. Applies to HTTP and
// AMQP bodies, mirroring how dissect_redis.go's redisDisplay already renders
// binary Redis values.
func safeBody(s string) string {
	if isRedisPrintable(s) {
		return s
	}
	return binaryPreview(s)
}

// capReader tees up to max bytes into buf while passing every read through. It
// records the first "connection head" bytes of one direction for the Raw view.
//
// One capReader is owned by exactly one dissector goroutine (see
// pipeline.capture — it is created per direction inside consumeHTTPID and
// friends and never published), so the memo fields below need no locking.
type capReader struct {
	r     io.Reader
	buf   []byte
	total int
	max   int

	// cachedData memoises the captured sample, keyed by cachedLen. On a
	// keep-alive connection raw() is called once per emitted entry but returns
	// the very same connection-head bytes every time, so without this the
	// snapshot is rebuilt per entry for the life of the connection.
	cachedData []byte
	cachedLen  int

	// scrub masks credentials in each new snapshot (SEC-10), nil when no
	// redaction applies. It runs on the copy, never on buf, so a credential
	// cut by an earlier, shorter snapshot is re-evaluated in full context.
	scrub rawScrubber
}

func newCapReader(r io.Reader, max int, scrub rawScrubber) *capReader {
	return &capReader{r: r, max: max, buf: make([]byte, 0, max), scrub: scrub}
}

func (c *capReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if n > 0 {
		c.total += n
		if room := c.max - len(c.buf); room > 0 {
			take := n
			if take > room {
				take = room
			}
			c.buf = append(c.buf, p[:take]...)
		}
	}
	return n, err
}

func (c *capReader) raw() *api.RawView {
	if len(c.buf) == 0 {
		return nil
	}
	// Reuse the previous snapshot whenever buf hasn't changed. That test can be
	// a length comparison because Read only ever *appends* to buf and stops
	// appending for good once len(buf) reaches max — buf is append-only and
	// then frozen, so an unchanged length means byte-for-byte unchanged
	// content.
	//
	// The snapshot is a copy rather than c.buf itself: the entry outlives this
	// call and is marshaled later (see sink.assembleBatch), while c.buf keeps
	// being appended to until it freezes at max. Sharing the slice would be
	// *almost* safe — append writes past len, so the bytes an entry can see
	// never change — but it would alias capture state into shipped entries for
	// no gain, since one copy per growth step is amortised across every entry
	// the connection produces.
	if c.cachedLen != len(c.buf) {
		c.cachedData = append([]byte(nil), c.buf...)
		c.cachedLen = len(c.buf)
		if c.scrub != nil {
			c.scrub(c.cachedData)
		}
	}
	// Only Data is memoised: c.total keeps counting every byte read long after
	// buf has frozen at max, so Bytes and Truncated must be recomputed on every
	// call. Returning a cached *RawView wholesale would freeze the byte count of
	// a long-lived connection at whatever it was on the first entry.
	return &api.RawView{
		Data:      c.cachedData,
		Bytes:     c.total,
		Truncated: c.total > len(c.buf),
	}
}

// capture wraps a stream reader with a bounded recording tee (for the Raw view)
// unless raw capture is disabled (rawCap < 0), in which case cr is nil. scrub
// (see rawScrubberFor) masks credentials in the recorded sample.
func (p *pipeline) capture(r io.Reader, scrub rawScrubber) (io.Reader, *capReader) {
	if p.rawCap < 0 {
		return r, nil
	}
	cr := newCapReader(r, p.rawCap, scrub)
	return cr, cr
}

// rawOf returns the RawView for a capReader, or nil when raw capture is off.
func rawOf(cr *capReader) *api.RawView {
	if cr == nil {
		return nil
	}
	return cr.raw()
}

// rawViewFromBytes builds a RawView from a single already-available byte
// slice — for capture paths with no bufio.Reader to tee (DNS, generic L4/ICMP
// flows), unlike the streaming capReader above. Returns nil when raw capture
// is disabled (cap < 0) or b is empty.
func rawViewFromBytes(b []byte, cap int) *api.RawView {
	if cap < 0 || len(b) == 0 {
		return nil
	}
	limit := len(b)
	if limit > cap {
		limit = cap
	}
	// Copy: b is typically a packet buffer the capture layer reuses, so the
	// entry must not keep a window onto it.
	return &api.RawView{
		Data:      append([]byte(nil), b[:limit]...),
		Bytes:     len(b),
		Truncated: len(b) > limit,
	}
}

// sensitiveQueryParams are credential-bearing URL query parameter names
// whose values are scrubbed when redaction is on (names are kept so a
// scrubbed param's presence stays observable) — reuses redactHeaders rather
// than a dedicated flag, since both are the same "don't leak HTTP
// credentials into the capture" concern with the same safe default (on).
var sensitiveQueryParams = map[string]bool{
	"access_token":  true,
	"api_key":       true,
	"apikey":        true,
	"auth":          true,
	"client_secret": true,
	"id_token":      true,
	"password":      true,
	"refresh_token": true,
	"secret":        true,
	"session_token": true,
	"sig":           true,
	"signature":     true,
	"token":         true,
}

func requestTarget(req *http.Request, redact bool) (string, map[string]string) {
	u := req.URL
	if redact {
		if i := strings.IndexByte(req.RequestURI, '#'); i >= 0 {
			// A literal fragment isn't valid on the wire. net/http may accept
			// it as path or query text, hiding the delimiter from redaction.
			var err error
			u, err = url.ParseRequestURI(req.RequestURI[:i])
			if err != nil {
				return redactedValue, nil
			}
		}
	}
	return redactedRequestURI(u, redact), parseQuery(u, redact)
}

// parseQuery renders a URL's query parameters as a flat map (nil if none),
// scrubbing sensitiveQueryParams values when redact is on.
func parseQuery(u *url.URL, redact bool) map[string]string {
	if u == nil || u.RawQuery == "" {
		return nil
	}
	q, err := url.ParseQuery(u.RawQuery)
	if redact && err != nil {
		return nil // do not expose a partial parse of a malformed query
	}
	if len(q) == 0 {
		return nil
	}
	out := make(map[string]string, len(q))
	for k, v := range q {
		if redact && sensitiveParamName(k) {
			out[k] = redactedValue
			continue
		}
		out[k] = strings.Join(v, ", ")
	}
	return out
}

// redactedRequestURI renders u's path+query the way url.URL.RequestURI()
// does, but with sensitiveQueryParams values scrubbed — used for Path and
// Summary, which otherwise embed the raw (unredacted) query string even
// when HTTP.Query itself is scrubbed via parseQuery. Falls back to the
// original RequestURI() when nothing needed scrubbing, since re-encoding an
// untouched query string (net/url.Values.Encode sorts keys and re-escapes)
// would otherwise change formatting for no reason.
//
// The final redactSensitiveSpans pass keeps the target in step with the Raw
// view (scrubHTTPRaw): `;name=value` path parameters and names the raw
// scrubber treats as malformed are hidden in both.
func redactedRequestURI(u *url.URL, redact bool) string {
	if !redact {
		return u.RequestURI()
	}
	if u.RawQuery == "" {
		return redactSensitiveSpans(u.RequestURI())
	}
	q, err := url.ParseQuery(u.RawQuery)
	changed := err != nil // malformed input must never fall back to the raw URI
	for k := range q {
		if sensitiveParamName(k) {
			q[k] = []string{redactedValue}
			changed = true
		}
	}
	if !changed {
		return redactSensitiveSpans(u.RequestURI())
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	path = redactSensitiveSpans(path)
	if err != nil {
		return path + "?" + url.QueryEscape(redactedValue)
	}
	return path + "?" + q.Encode()
}

// sensitiveHeaders are credential-bearing headers whose values are scrubbed
// when redaction is on (keys are kept so their presence stays observable).
var sensitiveHeaders = map[string]bool{
	"authorization":             true,
	"proxy-authorization":       true,
	"cookie":                    true,
	"set-cookie":                true,
	"x-api-key":                 true,
	"x-auth-token":              true,
	"x-crowdsec-appsec-api-key": true,
}

const redactedValue = "[REDACTED]"

func (p *pipeline) flattenHeaders(h http.Header) map[string]string {
	out := make(map[string]string, len(h))
	for k, v := range h {
		lk := strings.ToLower(k)
		if p.essentialHeadersOnly && !essentialHeaders[lk] {
			continue
		}
		if p.redactHeaders && sensitiveHeaders[lk] {
			out[lk] = redactedValue
			continue
		}
		val := strings.Join(v, ", ")
		if p.redactHeaders {
			// Same spans scrubHTTPRaw masks in the Raw view: credential query
			// or fragment parameters and URL userinfo in Location, Referer,
			// Refresh, forwarded-URI headers and the like.
			val = redactSensitiveSpans(val)
		}
		out[lk] = val
	}
	return out
}

// correlationID extracts an end-to-end trace/request id from an HTTP request's
// headers (EXT-3), which flattenHeaders has already lowercased the keys of.
// Precedence: the W3C traceparent trace-id, else x-request-id, else
// x-correlation-id. Returns "" when none is present — the id is never
// fabricated. A traceparent that doesn't yield a valid trace-id falls through
// to the x-request-id/x-correlation-id headers rather than being surfaced raw.
func correlationID(headers map[string]string) string {
	if len(headers) == 0 {
		return ""
	}
	if id := traceparentTraceID(headers["traceparent"]); id != "" {
		return id
	}
	if id := headers["x-request-id"]; id != "" {
		return id
	}
	return headers["x-correlation-id"]
}

// traceparentTraceID returns the 32-hex trace-id from a W3C traceparent value,
// which is the second hyphen-delimited field of
// "00-<32hextrace>-<16hexspan>-<flags>". Returns "" when the value doesn't have
// that shape (so the caller can fall back to another correlation header).
func traceparentTraceID(tp string) string {
	if tp == "" {
		return ""
	}
	parts := strings.Split(tp, "-")
	if len(parts) < 2 {
		return ""
	}
	id := parts[1]
	if len(id) != 32 || !isHexString(id) {
		return ""
	}
	return id
}

// isHexString reports whether s is entirely hex digits (either case).
func isHexString(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return true
}

// truncate shortens s to at most n runes, appending an ellipsis when cut.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// dnsRcodeName renders a response code with the canonical short DNS name (e.g.
// "NXDOMAIN"), used for the DNSDetail.Rcode field and the dns.rcode filter.
func dnsRcodeName(c layers.DNSResponseCode) string {
	switch c {
	case layers.DNSResponseCodeNoErr:
		return "NOERROR"
	case layers.DNSResponseCodeFormErr:
		return "FORMERR"
	case layers.DNSResponseCodeServFail:
		return "SERVFAIL"
	case layers.DNSResponseCodeNXDomain:
		return "NXDOMAIN"
	case layers.DNSResponseCodeNotImp:
		return "NOTIMP"
	case layers.DNSResponseCodeRefused:
		return "REFUSED"
	default:
		return c.String()
	}
}

// dnsQuestions renders the question section into wire DNSQuestion values.
func dnsQuestions(qs []layers.DNSQuestion) []api.DNSQuestion {
	if len(qs) == 0 {
		return nil
	}
	out := make([]api.DNSQuestion, 0, len(qs))
	for _, q := range qs {
		out = append(out, api.DNSQuestion{
			Name:  string(q.Name),
			Type:  q.Type.String(),
			Class: q.Class.String(),
		})
	}
	return out
}

// dnsRecords renders a resource-record section into wire DNSRecord values.
func dnsRecords(rrs []layers.DNSResourceRecord) []api.DNSRecord {
	if len(rrs) == 0 {
		return nil
	}
	out := make([]api.DNSRecord, 0, len(rrs))
	for _, rr := range rrs {
		out = append(out, api.DNSRecord{
			Name:       string(rr.Name),
			Type:       rr.Type.String(),
			TTL:        rr.TTL,
			TTLPresent: rr.Type != layers.DNSTypeOPT,
			Data:       dnsRecordData(rr),
		})
		if rr.Type == layers.DNSTypeOPT {
			out[len(out)-1].TTL = 0
		}
	}
	return out
}

// dnsRecordData renders the rdata of a resource record to a printable string.
func dnsRecordData(rr layers.DNSResourceRecord) string {
	switch rr.Type {
	case layers.DNSTypeMX:
		return fmt.Sprintf("%d %s", rr.MX.Preference, dnsTarget(rr.MX.Name))
	case layers.DNSTypeSRV:
		return fmt.Sprintf("%d %d %d %s", rr.SRV.Priority, rr.SRV.Weight, rr.SRV.Port, dnsTarget(rr.SRV.Name))
	case layers.DNSTypeSOA:
		return fmt.Sprintf("%s %s %d %d %d %d %d", dnsTarget(rr.SOA.MName), dnsTarget(rr.SOA.RName), rr.SOA.Serial, rr.SOA.Refresh, rr.SOA.Retry, rr.SOA.Expire, rr.SOA.Minimum)
	}
	switch {
	case rr.IP != nil:
		return rr.IP.String()
	case len(rr.CNAME) > 0:
		return string(rr.CNAME)
	case len(rr.NS) > 0:
		return string(rr.NS)
	case len(rr.PTR) > 0:
		return string(rr.PTR)
	case len(rr.TXTs) > 0:
		return dnsTXTData(rr.TXTs)
	default:
		return ""
	}
}

// dnsTXTData leaves simple single strings readable. Other values use quoted
// chunks with byte escapes, preserving boundaries and arbitrary wire bytes.
func dnsTXTData(chunks [][]byte) string {
	if len(chunks) == 1 && len(chunks[0]) > 0 {
		safe := true
		for _, b := range chunks[0] {
			if b < 0x20 || b > 0x7e || b == '"' || b == '\\' {
				safe = false
				break
			}
		}
		if safe {
			return string(chunks[0])
		}
	}
	parts := make([]string, len(chunks))
	for i, chunk := range chunks {
		var b strings.Builder
		b.WriteByte('"')
		for _, c := range chunk {
			switch {
			case c == '"' || c == '\\':
				b.WriteByte('\\')
				b.WriteByte(c)
			case c < 0x20 || c > 0x7e:
				fmt.Fprintf(&b, "\\x%02x", c)
			default:
				b.WriteByte(c)
			}
		}
		b.WriteByte('"')
		parts[i] = b.String()
	}
	return strings.Join(parts, " ")
}

func dnsTarget(name []byte) string {
	if len(name) == 0 {
		return "."
	}
	return string(name)
}

func dnsOutcome(dns *layers.DNS, questions []dnsQuestion) (outcome, status string) {
	switch dns.ResponseCode {
	case layers.DNSResponseCodeNXDomain:
		return "nxdomain", "error"
	case layers.DNSResponseCodeServFail:
		return "servfail", "error"
	case layers.DNSResponseCodeRefused:
		return "refused", "error"
	case layers.DNSResponseCodeNoErr:
		if dns.TC || len(questions) == 0 {
			return "other", "warning" // an incomplete reply is not proof of no data
		}
		const dnsTypeAny = 255
		for _, q := range questions {
			for _, a := range dns.Answers {
				if (q.typ == a.Type || q.typ == dnsTypeAny) && (q.class == a.Class || q.class == layers.DNSClassAny) {
					return "answer", "success"
				}
			}
		}
		return "nodata", "warning"
	default:
		return "other", "error"
	}
}
