package worker

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pablocolson/k8shark/pkg/api"
	"golang.org/x/net/http/httpguts"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

const (
	h2MaxTrackedPairs = 8192
	h2MaxConnections  = 256
	h2MaxStreams      = 64
	h2MaxFrame        = 16 << 10
	h2MaxHeaderBlock  = 32 << 10
	h2MaxFragments    = 32
	h2MaxHeaderString = 4 << 10
	h2MaxHPACKTable   = 4 << 10
	h2MaxMetadata     = 1024
	h2Version         = "HTTP/2.0"
)

// Bind readers at TCP stream creation, not when either goroutine happens to
// recognize HTTP/2. On the first reassembly close the binding is sealed: a new
// direction with a reused tuple cannot join the old connection.
type h2Direction struct {
	pair *h2Pair
	side int
}

type h2Pair struct {
	p     *pipeline
	key   connTuple
	first connID
	// joined is guarded by pipeline.h2Mu; sealedSolo is set before closing
	// the lone direction's reader.
	joined     bool
	sealedSolo atomic.Bool

	mu               sync.Mutex
	ended            [2]bool
	reserved         bool
	stopped          atomic.Bool
	clientSide       int
	client           connID
	confirmed        bool
	highClientStream uint32
	lastServerStream uint32 // GOAWAY limit, initially all client stream IDs
	streams          map[uint32]*h2Stream
}

func (p *pipeline) trackH2Direction(c connID) *h2Direction {
	key := c.key()
	p.h2Mu.Lock()
	defer p.h2Mu.Unlock()
	pair := p.h2Pairs[key]
	if pair != nil {
		if pair.joined || c == pair.first {
			return nil
		}
		pair.joined = true
		return &h2Direction{pair: pair, side: 1}
	}
	if len(p.h2Pairs) >= h2MaxTrackedPairs {
		return nil
	}
	pair = p.newH2Pair(c)
	p.h2Pairs[key] = pair
	return &h2Direction{pair: pair}
}

func (p *pipeline) newH2Pair(c connID) *h2Pair {
	return &h2Pair{p: p, key: c.key(), first: c, clientSide: -1, lastServerStream: 1<<31 - 1}
}

func (d *h2Direction) detach() {
	if d == nil {
		return
	}
	pair := d.pair
	pair.p.h2Mu.Lock()
	if pair.p.h2Pairs[pair.key] == pair {
		delete(pair.p.h2Pairs, pair.key)
		pair.sealedSolo.Store(!pair.joined)
	}
	pair.p.h2Mu.Unlock()
}

func (d *h2Direction) finish() {
	if d == nil {
		return
	}
	c := d.pair
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ended[d.side] = true
	if c.confirmed && (d.side != c.clientSide || c.sealedSolo.Load()) {
		for id, s := range c.streams {
			if s.request != nil {
				c.emit(id, s, "incomplete", "response direction ended before END_STREAM")
			}
		}
	}
	if (c.ended[0] && c.ended[1]) || c.sealedSolo.Load() {
		c.clearStreamsLocked()
		c.releaseSlotLocked()
	}
}

func (c *h2Pair) releaseSlotLocked() {
	if c.reserved {
		<-c.p.h2Slots
		c.reserved = false
	}
}

func (d *h2Direction) begin(client bool) bool {
	c := d.pair
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stopped.Load() {
		return false
	}
	clientSide := d.side
	if !client {
		clientSide = 1 - d.side
	}
	if c.clientSide != -1 && c.clientSide != clientSide {
		c.stopLocked("conflicting HTTP/2 connection prefaces")
		return false
	}
	if !c.reserved {
		select {
		case c.p.h2Slots <- struct{}{}:
			c.reserved = true
		default:
			c.stopLocked("HTTP/2 connection budget exceeded")
			return false
		}
		c.streams = make(map[uint32]*h2Stream)
	}
	c.clientSide = clientSide
	return true
}

func (c *h2Pair) stop(reason string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.stopLocked(reason)
}

func (c *h2Pair) stopLocked(reason string) {
	if c.stopped.Swap(true) {
		return
	}
	if c.clientSide != -1 || reason == "HTTP/2 connection budget exceeded" {
		c.p.log.Debug("abandoning HTTP/2 decode", "reason", reason)
	}
	for id, s := range c.streams {
		if s.request != nil {
			c.emit(id, s, "incomplete", reason)
		}
	}
	c.clearStreamsLocked()
	c.releaseSlotLocked()
}

func (p *pipeline) sniffHTTP2(br *bufio.Reader, wire *httpWireReader, d *h2Direction) bool {
	first, _ := br.Peek(1)
	if len(first) == 0 || (first[0] != 'P' && first[0] != 0) {
		return false
	}
	prefix, _ := br.Peek(4)
	var client bool
	switch {
	case string(prefix) == "PRI ":
		b, _ := br.Peek(len(http2.ClientPreface))
		if string(b) != http2.ClientPreface {
			return false
		}
		client = true
	case len(prefix) == 4 && prefix[0] == 0 && prefix[3] == byte(http2.FrameSettings):
		// A server can send SETTINGS before the client's preface. These
		// bytes only select a speculative decoder; no entries are published
		// until the opposite direction confirms prior knowledge.
		b, _ := br.Peek(9)
		if len(b) != 9 || b[4]&byte(http2.FlagSettingsAck) != 0 || b[5]&0x7f|b[6]|b[7]|b[8] != 0 {
			return false
		}
		length := int(b[1])<<8 | int(b[2])
		if length > h2MaxFrame || length%6 != 0 {
			return false
		}
	default:
		return false
	}

	if d == nil {
		if client {
			p.log.Debug("abandoning HTTP/2 decode", "reason", "no connection binding available")
		}
		return true
	}
	if !d.begin(client) {
		return true
	}
	if client {
		// Peek already buffered the complete preface.
		_, _ = br.Discard(len(http2.ClientPreface))
	}
	d.consume(br, wire, client)
	return true
}

func (d *h2Direction) consume(br *bufio.Reader, wire *httpWireReader, client bool) {
	fr := http2.NewFramer(nil, br)
	fr.SetMaxReadFrameSize(h2MaxFrame)
	fr.SetReuseFrames()
	var headers h2Headers
	decoder := hpack.NewDecoder(h2MaxHPACKTable, func(f hpack.HeaderField) { headers.add(f) })
	decoder.SetMaxStringLength(h2MaxHeaderString)
	var block []byte
	var fragments int
	var id uint32
	var headerStart time.Time
	var endStream bool
	for first := true; ; first = false {
		if d.pair.stopped.Load() {
			return
		}
		if _, err := br.Peek(1); err != nil {
			if fragments != 0 || first || !errors.Is(err, io.EOF) {
				d.pair.stop("incomplete HTTP/2 preface or header block")
			}
			return
		}
		if d.pair.stopped.Load() {
			return
		}
		start := wire.boundary(br, nil, false)
		frame, err := readH2Frame(fr, br)
		if err != nil {
			switch {
			case errors.Is(err, http2.ErrFrameTooLarge):
				d.pair.stop("HTTP/2 frame size limit exceeded")
			case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
				d.pair.stop("truncated HTTP/2 frame")
			default:
				d.pair.stop("invalid HTTP/2 framing")
			}
			return
		}
		end := wire.boundary(br, nil, true)
		if first {
			settings, ok := frame.parsed.(*http2.SettingsFrame)
			if !ok || settings.IsAck() || settings.ForeachSetting(http2.Setting.Valid) != nil {
				d.pair.stop("invalid HTTP/2 initial SETTINGS")
				return
			}
			if client {
				d.pair.confirm(d.side)
			}
			continue
		}

		var fragment []byte
		var headersDone bool
		switch f := frame.parsed.(type) {
		case *http2.HeadersFrame:
			id, headerStart, endStream = f.StreamID, start, f.StreamEnded()
			fragment, headersDone = f.HeaderBlockFragment(), f.HeadersEnded()
		case *http2.ContinuationFrame:
			fragment, headersDone = f.HeaderBlockFragment(), f.HeadersEnded()
		default:
			if !d.pair.handleFrame(frame, client, end) {
				return
			}
			continue
		}
		fragments++
		if fragments > h2MaxFragments || len(block)+len(fragment) > h2MaxHeaderBlock {
			d.pair.stop("HTTP/2 header block limit exceeded")
			return
		}
		if !headersDone {
			block = append(block, fragment...)
			continue
		}
		data := fragment
		if fragments > 1 {
			block = append(block, fragment...)
			data = block
		}
		headers = h2Headers{}
		_, writeErr := decoder.Write(data)
		closeErr := decoder.Close()
		clear(block)
		block, fragments = block[:0], 0
		if writeErr != nil || closeErr != nil || headers.invalid {
			d.pair.stop("invalid or oversized HTTP/2 headers (HPACK or fields)")
			return
		}
		if !d.pair.handleHeaders(id, client, headers, endStream, headerStart, end) {
			return
		}
	}
}

type h2Frame struct {
	http2.FrameHeader
	parsed       http2.Frame
	lastStreamID uint32
}

func readH2Frame(fr *http2.Framer, br *bufio.Reader) (h2Frame, error) {
	header, err := fr.ReadFrameHeader()
	f := h2Frame{FrameHeader: header}
	if err != nil {
		return f, err
	}
	remaining := int(header.Length)
	// Discard opaque payloads without buffering them in the framer, whose
	// optional upstream debug logger could otherwise print their contents.
	switch header.Type {
	case http2.FrameData:
		if header.StreamID == 0 {
			return f, http2.ConnectionError(http2.ErrCodeProtocol)
		}
		if header.Flags.Has(http2.FlagDataPadded) {
			if remaining == 0 {
				return f, http2.ConnectionError(http2.ErrCodeProtocol)
			}
			padding, err := br.ReadByte()
			if err != nil {
				return f, err
			}
			remaining--
			if int(padding) > remaining {
				return f, http2.ConnectionError(http2.ErrCodeProtocol)
			}
		}
	case http2.FramePing:
		if remaining != 8 || header.StreamID != 0 {
			return f, http2.ConnectionError(http2.ErrCodeProtocol)
		}
	case http2.FrameGoAway:
		var fixed [8]byte
		if remaining < len(fixed) || header.StreamID != 0 {
			return f, http2.ConnectionError(http2.ErrCodeProtocol)
		}
		if _, err := io.ReadFull(br, fixed[:]); err != nil {
			return f, err
		}
		remaining -= len(fixed)
		f.lastStreamID = binary.BigEndian.Uint32(fixed[:4]) & (1<<31 - 1)
	default:
		f.parsed, err = fr.ReadFrameForHeader(header)
		return f, err
	}
	_, err = br.Discard(remaining)
	return f, err
}

func (c *h2Pair) confirm(side int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.stopped.Load() {
		c.confirmed = true
		c.client = c.first
		if side != 0 {
			c.client = connID{srcIP: c.first.dstIP, dstIP: c.first.srcIP, srcPort: c.first.dstPort, dstPort: c.first.srcPort}
		}
	}
}

const (
	h2Method = 1 << iota
	h2Scheme
	h2Authority
	h2Path
	h2Status
	h2Protocol
)

type h2Headers struct {
	method, scheme, authority, host, path, mediaType string
	pseudo                                           uint8
	status                                           int
	grpcStatus                                       *int
	hasGRPCStatus, hasMediaType, regular, invalid    bool
	size                                             int
}

func (h *h2Headers) add(f hpack.HeaderField) {
	if h.invalid {
		return
	}
	h.size += len(f.Name) + len(f.Value) + 32 // HPACK header list accounting
	if h.size > h2MaxHeaderBlock || !httpguts.ValidHeaderFieldValue(f.Value) {
		h.invalid = true
		return
	}
	if strings.HasPrefix(f.Name, ":") {
		h.addPseudo(f)
		return
	}
	h.regular = true
	if !httpguts.ValidHeaderFieldName(f.Name) || strings.ToLower(f.Name) != f.Name {
		h.invalid = true
		return
	}
	switch f.Name {
	case "connection", "proxy-connection", "keep-alive", "transfer-encoding", "upgrade":
		h.invalid = true
	case "te":
		h.invalid = !strings.EqualFold(strings.TrimSpace(f.Value), "trailers")
	case "host":
		h.host = h2Host(f.Value)
	case "content-type":
		if h.hasMediaType {
			h.invalid = true
			return
		}
		h.hasMediaType = true
		media, _, _ := strings.Cut(f.Value, ";")
		if len(media) <= 128 {
			if media, _, err := mime.ParseMediaType(strings.TrimSpace(media)); err == nil && strings.Contains(media, "/") {
				h.mediaType = strings.Clone(media)
			}
		}
	case "grpc-status":
		if h.hasGRPCStatus {
			h.grpcStatus = nil
		} else if code, err := strconv.Atoi(f.Value); err == nil && code >= 0 && code <= 16 && strconv.Itoa(code) == f.Value {
			h.grpcStatus = new(code)
		}
		h.hasGRPCStatus = true
	}
}

func (h *h2Headers) addPseudo(f hpack.HeaderField) {
	var field uint8
	switch f.Name {
	case ":method":
		field = h2Method
		h.method = f.Value
		h.invalid = len(f.Value) > 32 || !httpguts.ValidHeaderFieldName(f.Value)
	case ":scheme":
		field = h2Scheme
		h.scheme = f.Value
	case ":authority":
		field = h2Authority
		h.authority = h2Host(f.Value)
	case ":path":
		field = h2Path
		// Do not retain any of the query string, even in the backing
		// storage of the saved path.
		path, _, _ := strings.Cut(f.Value, "?")
		h.invalid = len(path) > h2MaxMetadata || strings.ContainsAny(path, "# \t") || (path != "*" && !strings.HasPrefix(path, "/"))
		if !h.invalid {
			h.path = strings.Clone(path)
		}
	case ":status":
		field = h2Status
		code, err := strconv.Atoi(f.Value)
		h.invalid = err != nil || len(f.Value) != 3 || code < 100 || code > 599 || code == 101
		h.status = code
	case ":protocol":
		field = h2Protocol
		h.invalid = !httpguts.ValidHeaderFieldName(f.Value)
	default:
		h.invalid = true
	}
	h.invalid = h.invalid || h.regular || h.pseudo&field != 0
	h.pseudo |= field
}

func h2Host(host string) string {
	if len(host) > h2MaxMetadata || !httpguts.ValidHostHeader(host) || strings.ContainsAny(host, "@/?#") {
		return ""
	}
	return host
}

func (h h2Headers) validRequest() bool {
	if h.pseudo&h2Method == 0 || h.pseudo&h2Status != 0 {
		return false
	}
	if h.method == "CONNECT" && h.pseudo&h2Protocol == 0 {
		return h.authority != "" && h.pseudo == h2Method|h2Authority
	}
	return (h.scheme == "http" || h.scheme == "https") && h.pseudo&h2Path != 0 &&
		(h.pseudo&h2Protocol == 0 || (h.method == "CONNECT" && h.authority != ""))
}

type h2Message struct {
	payload    api.Payload
	start, end time.Time
	ended      bool
}

type h2Stream struct {
	request, response *h2Message
	grpcStatus        *int
	hasGRPCStatus     bool
	resetCode         *uint32
	charge            int
}

// Access to stream state and emission is serialized per connection, never
// across a read from either direction. A reply can be observed first (for
// example with reordered capture), but it can only complete its own odd ID.
func (c *h2Pair) handleHeaders(id uint32, client bool, h h2Headers, eos bool, start, end time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stopped.Load() {
		return false
	}
	if id%2 == 0 {
		c.stopLocked("unsupported HTTP/2 server-initiated stream")
		return false
	}
	s := c.streams[id]
	if client && h.pseudo != 0 {
		if !h.validRequest() || id <= c.highClientStream {
			c.stopLocked("invalid HTTP/2 request headers or stream ID")
			return false
		}
		c.highClientStream = id
		s = c.stream(id)
		if s == nil {
			return false
		}
		host := h.authority
		if h.pseudo&h2Authority == 0 {
			host = h.host
		}
		req := api.Payload{
			Method: h.method, Host: host, Path: h.path, ContentType: h.mediaType, Summary: strings.TrimSpace(h.method + " " + h.path),
		}
		if !c.chargeStream(s, pendingOverhead+payloadBytes(&req)) {
			return false
		}
		s.request = &h2Message{start: start, payload: req}
		c.p.markL7(c.key)
		if eos {
			s.request.ended, s.request.end = true, end
		}
		c.maybeEmit(id, s)
		return true
	}
	if s == nil && (id <= c.highClientStream || (!client && c.ended[c.clientSide])) {
		return true // closed or not observed; HPACK was still advanced
	}
	if client {
		if s == nil || s.request == nil || s.request.ended || !eos {
			c.stopLocked("invalid HTTP/2 request trailers")
			return false
		}
		s.request.ended, s.request.end = true, end
		return true
	}
	if h.pseudo == h2Status && h.status < 200 {
		if eos || (s != nil && s.response != nil) {
			c.stopLocked("invalid HTTP/2 informational response")
			return false
		}
		return true
	}
	s = c.stream(id)
	if s == nil {
		return false
	}
	if s.response == nil && s.resetCode == nil && h.pseudo == h2Status {
		resp := api.Payload{
			StatusCode: h.status, ContentType: h.mediaType, Summary: strings.TrimSpace(strconv.Itoa(h.status) + " " + http.StatusText(h.status)),
		}
		if !c.chargeStream(s, pendingOverhead+payloadBytes(&resp)) {
			return false
		}
		s.response = &h2Message{start: start, payload: resp}
	} else if s.response == nil || s.response.ended || s.resetCode != nil || h.pseudo != 0 || !eos {
		c.stopLocked("invalid HTTP/2 response headers or trailers")
		return false
	}
	if eos {
		s.response.ended, s.response.end = true, end
		s.grpcStatus, s.hasGRPCStatus = h.grpcStatus, h.hasGRPCStatus
		c.maybeEmit(id, s)
	}
	return true
}

func (c *h2Pair) stream(id uint32) *h2Stream {
	s := c.streams[id]
	if s == nil {
		if len(c.streams) >= h2MaxStreams {
			c.stopLocked("HTTP/2 in-flight stream limit exceeded")
			return nil
		}
		s = &h2Stream{}
		if !c.chargeStream(s, pendingOverhead) {
			return nil
		}
		c.streams[id] = s
	}
	return s
}

// The pair lock protects stream charges; pipeline.mu protects the worker's
// shared pending budget. No pipeline.mu holder enters an HTTP/2 pair.
func (c *h2Pair) chargeStream(s *h2Stream, n int) bool {
	c.p.mu.Lock()
	ok := c.p.reservePendingLocked(n)
	if ok {
		s.charge += n
	}
	c.p.mu.Unlock()
	if !ok {
		c.stopLocked(pairingBudget)
	}
	return ok
}

func (c *h2Pair) clearStreamsLocked() {
	c.p.mu.Lock()
	for _, s := range c.streams {
		c.p.releasePendingLocked(&s.charge)
	}
	c.p.mu.Unlock()
	c.streams = nil
}

func (c *h2Pair) handleFrame(frame h2Frame, client bool, end time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stopped.Load() {
		return false
	}
	id := frame.StreamID
	switch frame.Type {
	case http2.FrameData:
		s := c.streams[id]
		if s == nil && (id <= c.highClientStream || (!client && c.ended[c.clientSide])) {
			return true
		}
		var msg *h2Message
		if s != nil && s.resetCode == nil {
			msg = s.response
			if client {
				msg = s.request
			}
		}
		if msg == nil || msg.ended {
			c.stopLocked("HTTP/2 DATA outside an open message")
			return false
		}
		if frame.Flags.Has(http2.FlagDataEndStream) {
			msg.ended, msg.end = true, end
			c.maybeEmit(id, s)
		}
	case http2.FrameRSTStream:
		s := c.streams[id]
		if s == nil && (id <= c.highClientStream || (!client && c.ended[c.clientSide])) {
			return true
		}
		if client && (s == nil || s.request == nil) {
			c.stopLocked("HTTP/2 reset on idle client stream")
			return false
		}
		s = c.stream(id)
		if s == nil {
			return false
		}
		if s.response == nil || !s.response.ended {
			s.resetCode = new(uint32(frame.parsed.(*http2.RSTStreamFrame).ErrCode))
			c.maybeEmit(id, s)
		}
	case http2.FrameGoAway:
		if !client {
			c.lastServerStream = min(c.lastServerStream, frame.lastStreamID)
			for id, s := range c.streams {
				if id > c.lastServerStream && s.request != nil {
					c.maybeEmit(id, s)
				}
			}
		}
	case http2.FramePushPromise:
		c.stopLocked("HTTP/2 server push is not supported")
		return false
	case http2.FrameSettings:
		if frame.parsed.(*http2.SettingsFrame).ForeachSetting(http2.Setting.Valid) != nil {
			c.stopLocked("invalid HTTP/2 SETTINGS")
			return false
		}
	}
	return true
}

func (c *h2Pair) maybeEmit(id uint32, s *h2Stream) {
	if s.request == nil {
		return
	}
	switch {
	case s.resetCode != nil:
		c.emit(id, s, "reset", "RST_STREAM observed")
	case s.response != nil && s.response.ended:
		c.emit(id, s, "complete", "")
	case id > c.lastServerStream:
		c.emit(id, s, "incomplete", "stream not processed according to server GOAWAY")
	case c.ended[1-c.clientSide]:
		c.emit(id, s, "incomplete", "response direction ended before END_STREAM")
	}
}

func (c *h2Pair) emit(id uint32, s *h2Stream, outcome, reason string) {
	delete(c.streams, id)
	c.p.releasePending(&s.charge)
	detail := &api.HTTP2Detail{StreamID: id, Outcome: outcome, Reason: reason, ResetCode: s.resetCode}
	req := s.request.payload
	req.HTTP = &api.HTTPDetail{Version: h2Version, ContentType: req.ContentType}
	ts := s.request.start
	if ts.IsZero() {
		ts = time.Now()
	} else {
		req.HTTP.TimingSource = "capture"
		setH2Phase(&req.HTTP.UploadMs, s.request.start, s.request.end)
	}
	src, dst := c.client.endpoints()
	e := &api.Entry{
		ID: c.p.node + "-" + strconv.FormatUint(c.p.seq.Add(1), 36), Protocol: api.ProtocolHTTP,
		Timestamp: ts, LatencyUnknown: true, Node: c.p.node, NodeIP: c.p.nodeIP, Source: src, Destination: dst,
		Request: req, HTTP2: detail, L4: c.p.snapshotL4(c.key),
	}
	if s.response == nil {
		e.Pairing, e.PairingReason = api.PairingUnpairedRequest, reason
	} else {
		resp := s.response.payload
		resp.HTTP = &api.HTTPDetail{Version: h2Version, ContentType: resp.ContentType}
		var ttfb, elapsed *int64
		setH2Phase(&ttfb, s.request.start, s.response.start)
		setH2Phase(&elapsed, s.request.start, s.response.end)
		if ttfb != nil {
			resp.HTTP.TimingSource = "capture"
			resp.HTTP.TTFBMs = *ttfb
			if !s.request.end.IsZero() && s.response.start.Before(s.request.end) {
				resp.HTTP.FinalTTFBMs = new(int64(0))
				setH2Phase(&resp.HTTP.UploadOverlapMs, s.response.start, s.request.end)
			} else {
				setH2Phase(&resp.HTTP.FinalTTFBMs, s.request.end, s.response.start)
			}
		}
		setH2Phase(&resp.HTTP.DownloadMs, s.response.start, s.response.end)
		if ttfb != nil && resp.HTTP.DownloadMs != nil && elapsed != nil {
			e.ElapsedMs, e.LatencyUnknown = *elapsed, false
		}
		e.Response, e.StatusCode = resp, resp.StatusCode
	}
	if isGRPCMediaType(req.ContentType) || isGRPCMediaType(e.Response.ContentType) {
		detail.GRPC = &api.GRPCDetail{Status: s.grpcStatus}
		service, method, ok := strings.Cut(strings.TrimPrefix(req.Path, "/"), "/")
		if ok && service != "" && method != "" && !strings.Contains(method, "/") {
			detail.GRPC.Service, detail.GRPC.Method = service, method
		}
		if outcome == "complete" && s.grpcStatus == nil {
			detail.Outcome, detail.Reason = "unknown", "terminal grpc-status not observed"
			if s.hasGRPCStatus {
				detail.Reason = "invalid terminal grpc-status"
			}
		}
	}
	if detail.Outcome == "complete" {
		e.Status = classifyHTTP(e.StatusCode)
		if detail.GRPC != nil && *detail.GRPC.Status != 0 {
			e.Status = "error"
		}
	} else if detail.Outcome == "reset" {
		e.Status = "warning"
	}
	c.p.markL7(c.key)
	c.p.emit(e)
}

func isGRPCMediaType(media string) bool {
	return media == "application/grpc" || (strings.HasPrefix(media, "application/grpc+") && len(media) > len("application/grpc+"))
}

func setH2Phase(dst **int64, first, last time.Time) {
	if !last.Before(first) {
		setHTTPPhase(dst, first, last)
	}
}
