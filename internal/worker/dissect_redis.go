package worker

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/gopacket"
	"github.com/pablocolson/k8shark/pkg/api"
)

// Bounds so a garbled or TLS-encrypted stream misparsed as RESP can't drive a
// huge allocation or a stack overflow. Wire limits (maxRESPBulk,
// maxRESPElements, maxRESPWireElements, maxRESPDepth, line lengths) reject a
// value; materialization budgets (maxRESPCapture, maxRESPValueBytes,
// maxRESPKeep) only bound what is kept in memory, so an over-budget value is
// still consumed in full and the stream stays in sync. The budgets are
// cumulative over one top-level value, including nested aggregates and RESP3
// attributes: a deep or wide reply cannot multiply a per-element cap.
const (
	maxRESPBulk         = 512 << 20 // wire-sanity cap per bulk string (redis' own proto-max-bulk-len default)
	maxRESPCapture      = 8 << 10   // bulk/line bytes materialized per element; display uses a short prefix
	maxRESPValueBytes   = 1 << 20   // bytes materialized per top-level value, all elements together
	maxRESPElements     = 1 << 20   // wire elements per aggregate
	maxRESPWireElements = 1 << 24   // wire elements per top-level value, all aggregates together
	maxRESPKeep         = 4096      // elements materialized per top-level value; the rest are parsed and dropped
	maxRESPAttrs        = 32        // RESP3 attribute pairs kept per value
	maxRESPLine         = 64 << 10  // inline command line (redis' PROTO_INLINE_MAX_SIZE)
	maxRESPLenLine      = 24        // length/count header line
	maxRESPDepth        = 64        // nesting depth, attribute prefixes included (guards unbounded recursion)
)

var errRESP = errors.New("redis: RESP value exceeds bounds")

// consumeRedis dissects one direction of an AF_PACKET-discovered RESP
// connection. Thin wrapper over consumeRedisID (see conn.go).
func (p *pipeline) consumeRedis(netFlow, transport gopacket.Flow, r io.Reader, isRequest bool, proto api.Protocol) {
	p.consumeRedisID(connIDFromFlows(netFlow, transport), r, isRequest, proto)
}

// consumeRedisID dissects one direction of a RESP connection (Redis or
// Valkey — the two speak the identical RESP2/RESP3 wire protocol, so proto is
// not detected here; it is resolved by the caller from operator config keyed
// on port, see pipeline.respPorts in pipeline.go). The client side carries
// commands (RESP arrays of bulk strings); the server side carries replies.
// Unsolicited server pushes (pub/sub messages, RESP3 push frames) are emitted
// standalone rather than paired, so they don't desync request/response
// correlation. Fed by both AF_PACKET and eBPF-decrypted TLS streams.
func (p *pipeline) consumeRedisID(c connID, r io.Reader, isRequest bool, proto api.Protocol) {
	r, cr := p.capture(r, p.rawScrubberFor(proto, isRequest))
	br := bufio.NewReader(r)
	key := c.key()

	if isRequest {
		src, dst := c.endpoints()
		for {
			v, err := parseRESP(br)
			if err != nil {
				_, _ = io.Copy(io.Discard, br)
				return
			}
			args, argsCut := redisArgs(v)
			cmd, cmdCut := capQuery(redisCommandLine(v, args))
			if cmd == "" {
				continue
			}
			if p.redactHeaders {
				if redacted, ok := redactSensitiveRedisArgs(args); ok {
					args = redacted
					var cut bool
					cmd, cut = capQuery(strings.Join(redacted, " "))
					cmdCut = cmdCut || cut
				}
			}
			p.enqueueRequest(key, proto, api.Payload{
				Command:   cmd,
				Summary:   truncate(cmd, 160),
				Truncated: cmdCut || argsCut,
				Raw:       rawOf(cr),
				Redis:     &api.RedisDetail{Args: args},
			}, src, dst)
		}
	}

	// Response side: server -> client. On this flow Src is the server.
	srv, cli := c.endpoints()
	flow := c.responseFlow(proto)
	var state redisReplyState
	var group *pendingReq
	var confirmations int
	for {
		v, err := parseRESP(br)
		if err != nil {
			if group != nil {
				p.invalidateRedisPairing(key)
			}
			_, _ = io.Copy(io.Discard, br)
			return
		}
		if v.typ == '>' {
			state.resp3 = true
		}
		tag := redisPubSubTag(v)
		ack, isAck := redisSubscriptionAck(v, tag)
		isAck = isAck && (v.typ == '>' || !state.resp3)
		if !isAck && (v.typ == '>' || !state.resp3 && state.subscribed() && redisMessage(v, tag)) {
			p.emitRedisPush(srv, cli, v, proto)
			continue
		}
		pr, reason := p.redisPending(key)
		command, nargs := redisPendingCommand(pr)
		summary, body, isErr := renderRedisReply(v)
		if isAck && (v.typ == '>' || state.subscribed() || command == tag || pr == nil) {
			if command != tag || group != nil && pr != group {
				state.observe(ack)
				p.emitRedisPush(srv, cli, v, proto)
				continue
			}
			args := pr.req.Redis.Args
			if nargs > 0 && (ack.empty || confirmations+1 < min(len(args), redisMaxArgs) &&
				args[confirmations+1] != redisScalar(v.arr[1])) {
				if tag == "sunsubscribe" { // a shard migration can unsubscribe an unrelated channel
					state.observe(ack)
					p.emitRedisPush(srv, cli, v, proto)
					continue
				}
				p.invalidateRedisPairing(key)
				group, confirmations = nil, 0
				p.emitUnpairedResponse(flow, pendingResp{payload: api.Payload{Summary: tag}, status: "success"}, redisPairingGap)
				continue
			}
			group = pr
			confirmations++
			left := state.observe(ack)
			// Explicit commands get one acknowledgement per argument, even
			// duplicates. No-argument unsubscriptions end at zero for their
			// own family, or get a single null-channel acknowledgement.
			if nargs > 0 && confirmations < nargs || nargs == 0 && !ack.empty && left != 0 {
				continue
			}
			summary = fmt.Sprintf("%s (%d confirmations)", tag, confirmations)
			group, confirmations = nil, 0
		} else if group != nil {
			reason = p.invalidateRedisPairing(key)
			group, confirmations = nil, 0
		}
		status := "success"
		if isErr {
			status = "error"
		}
		reply := body
		if reply == "" {
			reply = summary
		}
		detail := &api.RedisDetail{Reply: reply, ReplyType: respTypeName(v.typ), Attributes: v.attrs}
		if isErr {
			detail.ErrorKind, detail.Slot, detail.RedirectTarget = redisError(v.str)
		}
		resp := api.Payload{
			Summary: summary,
			Body:    body,
			Size:    len(body),
			Raw:     rawOf(cr),
			Redis:   detail,
		}
		if reason == "" {
			reason = p.takeRedisPending(key, pr)
		}
		if reason != "" {
			p.emitUnpairedResponse(flow, pendingResp{payload: resp, status: status}, reason)
			continue
		}
		state.apply(command, pr.req.Redis.Args, v)
		pr.req.Redis.DBIndex = state.db
		p.emitPair(key, pr, pendingResp{payload: resp, status: status})
	}
}

// Only the reply reader advances connection state. A confirmation group keeps
// the same FIFO head until complete; it must never pop a different request if
// capture loss or eviction invalidates that head in the meantime.
func (p *pipeline) redisPending(key connTuple) (*pendingReq, string) {
	for attempt := 0; ; attempt++ {
		p.mu.Lock()
		if reason := p.unsyncedLocked(key); reason != "" {
			p.mu.Unlock()
			return nil, reason
		}
		if cs := p.conns[key]; cs != nil && len(cs.reqs) > 0 {
			pr := cs.reqs[0]
			p.mu.Unlock()
			if pr.protocol != api.ProtocolRedis && pr.protocol != api.ProtocolValkey {
				return nil, pairingNoRequest
			}
			return pr, ""
		}
		stream := p.pairingStreams[key]
		wait := stream == nil || stream.afPacket == 0
		p.mu.Unlock()
		if !wait || attempt >= completeResponsePairRetries {
			return nil, pairingNoRequest
		}
		time.Sleep(completeResponsePairDelay)
	}
}

func (p *pipeline) takeRedisPending(key connTuple, pr *pendingReq) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if reason := p.unsyncedLocked(key); reason != "" {
		return reason
	}
	cs := p.conns[key]
	if cs == nil || len(cs.reqs) == 0 || cs.reqs[0] != pr {
		return pairingNoRequest
	}
	cs.reqs[0] = nil
	cs.reqs = cs.reqs[1:]
	p.releasePendingLocked(&pr.charge)
	return ""
}

const redisPairingGap = "incomplete Redis subscription reply"

func (p *pipeline) invalidateRedisPairing(key connTuple) string {
	p.mu.Lock()
	cs := p.conns[key]
	if cs == nil {
		cs = &connState{}
		p.conns[key] = cs
	}
	retired := p.invalidatePairingLocked(key, cs, redisPairingGap)
	p.mu.Unlock()
	p.emitUnpairedRequests(key, retired, redisPairingGap)
	return redisPairingGap
}

func redisPendingCommand(pr *pendingReq) (string, int) {
	if pr == nil || pr.req.Redis == nil || len(pr.req.Redis.Args) == 0 {
		return "", 0
	}
	args := pr.req.Redis.Args
	n := len(args) - 1
	if len(args) == redisMaxArgs+1 {
		// redisArgs always supplies this generated marker instead of the
		// tail. Pair using the wire count, not the display limit.
		tail := strings.TrimSuffix(strings.TrimPrefix(args[redisMaxArgs], "… ("), " more)")
		more, _ := strconv.Atoi(tail)
		n += more - 1
	}
	return strings.ToLower(args[0]), n
}

type redisReplyState struct {
	db                        int
	resp3                     bool
	classic, patterns, shards int
	classicUnknown            bool
}

func (s *redisReplyState) subscribed() bool {
	return s.classic > 0 || s.shards > 0
}

func (s *redisReplyState) apply(command string, args []string, v respVal) {
	switch command {
	case "select":
		if len(args) == 2 && v.typ == '+' && v.str == "OK" {
			if db, err := strconv.Atoi(args[1]); err == nil && db >= 0 {
				s.db = db
			}
		}
	case "hello":
		if v.typ == '%' || v.typ == '*' {
			s.resp3 = v.typ == '%'
		}
	case "reset":
		if v.typ == '+' && v.str == "RESET" {
			*s = redisReplyState{}
		}
	}
}

type redisAck struct {
	tag   string
	count int
	empty bool
}

func redisSubscriptionAck(v respVal, tag string) (redisAck, bool) {
	if v.count() != 3 || len(v.arr) != 3 || v.arr[2].typ != ':' {
		return redisAck{}, false
	}
	switch tag {
	case "subscribe", "psubscribe", "ssubscribe", "unsubscribe", "punsubscribe", "sunsubscribe":
		channel := v.arr[1]
		count, err := strconv.Atoi(v.arr[2].str)
		if err == nil && count >= 0 && (channel.typ == '$' || channel.typ == '_') {
			return redisAck{tag: tag, count: count, empty: channel.null}, true
		}
	}
	return redisAck{}, false
}

// Classic Pub/Sub reports the combined channel/pattern count; shard Pub/Sub
// reports its own. Track the deltas per family without retaining channel names.
func (s *redisReplyState) observe(ack redisAck) int {
	if ack.tag == "ssubscribe" || ack.tag == "sunsubscribe" {
		s.shards = ack.count
		return s.shards
	}
	delta := ack.count - s.classic
	pattern := ack.tag == "psubscribe" || ack.tag == "punsubscribe"
	s.classic = ack.count
	if pattern {
		s.patterns += delta
	}
	if ack.count == 0 {
		s.classicUnknown, s.patterns = false, 0
	} else if delta < -1 || delta > 1 || s.patterns < 0 || s.patterns > s.classic {
		s.classicUnknown = true
	}
	if s.classicUnknown {
		return -1
	}
	if pattern {
		return s.patterns
	}
	return s.classic - s.patterns
}

func redisError(message string) (kind string, slot *int, target string) {
	code, rest, _ := strings.Cut(message, " ")
	kind = strings.ToLower(code)
	switch kind {
	case "moved", "ask":
		if fields := strings.Fields(rest); len(fields) == 2 {
			n, err := strconv.Atoi(fields[0])
			if err == nil && n >= 0 && n < 16384 && validRedisTarget(fields[1]) {
				return kind, &n, fields[1]
			}
		}
		return kind, nil, ""
	case "wrongtype", "noauth", "oom", "loading", "busy":
		return kind, nil, ""
	default:
		return "other", nil, ""
	}
}

func validRedisTarget(target string) bool {
	_, port, err := net.SplitHostPort(target)
	if err != nil {
		// Redis can announce an unbracketed IPv6 address.
		i := strings.LastIndexByte(target, ':')
		if i < 0 || net.ParseIP(target[:i]) == nil {
			return false
		}
		port = target[i+1:]
	}
	n, err := strconv.ParseUint(port, 10, 16)
	return err == nil && n != 0
}

// respVal is a parsed RESP2/RESP3 value. typ is the RESP type byte; 'i' marks an
// inline command.
type respVal struct {
	typ   byte
	str   string
	arr   []respVal
	null  bool
	attrs map[string]string // RESP3 |attribute pairs preceding this value

	// n is an aggregate's wire element count (2 per map pair) and size a bulk
	// string's wire length; cut reports that str or arr holds less than that
	// because a materialization budget ran out.
	n, size int
	cut     bool
}

// count is the aggregate's element count on the wire, which arr may fall
// short of once the parser stops materializing elements.
func (v respVal) count() int {
	return max(v.n, len(v.arr))
}

// parseRESP reads one complete RESP value (RESP2 and the common RESP3 types).
func parseRESP(br *bufio.Reader) (respVal, error) {
	p := respParser{br: br, bytes: maxRESPValueBytes, keep: maxRESPKeep, wire: maxRESPWireElements}
	return p.value(0, true)
}

// respParser carries the cumulative budgets of one top-level value.
type respParser struct {
	br    *bufio.Reader
	bytes int // materialized bytes left
	keep  int // materialized elements left
	wire  int // wire elements left
}

// value parses one value at depth. With keep false the value is validated
// and consumed but nothing is materialized (an element past maxRESPKeep).
func (p *respParser) value(depth int, keep bool) (respVal, error) {
	if depth > maxRESPDepth {
		return respVal{}, errRESP
	}
	t, err := p.br.ReadByte()
	if err != nil {
		return respVal{}, err
	}
	// RESP3 attributes prefix the value they annotate. Consecutive prefixes
	// are folded iteratively, each one counting as a nesting level.
	var attrs map[string]string
	for t == '|' {
		attr, err := p.aggregate('|', depth, 2, keep)
		if err != nil {
			return respVal{}, err
		}
		attrs = mergeRESPAttrs(attrs, attr)
		if depth++; depth > maxRESPDepth {
			return respVal{}, errRESP
		}
		if t, err = p.br.ReadByte(); err != nil {
			return respVal{}, err
		}
	}
	v, err := p.typed(t, depth, keep)
	if err != nil {
		return respVal{}, err
	}
	v.attrs = attrs
	return v, nil
}

func (p *respParser) typed(t byte, depth int, keep bool) (respVal, error) {
	switch t {
	case '+', '-', ':', ',', '(', '#':
		// simple string / error / integer / RESP3 double / big number / boolean
		line, cut, err := p.line(keep, maxRESPBulk)
		return respVal{typ: t, str: line, cut: cut}, err
	case '_': // RESP3 null
		_, _, err := readRESPLine(p.br, 0, maxRESPLenLine)
		return respVal{typ: t, null: true}, err
	case '$', '=', '!': // bulk string / RESP3 verbatim string or blob error
		n, err := respLength(p.br)
		if err != nil {
			return respVal{}, err
		}
		if n < 0 {
			return respVal{typ: t, null: true}, nil
		}
		if n > maxRESPBulk {
			return respVal{}, errRESP
		}
		// Materialize a bounded prefix (display/filtering only ever uses a
		// short one) and discard the rest plus the trailing CRLF, so a
		// multi-MiB SET value can't drive a matching allocation. The per-value
		// budget is shared: a few large bulks can't starve the elements after
		// them of more than their own capped share.
		take := 0
		if keep {
			take = min(n, maxRESPCapture, p.bytes)
			p.bytes -= take
		}
		var sb strings.Builder
		sb.Grow(take)
		if _, err := io.CopyN(&sb, p.br, int64(take)); err != nil {
			return respVal{}, unexpectedEOF(err)
		}
		if _, err := p.br.Discard(n - take + 2); err != nil {
			return respVal{}, unexpectedEOF(err)
		}
		return respVal{typ: t, str: sb.String(), size: n, cut: take < n}, nil
	case '*', '~', '>': // array / RESP3 set / RESP3 push (n elements)
		return p.aggregate(t, depth, 1, keep)
	case '%': // RESP3 map (n key/value pairs => 2n elements)
		return p.aggregate(t, depth, 2, keep)
	default:
		// Inline command, e.g. "PING\r\n" — t is the first char. Redis itself
		// rejects inline requests above PROTO_INLINE_MAX_SIZE.
		line, cut, err := p.line(keep, maxRESPLine-1)
		if err != nil {
			return respVal{}, err
		}
		return respVal{typ: 'i', str: string(t) + line, cut: cut}, nil
	}
}

// line reads a CRLF line charged to the value budget; limit is the longest
// line accepted on the wire.
func (p *respParser) line(keep bool, limit int) (string, bool, error) {
	want := 0
	if keep {
		want = min(maxRESPCapture, p.bytes)
	}
	line, cut, err := readRESPLine(p.br, want, limit)
	p.bytes -= len(line)
	return line, cut, err
}

// aggregate parses an aggregate (array/set/push/map/attribute). mult is 2 for
// maps and attributes.
func (p *respParser) aggregate(t byte, depth, mult int, keep bool) (respVal, error) {
	n, err := respLength(p.br)
	if err != nil {
		return respVal{}, err
	}
	if n < 0 {
		return respVal{typ: t, null: true}, nil
	}
	if n > maxRESPElements/mult {
		return respVal{}, errRESP
	}
	count := n * mult
	if p.wire -= count; p.wire < 0 {
		return respVal{}, errRESP
	}
	var arr []respVal
	if keep && count > 0 {
		arr = make([]respVal, 0, min(count, 64, max(p.keep, 1))) // grow on demand; avoid huge prealloc
	}
	for i := 0; i < count; i++ {
		keepEl := keep && p.keep > 0
		if keepEl {
			p.keep--
		}
		el, err := p.value(depth+1, keepEl)
		if err != nil {
			return respVal{}, err
		}
		if keepEl {
			arr = append(arr, el)
		}
	}
	return respVal{typ: t, arr: arr, n: count, cut: len(arr) < count}, nil
}

// respLength reads a length/count header line.
func respLength(br *bufio.Reader) (int, error) {
	line, _, err := readRESPLine(br, maxRESPLenLine, maxRESPLenLine)
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(line)
}

// readRESPLine reads one LF-terminated line, returning at most keep bytes of
// it without the trailing CR/LF and whether more was dropped. A line longer
// than limit is an error. Only the kept prefix is ever buffered beyond
// bufio's own buffer, so an endless line costs no memory.
func readRESPLine(br *bufio.Reader, keep, limit int) (string, bool, error) {
	var kept []byte
	total, cut := 0, false
	for {
		frag, err := br.ReadSlice('\n')
		if err != nil && err != bufio.ErrBufferFull {
			return "", false, unexpectedEOF(err)
		}
		done := err == nil
		total += len(frag)
		if total > limit+2 { // + CRLF
			return "", false, errRESP
		}
		// Keep one spare byte so a CR right at the boundary isn't counted as a cut.
		if room := keep + 1 - len(kept); room > 0 {
			kept = append(kept, frag[:min(len(frag), room)]...)
		}
		if done {
			break
		}
	}
	kept = bytes.TrimRight(kept, "\r\n")
	if len(kept) > keep {
		kept, cut = kept[:keep], true
	} else if total-len(kept) > 2 {
		cut = true
	}
	return string(kept), cut, nil
}

// unexpectedEOF turns a clean EOF in the middle of a value into
// io.ErrUnexpectedEOF; other errors pass through.
func unexpectedEOF(err error) error {
	if err == io.EOF {
		return io.ErrUnexpectedEOF
	}
	return err
}

// mergeRESPAttrs folds one attribute aggregate into m, keeping at most
// maxRESPAttrs pairs.
func mergeRESPAttrs(m map[string]string, attr respVal) map[string]string {
	for i := 0; i+1 < len(attr.arr) && len(m) < maxRESPAttrs; i += 2 {
		if m == nil {
			m = make(map[string]string, min(len(attr.arr)/2, maxRESPAttrs))
		}
		m[redisScalar(attr.arr[i])] = redisScalar(attr.arr[i+1])
	}
	return m
}

// renderRedisCommand flattens a RESP command value to a printable line.
func renderRedisCommand(v respVal) string {
	switch v.typ {
	case '*', '~':
		parts := make([]string, 0, len(v.arr))
		for _, el := range v.arr {
			parts = append(parts, redisScalar(el))
		}
		return strings.Join(parts, " ")
	case 'i':
		return strings.TrimSpace(v.str)
	default:
		return redisScalar(v)
	}
}

func redisScalar(v respVal) string {
	if v.null {
		return "(nil)"
	}
	if v.typ == '*' || v.typ == '~' || v.typ == '%' || v.typ == '>' {
		parts := make([]string, 0, len(v.arr))
		for _, el := range v.arr {
			parts = append(parts, redisScalar(el))
		}
		if v.count() > len(v.arr) {
			parts = append(parts, redisMoreMarker(v.count()-len(v.arr)))
		}
		return "[" + strings.Join(parts, " ") + "]"
	}
	return redisValueDisplay(v)
}

// redisValueDisplay is redisDisplay for a parsed value, which may hold only a
// prefix of its bulk string (respVal.cut). A cut value always reads as cut and
// a binary one reports its true wire length.
func redisValueDisplay(v respVal) string {
	if !v.cut {
		return redisDisplay(v.str)
	}
	s := v.str
	// Drop a rune split by the materialization cut, so a printable value
	// isn't misread as binary.
	for i := len(s) - 1; i >= 0 && i >= len(s)-utf8.UTFMax; i-- {
		if utf8.RuneStart(s[i]) {
			if !utf8.FullRuneInString(s[i:]) {
				s = s[:i]
			}
			break
		}
	}
	size := max(v.size, len(v.str))
	if s != "" && isRedisPrintable(s) {
		if len(s) > redisMaxValueDisplay {
			cut := redisMaxValueDisplay
			for cut > 0 && !utf8.RuneStart(s[cut]) {
				cut--
			}
			s = s[:cut]
		}
		return s + "…"
	}
	const hexPreview = 32
	return fmt.Sprintf("\\x%x… (%d bytes)", v.str[:min(len(v.str), hexPreview)], size)
}

// redisMaxValueDisplay bounds how much of a printable Redis value we render,
// so a multi-KB value (a serialized session, a JSON doc, ...) doesn't bloat
// the entry or flood the UI.
const redisMaxValueDisplay = 256

// redisDisplay renders a Redis bulk value safely. Printable UTF-8 passes
// through (length-bounded); a binary value (a gzip/protobuf/serialized blob,
// common as a cache payload) is shown as a bounded \xHH hex preview plus its
// true byte length — e.g. "\x1f8b0800… (614 bytes)" — instead of dumping raw
// bytes that corrupt the terminal/UI. Mirrors how the Postgres dissector
// renders binary bind params.
func redisDisplay(s string) string {
	if isRedisPrintable(s) {
		return truncate(s, redisMaxValueDisplay)
	}
	return binaryPreview(s)
}

// binaryPreview renders s (assumed non-printable) as a bounded \xHH hex
// preview plus its true byte length — e.g. "\x1f8b0800… (614 bytes)" —
// shared by redisDisplay and safeBody (pipeline.go, for HTTP/AMQP bodies).
func binaryPreview(s string) string {
	const hexPreview = 32
	b := []byte(s)
	if len(b) > hexPreview {
		return fmt.Sprintf("\\x%x… (%d bytes)", b[:hexPreview], len(b))
	}
	return "\\x" + hex.EncodeToString(b)
}

// isRedisPrintable reports whether s is valid UTF-8 with no control runes
// other than ordinary whitespace (tab/newline/carriage-return).
func isRedisPrintable(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r == utf8.RuneError || (unicode.IsControl(r) && r != '\t' && r != '\n' && r != '\r') {
			return false
		}
	}
	return true
}

// redisArgs returns the command and its arguments as a flat string slice,
// bounded at redisMaxArgs elements (caps.go). The second result reports whether
// the tail was dropped, which the caller surfaces as Payload.Truncated. Only the
// element COUNT is bounded here — element VALUES are already bounded by
// redisScalar -> redisDisplay (redisMaxValueDisplay), so nothing is double-capped.
// The over-cap elements are never even rendered: for a 1M-element pipelined MSET
// that is the difference between 64 short strings and hundreds of MiB.
func redisArgs(v respVal) ([]string, bool) {
	switch v.typ {
	case '*', '~':
		n := min(len(v.arr), redisMaxArgs)
		out := make([]string, 0, n+1)
		for _, el := range v.arr[:n] {
			out = append(out, redisScalar(el))
		}
		if v.count() > n {
			// The marker carries the wire count: redisPendingCommand pairs
			// subscription confirmations against it.
			return append(out, redisMoreMarker(v.count()-n)), true
		}
		return out, false
	case 'i':
		return capRedisArgs(strings.Fields(v.str))
	default:
		if s := redisScalar(v); s != "" {
			return []string{s}, false
		}
		return nil, false
	}
}

// capRedisArgs bounds an already-materialized argument slice at redisMaxArgs,
// replacing the dropped tail with the "… (N more)" marker.
func capRedisArgs(args []string) ([]string, bool) {
	if len(args) <= redisMaxArgs {
		return args, false
	}
	// Full slice expression: appending must allocate rather than overwrite
	// args[redisMaxArgs], which the caller may still be holding.
	return append(args[:redisMaxArgs:redisMaxArgs], redisMoreMarker(len(args)-redisMaxArgs)), true
}

// redisMoreMarker renders the synthetic trailing element standing in for the
// arguments dropped at redisMaxArgs.
func redisMoreMarker(n int) string {
	return fmt.Sprintf("… (%d more)", n)
}

// redisCommandLine renders the printable command line for an already-capped
// argument slice. For the aggregate shapes it joins args instead of re-rendering
// every element through renderRedisCommand — which both halves the rendering
// work on the hot path and keeps the line inside redisMaxArgs. Other shapes
// (inline, scalar) have no arg-level structure to reuse and fall back.
func redisCommandLine(v respVal, args []string) string {
	switch v.typ {
	case '*', '~':
		return strings.Join(args, " ")
	default:
		return renderRedisCommand(v)
	}
}

// redactSensitiveRedisArgs scrubs the credential VALUE positions in a RESP
// command's arguments — AUTH's password, HELLO's "... AUTH user pass"
// clause, and CONFIG SET requirepass/masterauth's new value — while keeping
// the command and any non-credential arguments visible, matching how header
// redaction keeps header names but scrubs values. Returns the original slice
// and ok=false when args isn't one of these shapes, so the caller can tell
// "nothing to redact" apart from "redacted to an empty/unchanged result".
func redactSensitiveRedisArgs(args []string) (out []string, ok bool) {
	if len(args) < 2 {
		return args, false
	}
	switch strings.ToUpper(args[0]) {
	case "AUTH":
		// AUTH password | AUTH username password (Redis 6+ ACL form).
		out = append([]string(nil), args...)
		for i := 1; i < len(out); i++ {
			out[i] = redactedValue
		}
		return out, true
	case "HELLO":
		// HELLO [protover [AUTH username password] [SETNAME name]]
		for i, a := range args {
			if !strings.EqualFold(a, "AUTH") {
				continue
			}
			out = append([]string(nil), args...)
			for j := i + 1; j < len(out) && j < i+3; j++ {
				out[j] = redactedValue
			}
			return out, true
		}
		return args, false
	case "CONFIG":
		if !strings.EqualFold(args[1], "SET") {
			return args, false
		}
		if (len(args)-2)%2 != 0 {
			// Incomplete pairs have no reliable parameter/value boundary.
			out = append([]string(nil), args...)
			for i := 2; i < len(out); i++ {
				out[i] = redactedValue
			}
			return out, true
		}
		for i := 2; i+1 < len(args); i += 2 {
			if !strings.EqualFold(args[i], "requirepass") && !strings.EqualFold(args[i], "masterauth") {
				continue
			}
			if !ok {
				out = append([]string(nil), args...)
				ok = true
			}
			out[i+1] = redactedValue
		}
		if ok {
			return out, true
		}
	}
	return args, false
}

// respTypeName names a RESP type byte for the detail pane.
func respTypeName(t byte) string {
	switch t {
	case '+', '$', '=':
		return "string"
	case '-', '!':
		return "error"
	case ':':
		return "integer"
	case ',':
		return "double"
	case '(':
		return "bignum"
	case '#':
		return "boolean"
	case '_':
		return "null"
	case '*':
		return "array"
	case '~':
		return "set"
	case '%':
		return "map"
	case '>':
		return "push"
	case 'i':
		return "inline"
	default:
		return ""
	}
}

// renderRedisReply describes a RESP reply and reports whether it is an error.
func renderRedisReply(v respVal) (summary, body string, isErr bool) {
	switch v.typ {
	case '+':
		return v.str, "+" + v.str, false
	case '-', '!':
		return v.str, "-" + v.str, true
	case ':':
		return "(integer) " + v.str, ":" + v.str, false
	case ',':
		return "(double) " + v.str, v.str, false
	case '(':
		return "(bignum) " + v.str, v.str, false
	case '#':
		if v.str == "t" {
			return "(boolean) true", "true", false
		}
		return "(boolean) false", "false", false
	case '$', '=':
		if v.null {
			return "(nil)", "", false
		}
		disp := redisValueDisplay(v)
		return truncate(disp, 120), disp, false
	case '_':
		return "(nil)", "", false
	case '*':
		if v.null {
			return "(nil)", "", false
		}
		return "(array, " + strconv.Itoa(v.count()) + " elements)", "", false
	case '~':
		return "(set, " + strconv.Itoa(v.count()) + " elements)", "", false
	case '%':
		return "(map, " + strconv.Itoa(v.count()/2) + " pairs)", "", false
	case '>':
		return "(push, " + strconv.Itoa(v.count()) + " elements)", "", false
	case 'i':
		return v.str, v.str, false
	}
	return "", "", false
}

func redisPubSubTag(v respVal) string {
	if (v.typ == '>' || v.typ == '*') && len(v.arr) > 0 && (v.arr[0].typ == '$' || v.arr[0].typ == '+') {
		return v.arr[0].str
	}
	return ""
}

func redisMessage(v respVal, tag string) bool {
	switch tag {
	case "message", "smessage":
		return v.count() == 3
	case "pmessage":
		return v.count() == 4
	default:
		return false
	}
}

func (p *pipeline) emitRedisPush(src, dst api.Endpoint, v respVal, proto api.Protocol) {
	kind, payload := redisPushDesc(v)
	p.emit(&api.Entry{
		ID:             p.node + "-push-" + strconv.FormatUint(p.seq.Add(1), 36),
		Protocol:       proto,
		Timestamp:      time.Now(),
		LatencyUnknown: true,
		Node:           p.node,
		NodeIP:         p.nodeIP,
		Source:         src,
		Destination:    dst,
		Request:        api.Payload{Command: kind, Summary: kind},
		Response:       api.Payload{Summary: payload},
		Status:         "success",
	})
}

func redisPushDesc(v respVal) (kind, payload string) {
	if len(v.arr) == 0 {
		return "push", ""
	}
	parts := make([]string, len(v.arr))
	for i, e := range v.arr {
		parts[i] = redisScalar(e)
	}
	kind = strings.Join(parts[:min(len(parts), 2)], " ")
	if len(parts) > 2 {
		payload = truncate(strings.Join(parts[2:], " "), 160)
	}
	return kind, payload
}
