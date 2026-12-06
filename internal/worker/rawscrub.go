package worker

import (
	"bytes"
	"encoding/binary"
	"net/url"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/pablocolson/k8shark/pkg/api"
)

// SEC-10: the Raw view tees the first rawCap bytes of each direction BEFORE
// any dissector parses them, so the parsed-level redaction (redactHeaders,
// redactPGParams) never touched them: an `Authorization: Bearer ...`, a RESP
// `AUTH <password>` or a Postgres PasswordMessage was stored, served by
// /api/entry and exported verbatim. A rawScrubber masks those credential
// bytes in the captured sample.
//
// Every scrubber is length-preserving and masks in place with '*': the Raw
// view is also re-framed into packets by the PCAP export (hub /api/pcap and
// ui/src/pcap.ts), so offsets and protocol length prefixes must stay intact.
// Scrubbers err on the side of masking: a truncated credential at the end of
// the sample is masked to the end, and resynchronisation after a misframe
// only ever skips forward. They must never panic on arbitrary bytes (the
// sample may start mid-connection, or not be the protocol at all).
type rawScrubber func(b []byte)

const rawMask = '*'

func maskBytes(b []byte) {
	for i := range b {
		b[i] = rawMask
	}
}

// rawScrubberFor picks the scrubber for one direction of a dissected
// connection, or nil when no redaction is enabled for that protocol.
func (p *pipeline) rawScrubberFor(proto api.Protocol, isRequest bool) rawScrubber {
	if !p.redactHeaders && !p.redactPGParams {
		return nil
	}
	switch proto {
	case api.ProtocolPostgres:
		if !isRequest {
			return nil // credentials and bind params only travel frontend -> backend
		}
		pw, params := p.redactHeaders, p.redactPGParams
		return func(b []byte) { scrubPostgresRaw(b, pw, params) }
	}
	if !p.redactHeaders {
		return nil
	}
	switch proto {
	case api.ProtocolRedis, api.ProtocolValkey:
		return scrubRESPRaw
	case api.ProtocolAMQP:
		return scrubAMQPRaw
	case api.ProtocolMySQL:
		if !isRequest {
			return nil
		}
		return scrubMySQLRaw
	case api.ProtocolMongo:
		if !isRequest {
			return nil
		}
		return scrubMongoRaw
	case api.ProtocolKafka:
		if !isRequest {
			return nil
		}
		return scrubKafkaRaw
	case api.ProtocolDNS:
		return nil
	default:
		// HTTP, WebSocket upgrades, and generic L4 flows whose protocol is
		// unknown: the HTTP scrubber only ever masks after a sensitive header
		// name or `name=` parameter, so it's safe on arbitrary bytes.
		return scrubHTTPRaw
	}
}

// --- HTTP ------------------------------------------------------------------

// scrubHTTPRaw masks sensitiveHeaders values (header lines anywhere in the
// sample, so every message of a keep-alive connection is covered, including
// obs-fold continuation lines of a sensitive header) and every span
// sensitiveSpans reports: sensitiveQueryParams values wherever a `name=value`
// parameter appears (request target, Referer/Location values, URL fragments,
// urlencoded form bodies) and URL userinfo. flattenHeaders applies the same
// sensitiveSpans to parsed header values, so the structured and raw views
// redact the same parts of a URL-bearing header.
func scrubHTTPRaw(b []byte) {
	folding := false // previous line was a sensitive header (or its continuation)
	for start := 0; start < len(b); {
		end := bytes.IndexByte(b[start:], '\n')
		lineEnd := len(b)
		if end >= 0 {
			lineEnd = start + end
		}
		line := bytes.TrimRight(b[start:lineEnd], "\r")
		switch {
		case folding && len(line) > 0 && (line[0] == ' ' || line[0] == '\t'):
			// obs-fold: net/textproto joins this into the previous value.
			maskBytes(bytes.TrimLeft(line, " \t"))
		default:
			folding = false
			colon := bytes.IndexByte(line, ':')
			if colon <= 0 {
				break
			}
			// Some servers tolerate whitespace before the colon; mask as if
			// they had accepted it rather than leave the value behind.
			name := bytes.TrimRight(line[:colon], " \t")
			if len(name) > 0 && isHeaderToken(name) && sensitiveHeaders[strings.ToLower(string(name))] {
				maskBytes(bytes.TrimLeft(line[colon+1:], " \t"))
				folding = true
			}
		}
		start = lineEnd + 1
	}
	mask := func(s, e int) { maskBytes(b[s:e]) }
	sensitiveParamSpans(b, mask)
	userinfoSpans(b, true, mask)
}

func isHeaderToken(name []byte) bool {
	for _, c := range name {
		if c <= ' ' || c >= 0x7f || strings.IndexByte("()<>@,;:\\\"/[]?={}", c) >= 0 {
			return false
		}
	}
	return true
}

// sensitiveSpans reports the byte ranges of b that redaction hides: the values
// of sensitive `name=value` parameters (see sensitiveParamSpans) and URL
// userinfo (see userinfoSpans). Spans come in no global order and may
// overlap; callers mask each or sort and merge them. It never reads outside b
// and never allocates per byte, so it is safe on arbitrary (truncated,
// binary) input.
func sensitiveSpans(b []byte, fn func(start, end int)) {
	sensitiveParamSpans(b, fn)
	userinfoSpans(b, false, fn)
}

// sensitiveParamSpans matches decoded names but reports the original value
// span. Malformed names are treated as sensitive. A name may follow a query,
// form, header or fragment separator, so OAuth-style `#access_token=` values
// in a Location are covered too.
func sensitiveParamSpans(b []byte, fn func(start, end int)) {
	for i := 0; i < len(b); i++ {
		if b[i] != '=' {
			continue
		}
		j := i
		for j > 0 && strings.IndexByte("?&; \t\r\n#\"=", b[j-1]) < 0 {
			j--
		}
		if j == i || j > 0 && strings.IndexByte("?&; \t\n\r#", b[j-1]) < 0 {
			continue
		}
		name, err := url.QueryUnescape(string(b[j:i]))
		if err == nil && !sensitiveParamName(name) {
			continue
		}
		k := i + 1
		for k < len(b) && strings.IndexByte("& \t\r\n#;\"", b[k]) < 0 {
			k++
		}
		if k > i+1 {
			fn(i+1, k)
		}
		i = k - 1
	}
}

// userinfoSpans reports the credential part of `scheme://userinfo@host`
// URLs: the password after the first ':' or, without one, the whole userinfo
// (a bare token used as the user name). The authority ends at the first
// path/query/fragment delimiter, whitespace or quote, or the end of b — so a
// URL cut by the end of a sample is still covered up to its last '@'.
func userinfoSpans(b []byte, rawSample bool, fn func(start, end int)) {
	for from := 0; ; {
		i := bytes.Index(b[from:], []byte("://"))
		if i < 0 {
			return
		}
		i += from
		from = i + 3
		if i == 0 || !isSchemeByte(b[i-1]) {
			continue
		}
		auth := from
		for auth < len(b) && strings.IndexByte("/?#\\ \t\r\n\"'<>", b[auth]) < 0 {
			auth++
		}
		at := bytes.LastIndexByte(b[from:auth], '@')
		if at <= 0 {
			// A raw sample may have stopped before the '@', so the
			// final authority cannot be assumed to be a hostname.
			if rawSample && auth == len(b) && auth > from {
				fn(from, auth)
			}
			continue
		}
		at += from
		start := from
		if colon := bytes.IndexByte(b[from:at], ':'); colon >= 0 {
			start = from + colon + 1
		}
		if at > start {
			fn(start, at)
		}
		from = auth
	}
}

// sensitiveParamName reports whether a decoded parameter name hides its value.
// Invalid UTF-8 names are treated as sensitive, as in the raw scrubber.
func sensitiveParamName(name string) bool {
	return !utf8.ValidString(name) || sensitiveQueryParams[strings.ToLower(name)]
}

func isSchemeByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '+' || c == '-' || c == '.'
}

// redactSensitiveSpans is sensitiveSpans for a parsed (structured) value:
// each merged span is replaced by redactedValue. Returns s unchanged (no
// allocation) when nothing is sensitive.
func redactSensitiveSpans(s string) string {
	if strings.IndexByte(s, '=') < 0 && !strings.Contains(s, "://") {
		return s
	}
	b := []byte(s)
	type span struct{ start, end int }
	var spans []span
	sensitiveSpans(b, func(start, end int) { spans = append(spans, span{start, end}) })
	if len(spans) == 0 {
		return s
	}
	slices.SortFunc(spans, func(x, y span) int { return x.start - y.start })
	var out strings.Builder
	last := 0
	for i := 0; i < len(spans); {
		start, end := spans[i].start, spans[i].end
		for i++; i < len(spans) && spans[i].start <= end; i++ {
			end = max(end, spans[i].end)
		}
		out.WriteString(s[last:start])
		out.WriteString(redactedValue)
		last = end
	}
	out.WriteString(s[last:])
	return out.String()
}

// --- Redis (RESP) ----------------------------------------------------------

// scrubRESPRaw walks RESP values from the start of the sample. Request arrays
// go through redactSensitiveRedisArgs (AUTH, HELLO ... AUTH, CONFIG SET
// requirepass/masterauth) so raw and parsed redaction agree; arrays in either
// direction also get the value after a requirepass/masterauth element masked,
// which covers a CONFIG GET reply. Inline commands get the same treatment.
func scrubRESPRaw(b []byte) {
	for pos := 0; pos < len(b); {
		next, ok := scrubRESPValue(b, pos, 0)
		if !ok || next <= pos {
			// Misframe (e.g. a sample starting mid-value): resync at the next line.
			nl := bytes.IndexByte(b[pos:], '\n')
			if nl < 0 {
				return
			}
			next = pos + nl + 1
		}
		pos = next
	}
}

// respLine returns the content of the CRLF-terminated line at pos (without
// the CRLF) and the offset just past it; ok=false when the sample ends first.
func respLine(b []byte, pos int) (line []byte, next int, ok bool) {
	i := bytes.Index(b[pos:], []byte("\r\n"))
	if i < 0 {
		return nil, len(b), false
	}
	return b[pos : pos+i], pos + i + 2, true
}

func respInt(line []byte) (int, bool) {
	if len(line) == 0 || len(line) > 10 {
		return 0, false
	}
	neg := line[0] == '-'
	if neg {
		line = line[1:]
	}
	n := 0
	for _, c := range line {
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + int(c-'0')
	}
	if neg {
		return -n, true
	}
	return n, true
}

type respSpan struct{ start, end int }

// scrubRESPValue scrubs the value at pos and returns the offset past it.
// ok=false on a misframe or a value cut by the end of the sample.
func scrubRESPValue(b []byte, pos, depth int) (int, bool) {
	if pos >= len(b) || depth > 8 {
		return pos, false
	}
	switch b[pos] {
	case '+', '-', ':', '_', ',', '#', '(':
		_, next, ok := respLine(b, pos+1)
		return next, ok
	case '$', '!', '=':
		line, next, ok := respLine(b, pos+1)
		n, nok := respInt(line)
		if !ok || !nok {
			return next, false
		}
		if n < 0 {
			return next, true
		}
		if next+n+2 > len(b) {
			return len(b), false
		}
		return next + n + 2, true
	case '*', '~', '>', '%', '|':
		line, next, ok := respLine(b, pos+1)
		n, nok := respInt(line)
		if !ok || !nok {
			return next, false
		}
		if b[pos] == '%' || b[pos] == '|' {
			n *= 2
		}
		if n < 0 {
			return next, true
		}
		// Every element gets an argument and a span, as redisArgs renders
		// every element: a scalar or nested element inside an AUTH must not
		// shield the arguments around it from masking.
		var args []string
		var spans []respSpan
		cur := next
		for i := 0; i < n; i++ {
			if cur >= len(b) {
				scrubRESPArgs(b, args, spans, true)
				return len(b), false
			}
			switch b[cur] {
			case '$', '!', '=':
				l, after, lok := respLine(b, cur+1)
				ln, lnok := respInt(l)
				if !lok || !lnok {
					scrubRESPArgs(b, args, spans, true)
					return after, false
				}
				if ln < 0 {
					args = append(args, "") // null: nothing to mask
					spans = append(spans, respSpan{after, after})
					cur = after
					continue
				}
				end := after + ln
				if end+2 > len(b) {
					// Cut mid-argument: record what's there so a credential
					// position is still masked to the end of the sample.
					args = append(args, string(b[min(after, len(b)):]))
					spans = append(spans, respSpan{min(after, len(b)), len(b)})
					scrubRESPArgs(b, args, spans, true)
					return len(b), false
				}
				args = append(args, string(b[after:end]))
				spans = append(spans, respSpan{after, end})
				cur = end + 2
			case '+', '-', ':', ',', '(', '#', '_':
				l, after, lok := respLine(b, cur+1)
				args = append(args, string(l))
				spans = append(spans, respSpan{cur + 1, cur + 1 + len(l)})
				if !lok {
					spans[len(spans)-1].end = len(b)
					scrubRESPArgs(b, args, spans, true)
					return len(b), false
				}
				cur = after
			default:
				nxt, vok := scrubRESPValue(b, cur, depth+1)
				args = append(args, "")
				spans = append(spans, respSpan{cur, min(max(nxt, cur), len(b))})
				if !vok {
					spans[len(spans)-1].end = len(b)
					scrubRESPArgs(b, args, spans, true)
					return nxt, false
				}
				cur = nxt
			}
		}
		scrubRESPArgs(b, args, spans, false)
		return cur, true
	default:
		// Inline command: a plain text line, split on spaces.
		line, next, ok := respLine(b, pos)
		if !ok {
			line = b[pos:]
		}
		var args []string
		var spans []respSpan
		// Split like the dissector (strings.Fields), so a tab or other
		// whitespace separator can't hide a credential from the raw view.
		start := -1
		for i := 0; i <= len(line); {
			r, size := utf8.RuneError, 1
			if i < len(line) {
				r, size = utf8.DecodeRune(line[i:])
			}
			if i == len(line) || unicode.IsSpace(r) {
				if start >= 0 {
					args = append(args, string(line[start:i]))
					spans = append(spans, respSpan{pos + start, pos + i})
					start = -1
				}
			} else if start < 0 {
				start = i
			}
			i += size
		}
		scrubRESPArgs(b, args, spans, !ok)
		return next, ok
	}
}

// scrubRESPArgs masks the credential positions of one command/reply. When
// truncated, the command was cut by the end of the sample, so a sensitive
// command masks every argument it has — including the partial last one.
func scrubRESPArgs(b []byte, args []string, spans []respSpan, truncated bool) {
	if len(args) == 0 {
		return
	}
	cmd := strings.ToUpper(args[0])
	if truncated && (cmd == "AUTH" || cmd == "HELLO" || cmd == "CONFIG") {
		for _, s := range spans[1:] {
			maskBytes(b[s.start:s.end])
		}
		return
	}
	if out, ok := redactSensitiveRedisArgs(args); ok {
		for i := range out {
			if out[i] == redactedValue && args[i] != redactedValue {
				maskBytes(b[spans[i].start:spans[i].end])
			}
		}
	}
	for i := 0; i+1 < len(args); i++ {
		if strings.EqualFold(args[i], "requirepass") || strings.EqualFold(args[i], "masterauth") {
			maskBytes(b[spans[i+1].start:spans[i+1].end])
		}
	}
}

// --- Postgres --------------------------------------------------------------

// scrubPostgresRaw walks frontend messages: leading untyped messages
// (SSLRequest, StartupMessage, CancelRequest) are skipped, a PasswordMessage
// / SASL response ('p') is masked when password is set, and Bind ('B')
// parameter values when params is set — mirroring redactPGParams.
func scrubPostgresRaw(b []byte, password, params bool) {
	pos := 0
	// Untyped messages start with a 4-byte length and a 4-byte code whose top
	// byte is never a printable message type; at most two precede typed ones.
	for k := 0; k < 2 && pos+8 <= len(b); k++ {
		n := int(binary.BigEndian.Uint32(b[pos:]))
		code := binary.BigEndian.Uint32(b[pos+4:])
		if n < 8 || n > 10000 || (code != 196608 && code != 80877103 && code != 80877102 && code != 80877104) {
			break
		}
		pos += n
	}
	for pos+5 <= len(b) {
		typ := b[pos]
		n := int(binary.BigEndian.Uint32(b[pos+1:]))
		if n < 4 {
			return
		}
		body := pos + 5
		end := pos + 1 + n
		cut := end > len(b)
		if cut {
			end = len(b)
		}
		switch {
		case typ == 'p' && password:
			maskBytes(b[body:end])
		case typ == 'B' && params:
			scrubPGBind(b[body:end])
		}
		if cut {
			return
		}
		pos = end
	}
	if pos < len(b) && pos+5 > len(b) && password && b[pos] == 'p' {
		maskBytes(b[pos+1:])
	}
}

// scrubPGBind masks the parameter values of a Bind body: portal\0 stmt\0
// int16 nfmt, nfmt*int16, int16 nparams, then per param int32 len + bytes.
// If the layout can't be followed, everything after the names is masked.
func scrubPGBind(m []byte) {
	i := bytes.IndexByte(m, 0)
	if i < 0 {
		return
	}
	j := bytes.IndexByte(m[i+1:], 0)
	if j < 0 {
		return
	}
	pos := i + 1 + j + 1
	start := pos
	fail := func() { maskBytes(m[start:]) }
	if pos+2 > len(m) {
		fail()
		return
	}
	nfmt := int(binary.BigEndian.Uint16(m[pos:]))
	pos += 2 + 2*nfmt
	if pos+2 > len(m) {
		fail()
		return
	}
	np := int(binary.BigEndian.Uint16(m[pos:]))
	pos += 2
	for k := 0; k < np; k++ {
		if pos+4 > len(m) {
			maskBytes(m[pos:])
			return
		}
		l := int(int32(binary.BigEndian.Uint32(m[pos:])))
		pos += 4
		if l <= 0 {
			continue
		}
		end := pos + l
		if end > len(m) {
			maskBytes(m[pos:])
			return
		}
		maskBytes(m[pos:end])
		pos = end
	}
}

// --- AMQP 0-9-1 ------------------------------------------------------------

// scrubAMQPRaw masks the SASL response of Connection.Start-Ok (10,11) and
// Connection.Secure-Ok (10,21) — with the default PLAIN mechanism that's
// "\0user\0password" in clear.
func scrubAMQPRaw(b []byte) {
	pos := 0
	if len(b) >= 8 && string(b[:4]) == "AMQP" {
		pos = 8
	}
	for pos+7 <= len(b) {
		typ := b[pos]
		size := int(binary.BigEndian.Uint32(b[pos+3:]))
		payload := pos + 7
		end := payload + size
		if typ == amqpFrameMethod && size >= 4 && payload+4 <= len(b) {
			class := binary.BigEndian.Uint16(b[payload:])
			method := binary.BigEndian.Uint16(b[payload+2:])
			limit := min(end, len(b))
			switch {
			case class == 10 && method == 11:
				scrubAMQPStartOk(b[payload+4 : limit])
			case class == 10 && method == 21:
				maskLongstr(b[payload+4 : limit])
			}
		}
		if end+1 > len(b) || size > amqpMaxFrame {
			return
		}
		pos = end + 1 // frame-end octet
	}
}

// scrubAMQPStartOk: client-properties (table: uint32 size + bytes),
// mechanism (shortstr), response (longstr), locale (shortstr).
func scrubAMQPStartOk(m []byte) {
	if len(m) < 4 {
		return
	}
	pos := 4 + int(binary.BigEndian.Uint32(m))
	if pos >= len(m) || pos < 4 {
		return
	}
	pos += 1 + int(m[pos])
	if pos > len(m) {
		return
	}
	maskLongstr(m[pos:])
}

func maskLongstr(m []byte) {
	if len(m) < 4 {
		maskBytes(m)
		return
	}
	n := int(binary.BigEndian.Uint32(m))
	end := 4 + n
	if end > len(m) || end < 4 {
		end = len(m)
	}
	maskBytes(m[4:end])
}

// --- MySQL -----------------------------------------------------------------

// scrubMySQLRaw masks the client's authentication phase: in
// HandshakeResponse41 (sequence id 1) everything after the username — the
// auth response, which is the clear password for mysql_clear_password — and
// every later auth-phase packet (AuthSwitchResponse, caching_sha2 full auth).
// The command phase always starts at sequence id 0, which ends the scan.
func scrubMySQLRaw(b []byte) {
	for pos := 0; pos+4 <= len(b); {
		n := int(b[pos]) | int(b[pos+1])<<8 | int(b[pos+2])<<16
		seq := b[pos+3]
		body := pos + 4
		end := min(body+n, len(b))
		if seq == 0 {
			return
		}
		if seq == 1 && n >= 32 && end-body >= 32 {
			// caps(4) maxpkt(4) charset(1) filler(23) username\0 ...
			if u := bytes.IndexByte(b[body+32:end], 0); u >= 0 {
				maskBytes(b[body+32+u+1 : end])
			} else {
				maskBytes(b[body+32 : end])
			}
		} else {
			maskBytes(b[body:end])
		}
		if body+n > len(b) {
			return
		}
		pos = body + n
	}
}

// --- MongoDB ---------------------------------------------------------------

// mongoAuthCommands are the command names whose OP_MSG / OP_QUERY body
// carries credentials (a SASL PLAIN payload is the clear password).
var mongoAuthCommands = [][]byte{[]byte("saslStart\x00"), []byte("saslContinue\x00"), []byte("authenticate\x00"), []byte("copydbsaslstart\x00")}

// scrubMongoRaw masks the body (everything past the 16-byte header) of any
// message whose body names an authentication command.
func scrubMongoRaw(b []byte) {
	for pos := 0; pos+16 <= len(b); {
		n := int(int32(binary.LittleEndian.Uint32(b[pos:])))
		if n < 16 || n > 48<<20 {
			return
		}
		end := min(pos+n, len(b))
		body := b[pos+16 : end]
		for _, c := range mongoAuthCommands {
			if bytes.Contains(body, c) {
				maskBytes(body)
				break
			}
		}
		if pos+n > len(b) {
			return
		}
		pos += n
	}
}

// --- Kafka -----------------------------------------------------------------

// scrubKafkaRaw masks the request body (past api_key/version/correlation_id
// and client_id) of SaslAuthenticate (api key 36), whose auth_bytes are the
// clear "\0user\0password" for SASL/PLAIN.
func scrubKafkaRaw(b []byte) {
	for pos := 0; pos+4 <= len(b); {
		n := int(int32(binary.BigEndian.Uint32(b[pos:])))
		if n < 8 || n > 100<<20 {
			return
		}
		body := pos + 4
		end := min(body+n, len(b))
		if end-body >= 2 && binary.BigEndian.Uint16(b[body:]) == 36 {
			start := body + 8
			if start+2 <= end {
				cl := int(int16(binary.BigEndian.Uint16(b[start:])))
				start += 2
				if cl > 0 {
					start += cl
				}
			}
			if start < end {
				maskBytes(b[start:end])
			}
		}
		if body+n > len(b) {
			return
		}
		pos = body + n
	}
}
