package worker

import (
	"bufio"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/pablocolson/k8shark/pkg/api"
)

// countingReader records how far a dissector read its stream, so the tests
// can tell "stopped and drained" from "stopped and abandoned the reassembler".
type countingReader struct {
	r   io.Reader
	n   int
	eof bool
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	if err == io.EOF {
		c.eof = true
	}
	return n, err
}

// --- HTTP/1 head budget -------------------------------------------------------

func TestHTTPHeadLimiterPassThroughWhenDisarmed(t *testing.T) {
	body := strings.Repeat("b", 3*httpMaxHeadBytes)
	l := newHTTPHeadLimiter(strings.NewReader(body))
	got, err := io.ReadAll(l)
	if err != nil || len(got) != len(body) {
		t.Fatalf("disarmed limiter read %d bytes, err %v; want %d", len(got), err, len(body))
	}

	l = newHTTPHeadLimiter(strings.NewReader(body))
	l.arm(httpReadBuffer)
	got, err = io.ReadAll(l)
	if !errors.Is(err, errHTTPHeadBudget) || !l.exceeded {
		t.Fatalf("armed limiter err = %v (exceeded %v), want errHTTPHeadBudget", err, l.exceeded)
	}
	if want := httpMaxHeadBytes - httpReadBuffer; len(got) != want {
		t.Fatalf("armed limiter let %d bytes through, want %d", len(got), want)
	}
}

// A head larger than the budget stops this direction without an entry, and
// the rest of the stream is still read to EOF.
func TestHTTPOversizedHeadStopsAndDrains(t *testing.T) {
	for _, dir := range []string{"request", "response"} {
		t.Run(dir, func(t *testing.T) {
			s := newSink("", "", "n", discardLogger())
			p := newPipeline(s, "n", "1.2.3.4", discardLogger())
			rNet, rTr, sNet, sTr := flows(41001, 80)
			long := "X-Filler: " + strings.Repeat("a", httpMaxHeadBytes) + "\r\n"
			var stream string
			if dir == "request" {
				stream = "GET /a HTTP/1.1\r\nHost: h\r\n" + long + "\r\nGET /b HTTP/1.1\r\nHost: h\r\n\r\n"
			} else {
				p.consumeHTTP(rNet, rTr, strings.NewReader("GET /a HTTP/1.1\r\nHost: h\r\n\r\n"))
				stream = "HTTP/1.1 200 OK\r\n" + long + "Content-Length: 0\r\n\r\n"
			}
			cr := &countingReader{r: strings.NewReader(stream)}
			if dir == "request" {
				p.consumeHTTP(rNet, rTr, cr)
			} else {
				p.consumeHTTP(sNet, sTr, cr)
			}
			if !cr.eof || cr.n != len(stream) {
				t.Fatalf("read %d/%d bytes (eof %v), want the stream drained", cr.n, len(stream), cr.eof)
			}
			for _, e := range drain(s) {
				if e.Request.Path == "/b" || e.Response.StatusCode == 200 {
					t.Fatalf("parsing continued past an oversized head: %s %d", e.Request.Path, e.Response.StatusCode)
				}
			}
		})
	}
}

// Heads inside the budget, large bodies, pipelining, 1xx and raw capture are
// unaffected by the limiter.
func TestHTTPHeadBudgetKeepsOrdinaryTraffic(t *testing.T) {
	s := newSink("", "", "n", discardLogger())
	p := newPipeline(s, "n", "1.2.3.4", discardLogger())
	rNet, rTr, sNet, sTr := flows(41002, 80)

	bigHeader := "X-Big: " + strings.Repeat("v", httpMaxHeadBytes-64<<10) + "\r\n"
	body := strings.Repeat("z", 2*httpMaxHeadBytes) // streamed, never head-limited
	req := "POST /upload HTTP/1.1\r\nHost: h\r\n" + bigHeader +
		"Expect: 100-continue\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n" + body +
		"GET /next HTTP/1.1\r\nHost: h\r\n\r\n"
	resp := "HTTP/1.1 100 Continue\r\n" + bigHeader + "\r\n" +
		"HTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\nok" +
		"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
	p.consumeHTTP(rNet, rTr, strings.NewReader(req))
	p.consumeHTTP(sNet, sTr, strings.NewReader(resp))

	got := drain(s)
	if len(got) != 2 {
		t.Fatalf("got %d entries, want 2", len(got))
	}
	if got[0].Request.Path != "/upload" || got[0].Response.StatusCode != 201 {
		t.Errorf("entry0 = %s %d", got[0].Request.Path, got[0].Response.StatusCode)
	}
	if got[1].Request.Path != "/next" || got[1].Response.StatusCode != 200 {
		t.Errorf("entry1 = %s %d", got[1].Request.Path, got[1].Response.StatusCode)
	}
	if got[0].Request.Headers["x-big"] == "" {
		t.Error("large in-budget header was dropped")
	}
	if raw := got[1].Request.Raw; raw == nil || raw.Bytes != len(req) {
		t.Errorf("raw view = %+v, want every request byte counted", raw)
	}
}

// --- RESP budgets -------------------------------------------------------------

func respBulk(s string) string { return "$" + strconv.Itoa(len(s)) + "\r\n" + s + "\r\n" }

func respArray(elems ...string) string {
	return "*" + strconv.Itoa(len(elems)) + "\r\n" + strings.Join(elems, "")
}

// materialized sums the bytes and elements a parsed value keeps in memory.
func materialized(v respVal) (bytes, elems int) {
	bytes = len(v.str)
	for k, val := range v.attrs {
		bytes += len(k) + len(val)
	}
	for _, el := range v.arr {
		b, e := materialized(el)
		bytes, elems = bytes+b, elems+e+1
	}
	return bytes, elems
}

func TestRESPCumulativeByteBudget(t *testing.T) {
	big := strings.Repeat("x", 2*maxRESPCapture)
	elems := make([]string, 0, 300)
	for range 300 {
		elems = append(elems, respBulk(big))
	}
	br := bufio.NewReader(strings.NewReader(respArray(elems...) + "+OK\r\n"))
	v, err := parseRESP(br)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := materialized(v); b > maxRESPValueBytes {
		t.Errorf("materialized %d bytes, budget %d", b, maxRESPValueBytes)
	}
	if v.count() != 300 || len(v.arr) != 300 {
		t.Errorf("count = %d, kept = %d, want 300/300", v.count(), len(v.arr))
	}
	if first, last := v.arr[0], v.arr[299]; !first.cut || first.size != len(big) || len(first.str) != maxRESPCapture || last.str != "" || !last.cut {
		t.Errorf("first = cut %v size %d len %d; last = cut %v len %d", first.cut, first.size, len(first.str), last.cut, len(last.str))
	}
	if next, err := parseRESP(br); err != nil || next.str != "OK" {
		t.Errorf("next value = %+v, %v; the stream must stay in sync", next, err)
	}
}

func TestRESPCumulativeElementBudget(t *testing.T) {
	inner := respArray(slicesRepeat(":1\r\n", maxRESPKeep)...)
	br := bufio.NewReader(strings.NewReader(respArray(inner, inner, respBulk("tail")) + ":7\r\n"))
	v, err := parseRESP(br)
	if err != nil {
		t.Fatal(err)
	}
	if _, e := materialized(v); e > maxRESPKeep {
		t.Errorf("materialized %d elements, budget %d", e, maxRESPKeep)
	}
	// Depth-first: the first nested array exhausts the shared budget, the
	// siblings after it are consumed but not kept.
	if v.count() != 3 || len(v.arr) != 1 || !v.cut || v.arr[0].count() != maxRESPKeep || len(v.arr[0].arr) != maxRESPKeep-1 {
		t.Errorf("counts = %d (kept %d), inner %d (kept %d)", v.count(), len(v.arr), v.arr[0].count(), len(v.arr[0].arr))
	}
	if summary, _, _ := renderRedisReply(v.arr[0]); summary != "(array, "+strconv.Itoa(maxRESPKeep)+" elements)" {
		t.Errorf("summary = %q, want the wire count", summary)
	}
	if got := redisScalar(v); !strings.HasSuffix(got, redisMoreMarker(2)+"]") {
		t.Errorf("rendering %q does not mark the dropped elements", got[max(0, len(got)-40):])
	}
	if next, err := parseRESP(br); err != nil || next.str != "7" {
		t.Errorf("next value = %+v, %v", next, err)
	}
}

func slicesRepeat(s string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = s
	}
	return out
}

// A command past maxRESPKeep keeps its wire argument count in the marker, which
// subscription pairing relies on.
func TestRESPArgsMarkerUsesWireCount(t *testing.T) {
	elems := append([]string{respBulk("SUBSCRIBE")}, slicesRepeat(respBulk("c"), maxRESPKeep+10)...)
	v, err := parseRESP(bufio.NewReader(strings.NewReader(respArray(elems...))))
	if err != nil {
		t.Fatal(err)
	}
	args, cut := redisArgs(v)
	if !cut || args[len(args)-1] != redisMoreMarker(maxRESPKeep+11-redisMaxArgs) {
		t.Fatalf("marker = %q, cut %v", args[len(args)-1], cut)
	}
	if _, n := redisPendingCommand(&pendingReq{req: api.Payload{Redis: &api.RedisDetail{Args: args}}}); n != maxRESPKeep+10 {
		t.Errorf("pending argument count = %d, want %d", n, maxRESPKeep+10)
	}
}

func TestRESPAttributes(t *testing.T) {
	in := "|1\r\n+ttl\r\n:3\r\n|1\r\n+src\r\n+cache\r\n+OK\r\n"
	v, err := parseRESP(bufio.NewReader(strings.NewReader(in)))
	if err != nil {
		t.Fatal(err)
	}
	if v.str != "OK" || v.attrs["ttl"] != "3" || v.attrs["src"] != "cache" {
		t.Errorf("value = %q attrs %v", v.str, v.attrs)
	}

	// Attribute prefixes count as nesting: a long chain is rejected without
	// recursing once per prefix.
	chain := strings.Repeat("|0\r\n", maxRESPDepth+2) + "+OK\r\n"
	if _, err := parseRESP(bufio.NewReader(strings.NewReader(chain))); !errors.Is(err, errRESP) {
		t.Errorf("attribute chain err = %v, want errRESP", err)
	}

	// Many pairs: only maxRESPAttrs are kept, the value still parses.
	pairs := slicesRepeat("", 0)
	for i := range maxRESPAttrs * 2 {
		pairs = append(pairs, "+k"+strconv.Itoa(i)+"\r\n:1\r\n")
	}
	many := "|" + strconv.Itoa(len(pairs)) + "\r\n" + strings.Join(pairs, "") + ":5\r\n"
	v, err = parseRESP(bufio.NewReader(strings.NewReader(many)))
	if err != nil || v.str != "5" || len(v.attrs) != maxRESPAttrs {
		t.Errorf("value %q, %d attrs, err %v", v.str, len(v.attrs), err)
	}
}

func TestRESPLineBounds(t *testing.T) {
	cases := map[string]string{
		"length line":    "$" + strings.Repeat("0", maxRESPLenLine+1) + "1\r\nx\r\n",
		"count line":     "*" + strings.Repeat("0", maxRESPLenLine+1) + "\r\n",
		"inline command": strings.Repeat("A", maxRESPLine+1) + "\r\n",
		"aggregate size": "*" + strconv.Itoa(maxRESPElements+1) + "\r\n",
		"map size":       "%" + strconv.Itoa(maxRESPElements/2+1) + "\r\n",
	}
	for name, in := range cases {
		if _, err := parseRESP(bufio.NewReader(strings.NewReader(in))); !errors.Is(err, errRESP) {
			t.Errorf("%s: err = %v, want errRESP", name, err)
		}
	}

	// A long simple string is consumed but only a bounded prefix is kept.
	long := "-" + strings.Repeat("E", 3*maxRESPCapture) + "\r\n+OK\r\n"
	br := bufio.NewReader(strings.NewReader(long))
	v, err := parseRESP(br)
	if err != nil || !v.cut || len(v.str) != maxRESPCapture {
		t.Fatalf("long error: cut %v len %d err %v", v.cut, len(v.str), err)
	}
	if next, err := parseRESP(br); err != nil || next.str != "OK" {
		t.Errorf("next value = %+v, %v", next, err)
	}

	// A truncated stream reports an error rather than a partial value.
	for _, in := range []string{"$5\r\nab", "+OK", "*2\r\n$1\r\na\r\n"} {
		if _, err := parseRESP(bufio.NewReader(strings.NewReader(in))); err == nil {
			t.Errorf("%q: want an error for a truncated value", in)
		}
	}
}

func TestRESPCutValueDisplay(t *testing.T) {
	bin := strings.Repeat("\x00\xff", maxRESPCapture)
	v, err := parseRESP(bufio.NewReader(strings.NewReader(respBulk(bin))))
	if err != nil {
		t.Fatal(err)
	}
	if got := redisScalar(v); !strings.HasSuffix(got, "("+strconv.Itoa(len(bin))+" bytes)") {
		t.Errorf("binary display = %q, want the wire length", got)
	}

	// A multi-byte rune split by the capture cut is still printable.
	text := strings.Repeat("a", maxRESPCapture-1) + "é" + "tail"
	v, err = parseRESP(bufio.NewReader(strings.NewReader(respBulk(text))))
	if err != nil {
		t.Fatal(err)
	}
	if got := redisScalar(v); !strings.HasPrefix(got, "aaa") || !strings.HasSuffix(got, "…") {
		t.Errorf("printable display = %q", truncate(got, 40))
	}
}

// --- Redaction convergence ----------------------------------------------------

func TestScrubHTTPRawFoldedAndSpacedHeaders(t *testing.T) {
	in := []byte("GET / HTTP/1.1\r\n" +
		"Authorization: Bearer\r\n first-part\r\n\tsecond-part\r\n" +
		"X-Next: visible\r\n" +
		"Cookie : sid=cookie-value\r\n" +
		"X-Trace: keep\r\n\r\n")
	out := scrubbed(t, scrubHTTPRaw, in)
	assertMasked(t, out, []string{"first-part", "second-part", "cookie-value", "Bearer"},
		[]string{"X-Next: visible", "X-Trace: keep", "Authorization:", "Cookie :"})
}

func TestScrubHTTPRawURLs(t *testing.T) {
	in := []byte("HTTP/1.1 302 Found\r\n" +
		"Location: https://app.example/cb#access_token=frag-tok&state=s1\r\n" +
		"Content-Location: https://user:url-pass@host.example/x\r\n" +
		"Link: <https://bare-tok@git.example/repo>; rel=next\r\n" +
		"Refresh: 0; url=/next?sig=sig-val\r\n" +
		"Cache-Control: max-age=60\r\n\r\n" +
		"see postgres://db:body-pass@db.example/app and https://plain.example/?q=1")
	out := scrubbed(t, scrubHTTPRaw, in)
	assertMasked(t, out, []string{"frag-tok", "url-pass", "bare-tok", "sig-val", "body-pass"},
		[]string{"state=s1", "https://user:", "@host.example/x", "rel=next", "max-age=60", "https://plain.example/?q=1"})

	// A URL cut by the end of the sample is masked up to the cut.
	cut := scrubbed(t, scrubHTTPRaw, []byte("Referer: https://u:cut-pass"))
	if string(cut) != "Referer: https://u:cut-pass" {
		// No '@' yet: nothing identifies a credential, and nothing is invented.
		t.Errorf("unterminated authority without '@' = %q", cut)
	}
	cut = scrubbed(t, scrubHTTPRaw, []byte("Referer: https://u:cut-pass@ho"))
	assertMasked(t, cut, []string{"cut-pass"}, []string{"@ho"})
}

// Structured headers hide the same parts of a value the raw scrubber masks.
func TestFlattenHeadersMatchesRawScrub(t *testing.T) {
	values := map[string]struct {
		value  string
		secret []string
		keep   []string
	}{
		"Location":              {"https://app.example/cb?code=1&access_token=q-tok#id_token=f-tok", []string{"q-tok", "f-tok"}, []string{"code=1", "access_token=", "id_token="}},
		"Referer":               {"https://u:r-pass@site.example/p?page=2", []string{"r-pass"}, []string{"page=2", "site.example"}},
		"X-Crowdsec-Appsec-Uri": {"/login?password=a-pass", []string{"a-pass"}, []string{"/login?password="}},
		"Content-Type":          {"text/plain; charset=utf-8", nil, []string{"text/plain; charset=utf-8"}},
		"Cache-Control":         {"max-age=60, private", nil, []string{"max-age=60, private"}},
		"Traceparent":           {"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01", nil, []string{"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"}},
	}
	p := newPipeline(newSink("", "", "n", discardLogger()), "n", "1.2.3.4", discardLogger())
	p.redactHeaders = true
	h := http.Header{}
	for name, c := range values {
		h.Set(name, c.value)
	}
	out := p.flattenHeaders(h)
	for name, c := range values {
		got := out[strings.ToLower(name)]
		raw := string(scrubbed(t, scrubHTTPRaw, []byte(name+": "+c.value+"\r\n")))
		for _, s := range c.secret {
			if strings.Contains(got, s) || strings.Contains(raw, s) {
				t.Errorf("%s: secret %q in structured %q or raw %q", name, s, got, raw)
			}
		}
		for _, k := range c.keep {
			if !strings.Contains(got, k) || !strings.Contains(raw, k) {
				t.Errorf("%s: %q missing from structured %q or raw %q", name, k, got, raw)
			}
		}
	}

	// Redaction off leaves values verbatim; the essential profile still
	// filters before redaction.
	p.redactHeaders = false
	if got := p.flattenHeaders(h)["location"]; got != values["Location"].value {
		t.Errorf("redaction off: location = %q", got)
	}
	p.redactHeaders, p.essentialHeadersOnly = true, true
	out = p.flattenHeaders(h)
	if _, ok := out["location"]; ok || out["traceparent"] != values["Traceparent"].value || !strings.Contains(out["x-crowdsec-appsec-uri"], redactedValue) {
		t.Errorf("essential profile headers = %v", out)
	}
}

func TestRedactedRequestTargetsMatchRaw(t *testing.T) {
	for _, target := range []string{"/files;token=m-tok/x", "/s?%ff=bad-name&q=1", "/s?a=1&sig=s-tok",
		"/s#access_token=fragment-secret", "/s?q=1#id_token=fragment-secret"} {
		req, err := http.ReadRequest(bufio.NewReader(strings.NewReader("GET " + target + " HTTP/1.1\r\nHost: h\r\n\r\n")))
		if err != nil {
			t.Fatal(err)
		}
		structured, q := requestTarget(req, true)
		raw := string(scrubbed(t, scrubHTTPRaw, []byte(target)))
		for _, s := range []string{"m-tok", "bad-name", "s-tok", "fragment-secret"} {
			if strings.Contains(structured, s) || strings.Contains(raw, s) {
				t.Errorf("%s: %q in structured %q or raw %q", target, s, structured, raw)
			}
		}
		for _, v := range q {
			if v == "bad-name" || v == "s-tok" || strings.Contains(v, "fragment-secret") {
				t.Errorf("%s: query map kept %q", target, v)
			}
		}
	}
}

// End to end: a redirect carrying a token in its Location is hidden in the
// structured headers and in the Raw sample the PCAP export is built from.
func TestHTTPLocationRedactedEndToEnd(t *testing.T) {
	s := newSink("", "", "n", discardLogger())
	p := newPipeline(s, "n", "1.2.3.4", discardLogger())
	p.redactHeaders = true
	rNet, rTr, sNet, sTr := flows(41003, 80)
	p.consumeHTTP(rNet, rTr, strings.NewReader("GET /login HTTP/1.1\r\nHost: h\r\nReferer: https://u:ref-pass@a.example/\r\n\r\n"))
	p.consumeHTTP(sNet, sTr, strings.NewReader("HTTP/1.1 302 Found\r\nLocation: /cb#access_token=loc-tok\r\nContent-Length: 0\r\n\r\n"))
	got := drain(s)
	if len(got) != 1 || got[0].Request.Raw == nil || got[0].Response.Raw == nil {
		t.Fatalf("got %d entries / missing raw", len(got))
	}
	e := got[0]
	for _, leak := range []string{
		e.Request.Headers["referer"], e.Response.Headers["location"],
		string(e.Request.Raw.Data), string(e.Response.Raw.Data),
	} {
		if strings.Contains(leak, "ref-pass") || strings.Contains(leak, "loc-tok") {
			t.Errorf("credential exposed in %q", leak)
		}
	}
	if len(e.Response.Raw.Data) != e.Response.Raw.Bytes {
		t.Errorf("raw sample resized: %d of %d bytes", len(e.Response.Raw.Data), e.Response.Raw.Bytes)
	}
}

func TestScrubRESPRawMixedAndCutArguments(t *testing.T) {
	cases := []struct {
		in     string
		secret []string
		keep   []string
	}{
		// A scalar element between AUTH and its password.
		{"*3\r\n$4\r\nAUTH\r\n:1\r\n$6\r\nmixpw1\r\n", []string{"mixpw1"}, []string{"AUTH"}},
		// A nested element cut by the end of the sample after the password.
		{"*3\r\n$4\r\nAUTH\r\n$6\r\nnestpw\r\n*2\r\n$1\r\na", []string{"nestpw"}, []string{"AUTH"}},
		// Inline command split on a tab.
		{"AUTH\ttabpw1\r\nPING\r\n", []string{"tabpw1"}, []string{"AUTH", "PING"}},
		// Ordinary traffic is untouched.
		{"*3\r\n$3\r\nSET\r\n$1\r\nk\r\n$5\r\nvalue\r\n", nil, []string{"SET", "value"}},
	}
	for _, c := range cases {
		out := scrubbed(t, scrubRESPRaw, []byte(c.in))
		assertMasked(t, out, c.secret, c.keep)
	}
}

// The parsed request path redacts the same AUTH shapes.
func TestConsumeRedisRedactsMixedAuth(t *testing.T) {
	s := newSink("", "", "n", discardLogger())
	p := newPipeline(s, "n", "1.2.3.4", discardLogger())
	p.redactHeaders = true
	rNet, rTr, sNet, sTr := flows(41004, redisPort)
	p.consumeRedis(rNet, rTr, strings.NewReader("*3\r\n$4\r\nAUTH\r\n:1\r\n$6\r\nmixpw1\r\nAUTH\ttabpw1\r\n"), true, api.ProtocolRedis)
	p.consumeRedis(sNet, sTr, strings.NewReader("+OK\r\n+OK\r\n"), false, api.ProtocolRedis)
	got := drain(s)
	if len(got) != 2 {
		t.Fatalf("got %d entries, want 2", len(got))
	}
	for _, e := range got {
		raw := ""
		if e.Request.Raw != nil {
			raw = string(e.Request.Raw.Data)
		}
		for _, field := range []string{e.Request.Command, strings.Join(e.Request.Redis.Args, " "), raw} {
			if strings.Contains(field, "mixpw1") || strings.Contains(field, "tabpw1") {
				t.Errorf("credential exposed in %q", field)
			}
		}
	}
}
