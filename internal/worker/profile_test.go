package worker

import (
	"io"
	"math/rand"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pablocolson/k8shark/pkg/api"
)

func TestApplyCaptureProfile(t *testing.T) {
	cli := Options{CaptureBodies: true, RedactHeaders: true} // the CLI's flag defaults
	for _, tc := range []struct {
		name, profile, headers string
		explicit               []string
		set                    func(*Options)
		bodies                 bool
		raw                    int
		wantHeaders            string
		trim                   entryTrim
	}{
		{name: "unset is full", bodies: true, wantHeaders: HeadersAll},
		{name: "full", profile: ProfileFull, bodies: true, wantHeaders: HeadersAll},
		{name: "full with essential headers", headers: HeadersEssential, bodies: true, wantHeaders: HeadersEssential,
			trim: entryTrim{headers: true}},
		{name: "full without bodies", explicit: []string{"capture-bodies"},
			set: func(o *Options) { o.CaptureBodies = false }, wantHeaders: HeadersAll, trim: entryTrim{bodies: true}},
		{name: "metadata", profile: ProfileMetadata, raw: -1, wantHeaders: HeadersEssential,
			trim: entryTrim{payloads: true, raw: true, headers: true}},
		{name: "metadata with bodies back", profile: ProfileMetadata, explicit: []string{"capture-bodies"},
			bodies: true, raw: -1, wantHeaders: HeadersEssential, trim: entryTrim{raw: true, headers: true}},
		{name: "metadata with raw back", profile: ProfileMetadata, explicit: []string{"raw-bytes"},
			set: func(o *Options) { o.RawBytes = 256 }, raw: 256, wantHeaders: HeadersEssential,
			trim: entryTrim{payloads: true, headers: true}},
		{name: "metadata with all headers", profile: ProfileMetadata, headers: HeadersAll,
			raw: -1, wantHeaders: HeadersAll, trim: entryTrim{payloads: true, raw: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := cli
			o.CaptureProfile, o.CaptureHeaders = tc.profile, tc.headers
			if tc.set != nil {
				tc.set(&o)
			}
			if err := o.ApplyCaptureProfile(func(f string) bool { return slices.Contains(tc.explicit, f) }); err != nil {
				t.Fatal(err)
			}
			if o.CaptureBodies != tc.bodies || o.RawBytes != tc.raw || o.CaptureHeaders != tc.wantHeaders {
				t.Errorf("bodies=%v raw=%d headers=%q, want %v %d %q",
					o.CaptureBodies, o.RawBytes, o.CaptureHeaders, tc.bodies, tc.raw, tc.wantHeaders)
			}
			if got := o.entryTrim(); got != tc.trim {
				t.Errorf("trim = %+v, want %+v", got, tc.trim)
			}
			if !o.RedactHeaders {
				t.Error("a profile must not touch redaction")
			}
		})
	}

	for _, o := range []Options{{CaptureProfile: "tiny"}, {CaptureHeaders: "some"}} {
		if err := o.ApplyCaptureProfile(func(string) bool { return false }); err == nil {
			t.Errorf("%+v: want an error", o)
		}
	}
}

// profilePipeline is a pipeline and sink configured as Run configures them.
func profilePipeline(t *testing.T, profile string) (*pipeline, *sink) {
	t.Helper()
	o := Options{CaptureProfile: profile, CaptureBodies: true, RedactHeaders: true}
	if err := o.ApplyCaptureProfile(func(string) bool { return false }); err != nil {
		t.Fatal(err)
	}
	s := newSink("", "", "n", discardLogger())
	s.trim = o.entryTrim()
	p := newPipeline(s, "n", "", discardLogger())
	p.applyCaptureOpts(o)
	return p, s
}

func profileHTTPEntry(t *testing.T, profile string) *api.Entry {
	t.Helper()
	p, s := profilePipeline(t, profile)
	rNet, rTr, sNet, sTr := flows(40000, 80)
	_, meta := mkPacketMeta(t, "02:00:00:00:00:01", "02:00:00:00:00:02", 64, true)
	p.trackTCP(rNet, rTr, mkTCP(1, false, true, false, 100, 10), 64, time.Unix(1_700_000_000, 0), meta)
	p.consumeHTTP(rNet, rTr, strings.NewReader("POST /orders?page=2 HTTP/1.1\r\nHost: api\r\n"+
		"Content-Type: application/json\r\nAuthorization: Bearer s3cret\r\nX-Tenant: acme\r\n"+
		"X-Forwarded-For: 10.1.1.1\r\nTraceparent: 00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01\r\n"+
		"Content-Length: 7\r\n\r\n{\"a\":1}"))
	p.consumeHTTP(sNet, sTr, strings.NewReader("HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain\r\n"+
		"Set-Cookie: session=abc\r\nRetry-After: 5\r\nContent-Length: 4\r\n\r\nbusy"))
	got := drain(s)
	if len(got) != 1 {
		t.Fatalf("got %d entries, want 1", len(got))
	}
	return got[0]
}

func TestMetadataProfileHTTP(t *testing.T) {
	e := profileHTTPEntry(t, ProfileMetadata)
	if e.Request.Body != "" || e.Response.Body != "" || e.Request.Raw != nil || e.Response.Raw != nil {
		t.Errorf("payloads survived: %q %q %+v %+v", e.Request.Body, e.Response.Body, e.Request.Raw, e.Response.Raw)
	}
	if e.L4 == nil || e.L4.HeaderHex != "" {
		t.Errorf("L4 = %+v, want metadata without the header dump", e.L4)
	}
	if e.Request.HTTP.Query != nil {
		t.Errorf("query map = %v, want it only in the path", e.Request.HTTP.Query)
	}
	// What filtering, pairing, timing and status need is all there.
	if e.Pairing != "" || e.Request.Method != "POST" || e.Request.Path != "/orders?page=2" || e.Request.Host != "api" ||
		e.StatusCode != 503 || e.Status != "error" || e.Request.Size != 7 || e.Response.Size != 4 ||
		e.TraceID != "0af7651916cd43dd8448eb211c80319c" || e.Response.HTTP.Version != "HTTP/1.1" {
		t.Errorf("lost metadata: %+v", e)
	}
	// authorization and x-tenant are gone; net/http moves Host out of the map.
	var names []string
	for k := range e.Request.Headers {
		names = append(names, k)
	}
	slices.Sort(names)
	if want := []string{"content-length", "content-type", "traceparent", "x-forwarded-for"}; !slices.Equal(names, want) {
		t.Errorf("request headers = %v, want %v", names, want)
	}
	if e.Response.Headers["retry-after"] != "5" || e.Response.Headers["set-cookie"] != "" {
		t.Errorf("response headers = %v", e.Response.Headers)
	}

	full := profileHTTPEntry(t, ProfileFull)
	if full.Request.Body != `{"a":1}` || full.Response.Body != "busy" || full.Request.Raw == nil ||
		full.L4.HeaderHex == "" || full.Request.Headers["x-tenant"] != "acme" || full.Request.HTTP.Query["page"] != "2" {
		t.Errorf("the full profile must keep everything: %+v", full)
	}
	if m, f := entryBytes(e), entryBytes(full); m >= f {
		t.Errorf("metadata entry retains %d bytes, full %d", m, f)
	}
}

func TestMetadataProfileRedis(t *testing.T) {
	p, s := profilePipeline(t, ProfileMetadata)
	rNet, rTr, sNet, sTr := flows(40000, redisPort)
	cmd := func(args ...string) string {
		out := "*" + strconv.Itoa(len(args)) + "\r\n"
		for _, a := range args {
			out += "$" + strconv.Itoa(len(a)) + "\r\n" + a + "\r\n"
		}
		return out
	}
	p.consumeRedis(rNet, rTr, strings.NewReader(cmd("GET", "k")+cmd("SET", "k", "v")+cmd("INCR", "n")+cmd("BAD")),
		true, api.ProtocolRedis)
	p.consumeRedis(sNet, sTr, strings.NewReader("$6\r\nsecret\r\n+OK\r\n:42\r\n-ERR unknown command\r\n"+
		">3\r\n$7\r\nmessage\r\n$4\r\nchan\r\n$6\r\nsecret\r\n"), false, api.ProtocolRedis)

	got := drain(s)
	if len(got) != 5 {
		t.Fatalf("got %d entries, want 5", len(got))
	}
	want := []struct{ command, summary, reply string }{
		{"GET k", "(string)", ""},
		{"SET k v", "OK", "+OK"},
		{"INCR n", "(integer)", ""},
		{"BAD", "ERR unknown command", "-ERR unknown command"},
		{"message chan", "", ""},
	}
	for i, w := range want {
		e := got[i]
		reply := ""
		if e.Response.Redis != nil {
			reply = e.Response.Redis.Reply
		}
		if e.Request.Command != w.command || e.Response.Summary != w.summary || reply != w.reply || e.Response.Body != "" {
			t.Errorf("entry %d = %q -> summary %q reply %q body %q, want %+v",
				i, e.Request.Command, e.Response.Summary, reply, e.Response.Body, w)
		}
		if e.Request.Redis != nil && e.Request.Redis.Args != nil {
			t.Errorf("entry %d kept args %v", i, e.Request.Redis.Args)
		}
	}
	if n := pendingBytesNow(p); n != 0 {
		t.Errorf("Redis replies left %d bytes charged to the pairing budget", n)
	}
}

func TestMetadataProfileStreamingHTTP(t *testing.T) {
	p, s := profilePipeline(t, ProfileMetadata)
	rNet, rTr, sNet, sTr := flows(40400, 80)
	p.consumeHTTP(rNet, rTr, strings.NewReader("GET /stream HTTP/1.1\r\nHost: test\r\n\r\n"))
	r, w := io.Pipe()
	defer w.Close()
	go p.consumeHTTP(sNet, sTr, r)

	read := func() *api.Entry {
		t.Helper()
		select {
		case e := <-s.ch:
			s.dequeued(e)
			return e
		case <-time.After(4 * time.Second):
			t.Fatal("no entry from stream")
			return nil
		}
	}
	if _, err := io.WriteString(w, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nX-Secret: hidden\r\nTransfer-Encoding: chunked\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	open := read()
	if _, err := io.WriteString(w, "2\r\nok\r\n0\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	final := read()
	if open.ID != final.ID || open.Response.HTTP.BodyState != api.HTTPBodyOpen || !final.HTTPStreamFinal ||
		final.Response.HTTP.BodyState != api.HTTPBodyComplete || final.Response.HTTP.ObservedBytes == nil ||
		*final.Response.HTTP.ObservedBytes != 2 || final.Response.HTTP.TimingSource != "parser" {
		t.Fatalf("stream did not retain lifecycle and timing: open=%+v final=%+v", open.Response.HTTP, final.Response.HTTP)
	}
	for _, e := range []*api.Entry{open, final} {
		if e.Response.Body != "" || e.Response.Raw != nil || e.Response.Headers["x-secret"] != "" {
			t.Errorf("stream retained content in metadata profile: %+v", e.Response)
		}
	}
}

// Capture state shares maps and detail structs with entries: trimming must
// replace them, not edit them.
func TestEntryTrimDoesNotModifySharedState(t *testing.T) {
	headers := map[string]string{"x-tenant": "acme", "content-type": "text/plain"}
	pg := &api.PGDetail{Params: []string{"p"}, Columns: []api.PGColumn{{Name: "c"}}, StatementName: "s"}
	httpDetail := &api.HTTPDetail{Query: map[string]string{"a": "1"}}
	l4 := &api.L4Info{HeaderHex: "dump"}
	e := &api.Entry{Protocol: api.ProtocolPostgres, L4: l4,
		Request: api.Payload{Headers: headers, Postgres: pg, HTTP: httpDetail}}

	entryTrim{payloads: true, raw: true, headers: true}.apply(e)

	if len(headers) != 2 || pg.Params == nil || pg.Columns == nil || httpDetail.Query == nil || l4.HeaderHex != "dump" {
		t.Error("trim edited shared state")
	}
	if len(e.Request.Headers) != 1 || e.Request.Postgres.Params != nil || e.Request.Postgres.Columns != nil ||
		e.Request.Postgres.StatementName != "s" || e.Request.HTTP.Query != nil || e.L4.HeaderHex != "" {
		t.Errorf("trimmed entry = %+v", e)
	}
}

func TestMetadataProfileWebSocket(t *testing.T) {
	p, s := profilePipeline(t, ProfileMetadata)
	p.emitWSFrame(api.Endpoint{}, api.Endpoint{}, wsOpcodeText, []byte("secret message"), 14)
	p.emitWSFrame(api.Endpoint{}, api.Endpoint{}, wsOpcodeClose, []byte("\x03\xe8bye"), 5)
	got := drain(s)
	if got[0].Request.Summary != "text" || got[0].Request.Body != "" || got[0].Request.Size != 14 {
		t.Errorf("text frame = %+v", got[0].Request)
	}
	if got[1].Request.Summary != "close 1000" || got[1].Request.Body != "" {
		t.Errorf("close frame = %+v", got[1].Request)
	}
}

// The demo feed goes through the same sink, so `--demo` shows what each
// profile ships.
func TestMetadataProfileDemoFeed(t *testing.T) {
	_, s := profilePipeline(t, ProfileMetadata)
	rnd := rand.New(rand.NewSource(1))
	for seq := range 300 {
		s.emit(s.genEntry(rnd, "n", "", int64(seq)))
		for _, e := range drain(s) {
			for _, pl := range []api.Payload{e.Request, e.Response} {
				if pl.Body != "" || pl.Raw != nil || pl.Headers["accept"] != "" {
					t.Fatalf("%s entry kept payload data: %+v", e.Protocol, pl)
				}
			}
			if e.L4 != nil && e.L4.HeaderHex != "" {
				t.Fatalf("%s entry kept the header dump", e.Protocol)
			}
		}
	}
}
