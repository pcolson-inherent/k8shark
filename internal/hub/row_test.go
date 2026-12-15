package hub

import (
	"encoding/json"
	"net/http/httptest"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/gorilla/websocket"
	"github.com/pablocolson/k8shark/pkg/api"
)

// fillValue sets every exported field reachable from v to a non-zero value.
func fillValue(v reflect.Value, depth int) {
	if v.Type() == reflect.TypeFor[time.Time]() {
		v.Set(reflect.ValueOf(time.Unix(1_700_000_000, 0).UTC()))
		return
	}
	switch v.Kind() {
	case reflect.String:
		v.SetString("x")
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Int, reflect.Int32, reflect.Int64:
		v.SetInt(7)
	case reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		v.SetUint(7)
	case reflect.Float64:
		v.SetFloat(7)
	case reflect.Pointer:
		if depth > 4 {
			return
		}
		v.Set(reflect.New(v.Type().Elem()))
		fillValue(v.Elem(), depth+1)
	case reflect.Slice:
		v.Set(reflect.MakeSlice(v.Type(), 1, 1))
		fillValue(v.Index(0), depth+1)
	case reflect.Map:
		key, val := reflect.New(v.Type().Key()).Elem(), reflect.New(v.Type().Elem()).Elem()
		fillValue(key, depth+1)
		fillValue(val, depth+1)
		v.Set(reflect.MakeMap(v.Type()))
		v.SetMapIndex(key, val)
	case reflect.Struct:
		for i := range v.NumField() {
			if v.Type().Field(i).IsExported() {
				fillValue(v.Field(i), depth+1)
			}
		}
	}
}

func fullEntry() *api.Entry {
	e := &api.Entry{}
	fillValue(reflect.ValueOf(e).Elem(), 0)
	e.Compact = false
	return e
}

// assertProjection checks that every field of the struct is classified, that
// kept ones survive unchanged (unless nested, checked by the caller) and that
// dropped ones are zero.
func assertProjection(t *testing.T, full, row any, kept, nested, dropped []string) {
	t.Helper()
	f, r := reflect.ValueOf(full), reflect.ValueOf(row)
	for i := range f.NumField() {
		name := f.Type().Field(i).Name
		switch {
		case slices.Contains(kept, name):
			if !reflect.DeepEqual(f.Field(i).Interface(), r.Field(i).Interface()) {
				t.Errorf("%s.%s: row = %v, want %v", f.Type().Name(), name, r.Field(i), f.Field(i))
			}
		case slices.Contains(dropped, name):
			if !r.Field(i).IsZero() {
				t.Errorf("%s.%s leaked into the row: %v", f.Type().Name(), name, r.Field(i))
			}
		case !slices.Contains(nested, name):
			t.Errorf("%s.%s is not classified: add it to compactEntry and this test (kept), or list it as dropped",
				f.Type().Name(), name)
		}
	}
}

func TestCompactEntryClassifiesEveryField(t *testing.T) {
	full := fullEntry()
	row := compactEntry(full)

	if !row.Compact {
		t.Fatal("row is not marked compact")
	}
	assertProjection(t, *full, *row,
		[]string{"ID", "Protocol", "Timestamp", "ElapsedMs", "Node", "Source", "Destination", "Status",
			"StatusCode", "Pairing", "PairingReason", "OneWay", "DirectionalRaw", "ICMPv4", "Seq", "Rev", "TraceID", "AppSec", "Crossings", "IngressAmbiguous",
			"HTTPStreamRevision", "LatencyUnknown"},
		[]string{"Request", "Response", "Policy", "Compact", "HTTP2"},
		[]string{"NodeIP", "L4", "HTTPStreamFinal", "CaptureEpoch", "HubCaptureGeneration"})
	payloadKept := []string{"Summary", "Size", "Method", "Path", "Host", "StatusCode", "Question", "Answer",
		"Command", "Query", "RowCount", "Exchange", "RoutingKey", "Queue", "Class", "Packets", "Bytes", "Flags",
		"WSOpcode", "ContentType", "Truncated"}
	payloadDropped := []string{"Headers", "Body", "DeliveryTag", "AMQP", "CorrelationID", "ReplyTo", "MessageID",
		"Raw", "DNS", "Redis", "Postgres", "MySQL", "Mongo", "Kafka"}
	for _, side := range []struct{ full, row api.Payload }{{full.Request, row.Request}, {full.Response, row.Response}} {
		assertProjection(t, side.full, side.row, payloadKept, []string{"HTTP", "Memcached"}, payloadDropped)
		assertProjection(t, *side.full.HTTP, *side.row.HTTP,
			[]string{"TTFBMs", "BodyState"}, nil,
			[]string{"Version", "Query", "ContentType", "TimingSource", "UploadMs", "FinalTTFBMs", "DownloadMs",
				"UploadOverlapMs", "ObservedBytes", "TransferEncoding", "Trailers"})
		assertProjection(t, *side.full.Memcached, *side.row.Memcached,
			[]string{"Outcome"}, nil, []string{"Command", "Keys", "Hits", "ValueBytes"})
	}
	assertProjection(t, *full.Policy, *row.Policy,
		[]string{"Verdict", "Direction", "Event", "MatchType", "DropReason", "L4"},
		nil, []string{"AllowedBy", "DeniedBy"})

	// The source entry must stay untouched: it is published and immutable.
	if !reflect.DeepEqual(full, fullEntry()) {
		t.Fatal("compactEntry mutated its input")
	}
}

func TestCompactEntryClipsPreviewsOnRuneBoundary(t *testing.T) {
	long := "a" + strings.Repeat("é", rowPreviewBytes) // "é" straddles the cut
	e := &api.Entry{Request: api.Payload{Summary: long, Path: long, Query: long, Command: "GET k"}}
	row := compactEntry(e)
	for name, got := range map[string]string{"summary": row.Request.Summary, "path": row.Request.Path, "query": row.Request.Query} {
		if !utf8.ValidString(got) || !strings.HasSuffix(got, "…") || len(got) > rowPreviewBytes+len("…") {
			t.Errorf("%s clipped badly: %d bytes, valid=%v", name, len(got), utf8.ValidString(got))
		}
		if !strings.HasPrefix(long, strings.TrimSuffix(got, "…")) {
			t.Errorf("%s is not a prefix of the original", name)
		}
	}
	if row.Request.Command != "GET k" {
		t.Errorf("short preview changed: %q", row.Request.Command)
	}
}

func bodyEntry(id string) *api.Entry {
	e := httpEntry(id)
	e.Request.Headers = map[string]string{"user-agent": "test", "accept": "application/json"}
	e.Request.Body = `{"secret-needle":"` + id + `"}`
	e.Request.Raw = &api.RawView{Data: []byte("GET /" + id), Bytes: 20}
	e.Response.Headers = map[string]string{"content-type": "application/json"}
	e.Response.Body = `{"ok":true}`
	e.L4 = &api.L4Info{TTL: 64, HeaderHex: "0000"}
	return e
}

func assertRow(t *testing.T, e *api.Entry) {
	t.Helper()
	if !e.Compact || e.Request.Body != "" || e.Request.Headers != nil || e.Request.Raw != nil ||
		e.Response.Body != "" || e.Response.Headers != nil || e.L4 != nil {
		t.Fatalf("expected a compact row, got %+v", e)
	}
}

func assertFull(t *testing.T, e *api.Entry) {
	t.Helper()
	if e.Compact || e.Request.Body == "" || e.Request.Headers == nil || e.Request.Raw == nil || e.L4 == nil {
		t.Fatalf("expected a full entry, got %+v", e)
	}
}

// readBatch reads frames until an entryBatch arrives, skipping stats.
func readBatch(t *testing.T, c *websocket.Conn) (api.Envelope, string) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	for {
		_, data, err := c.ReadMessage()
		if err != nil {
			t.Fatalf("read frame: %v", err)
		}
		var env api.Envelope
		if err := json.Unmarshal(data, &env); err != nil {
			t.Fatalf("decode frame: %v", err)
		}
		if env.Type == api.MsgEntryBatch {
			return env, string(data)
		}
	}
}

func waitFronts(t *testing.T, s *Server, n int) {
	t.Helper()
	waitFor(t, func() bool { return int(s.frontCount.Load()) == n }, "front clients to register")
}

// Old clients keep getting full entries; compact clients get rows, on replay,
// live, and after a filter change — with filtering still on the full entry.
func TestFrontViewNegotiation(t *testing.T) {
	s := New(discardLogger(), Options{})
	ts := httptest.NewServer(s.handler())
	defer ts.Close()
	s.ingest(bodyEntry("replayed"))

	old := dialWS(t, wsURL(ts.URL, "/ws"), nil)
	defer old.Close()
	// request.body is not part of a row, yet the filter must still see it.
	compact := dialWS(t, wsURL(ts.URL, "/ws?view=compact&filter=request.body+contains+%22secret-needle%22"), nil)
	defer compact.Close()

	env, data := readBatch(t, old)
	assertFull(t, env.Entries[0])
	if env.Count != 0 || strings.Contains(data, `"compact"`) {
		t.Fatalf("old client frame changed shape: %s", data)
	}
	env, data = readBatch(t, compact)
	assertRow(t, env.Entries[0])
	if !strings.Contains(data, `"replaySeqs":[`) {
		t.Fatalf("compact replay missing sequence metadata: %s", data)
	}
	if !strings.HasPrefix(data, `{"type":"entryBatch","count":1,`) {
		t.Fatalf("compact frame must lead with its count: %s", data)
	}

	waitFronts(t, s, 2)
	worker := bodyEntry("live")
	worker.Compact = true // only the hub may mark a row
	s.ingest(worker)
	noMatch := bodyEntry("other")
	noMatch.Request.Body = "{}"
	s.ingest(noMatch)

	env, data = readBatch(t, compact)
	if !strings.Contains(data, `"maxCaptureSeq":`) {
		t.Fatalf("compact live batch missing sequence metadata: %s", data)
	}
	if len(env.Entries) != 1 || env.Count != 1 || env.Entries[0].ID != "live" {
		t.Fatalf("compact live batch = %+v", env.Entries)
	}
	assertRow(t, env.Entries[0])
	env, _ = readBatch(t, old)
	if env.Entries[0].ID != "live" {
		t.Fatalf("old client live batch = %+v", env.Entries)
	}
	assertFull(t, env.Entries[0])

	// The detail endpoint returns the full entry behind a row.
	res, err := ts.Client().Get(ts.URL + "/api/entry/live")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var detail api.Entry
	if err := json.NewDecoder(res.Body).Decode(&detail); err != nil {
		t.Fatal(err)
	}
	assertFull(t, &detail)

	writeEnvelope(t, compact, api.Envelope{Type: api.MsgFilter, Filter: `request.path == "/replayed"`})
	env, _ = readBatch(t, compact)
	if len(env.Entries) != 1 || env.Entries[0].ID != "replayed" {
		t.Fatalf("replay after filter change = %+v", env.Entries)
	}
	assertRow(t, env.Entries[0])
}

func registerFront(t testing.TB, s *Server, filter string, compact bool) *frontClient {
	t.Helper()
	pred, err := CompileFilter(filter)
	if err != nil {
		t.Fatal(err)
	}
	c := &frontClient{send: make(chan []byte, 8), pred: pred, filterKey: filterKeySource(filter), compact: compact}
	s.mu.Lock()
	s.frontClients[c] = struct{}{}
	s.frontCount.Store(int32(len(s.frontClients)))
	s.mu.Unlock()
	return c
}

// A row is marshaled once per published entry: viewers sharing a filter share
// the frame, and later flushes and replays reuse the cached bytes.
func TestCompactRowsAreCachedAndShared(t *testing.T) {
	s := New(discardLogger(), Options{})
	a := registerFront(t, s, "", true)
	b := registerFront(t, s, "", true)
	other := registerFront(t, s, `protocol == "http"`, true)
	full := registerFront(t, s, "", false)

	e := bodyEntry("e1")
	s.ingest(e)
	if s.store.rows[0].b != nil {
		t.Fatal("ingest marshaled a row before any viewer asked for it")
	}
	s.flushBroadcast()

	fa, fb, fo, ff := <-a.send, <-b.send, <-other.send, <-full.send
	if &fa[0] != &fb[0] {
		t.Error("same-filter compact clients got separate frames")
	}
	if &fa[0] == &ff[0] || len(ff) <= len(fa) {
		t.Errorf("compact and full clients must not share a frame (compact %d B, full %d B)", len(fa), len(ff))
	}
	cached := s.store.rows[0].b
	if cached == nil || !strings.Contains(string(fo), string(cached)) {
		t.Fatalf("cached row missing from the other filter group's frame")
	}
	if again := s.store.rowJSON(e); &again[0] != &cached[0] {
		t.Error("row was marshaled twice")
	}
	if replay := s.store.recentRows(10, nil); len(replay) != 1 || &replay[0].b[0] != &cached[0] {
		t.Error("replay did not reuse the cached row")
	}
}

func TestCompactReplayCountsOnlyOriginalCaptures(t *testing.T) {
	s := New(discardLogger(), Options{})
	e := bodyEntry("corrected")
	s.ingest(e)
	s.applyAppSecVerdict(e, &api.AppSecVerdict{Action: "ban"})
	c := registerFront(t, s, "", true)
	s.replayHistory(c, nil)
	frame := string(<-c.send)
	if !strings.Contains(frame, `"captures":0,"replaySeqs":[]`) {
		t.Fatalf("correction replay counted as a capture: %s", frame)
	}
}

// Every correction swaps the stored entry, so its row must follow: here through
// the AppSec verdict path and through a bare store.update.
func TestCorrectionsRefreshTheRow(t *testing.T) {
	s := New(discardLogger(), Options{})
	c := registerFront(t, s, "", true)
	e := bodyEntry("e1")
	s.ingest(e)
	s.flushBroadcast()
	<-c.send
	before := s.store.rowJSON(e)

	s.applyAppSecVerdict(e, &api.AppSecVerdict{Action: "ban"})
	s.flushBroadcast()
	if frame := string(<-c.send); !strings.Contains(frame, `"action":"ban"`) {
		t.Fatalf("live correction row lacks the verdict: %s", frame)
	}
	if replay := s.store.recentRows(10, nil); len(replay) != 1 || !strings.Contains(string(replay[0].b), `"action":"ban"`) {
		t.Fatalf("replayed row is stale: %+v", replay)
	}
	if strings.Contains(string(before), `"ban"`) {
		t.Fatal("previously served row bytes were mutated")
	}

	// In-place completion (status, latency, response) with no dedicated path.
	old := s.store.get("e1")
	_, updated, _, err := s.store.update(old.ID, old.Seq, func(e *api.Entry) bool {
		e.ElapsedMs, e.Status, e.StatusCode = 999, "error", 502
		e.Response = api.Payload{StatusCode: 502, Summary: "502 Bad Gateway", Body: "done"}
		return true
	})
	if err != nil || updated == nil {
		t.Fatalf("update did not replace the entry: %v", err)
	}
	if s.store.rows[0].b != nil {
		t.Fatal("replace kept the superseded row")
	}
	row := string(s.store.rowJSON(updated))
	if !strings.Contains(row, `"elapsedMs":999`) || !strings.Contains(row, "502 Bad Gateway") || strings.Contains(row, "done") {
		t.Fatalf("row after replace = %s", row)
	}
	// A late row request for the superseded entry must not poison the cache.
	s.store.rowJSON(old)
	if got := s.store.rowJSON(updated); string(got) != row || s.store.rows[0].e != updated {
		t.Fatal("stale entry overwrote the cached row")
	}
}

func TestCompactFilterReentryAfterHTTPCompletionAndAppSec(t *testing.T) {
	s := New(discardLogger(), Options{})
	c := registerFront(t, s, `http.response.bodyState == open or appsec.action == ban`, true)
	open := httpEntry("stream")
	open.StatusCode = 200
	open.Response.HTTP = &api.HTTPDetail{BodyState: api.HTTPBodyOpen}
	s.ingest(open)
	s.flushBroadcast()
	<-c.send
	final := *open
	final.Response.HTTP = &api.HTTPDetail{BodyState: api.HTTPBodyComplete}
	s.completeHTTPStream(&final)
	s.applyAppSecVerdict(open, &api.AppSecVerdict{Action: "ban"})
	s.flushBroadcast()

	var batch api.Envelope
	if err := json.Unmarshal(<-c.send, &batch); err != nil {
		t.Fatal(err)
	}
	if len(batch.RemovedIDs) != 0 || len(batch.Retracted) != 0 || len(batch.Entries) != 1 ||
		batch.Entries[0].AppSec == nil || batch.Entries[0].AppSec.Action != "ban" ||
		!batch.Entries[0].HTTPStreamRevision || batch.Entries[0].Rev != 2 {
		t.Fatalf("the later AppSec verdict should bring the completed entry back into the filter: %+v", batch)
	}
}

// Cached rows are part of the retained bytes and leave with their entry.
func TestRowCacheIsBudgetedAndEvicted(t *testing.T) {
	sum := func(s *store) (n int64) {
		for i := range s.raw {
			n += int64(len(s.raw[i]) + len(s.rows[i].b))
		}
		return n
	}
	st := newStore(4)
	for i := range 20 {
		st.add(bodyEntry("e" + strconv.Itoa(i)))
		st.recentRows(4, nil)
		if st.retainedBytes != sum(st) {
			t.Fatalf("add %d: retainedBytes = %d, slots hold %d", i, st.retainedBytes, sum(st))
		}
	}

	one := bodyEntry("probe")
	raw, _ := json.Marshal(one)
	budget := int64(len(raw)) * 3
	st = newStore(16, budget)
	for i := range 3 {
		st.add(bodyEntry("p" + strconv.Itoa(i)))
	}
	rows := st.recentRows(16, nil)
	if len(rows) == 0 || st.retainedBytes > budget || st.retainedBytes != sum(st) {
		t.Fatalf("rows=%d retained=%d slots=%d budget=%d", len(rows), st.retainedBytes, sum(st), budget)
	}

	st = newStore(1, int64(len(raw)+32))
	st.add(one)
	if len(st.recentRows(1, nil)) != 1 || st.get(one.ID) != one {
		t.Fatal("reading a row must not evict its detail when the two encodings cannot fit together")
	}
}

func TestRowCacheConcurrentAccess(t *testing.T) {
	st := newStore(32, 64<<10)
	var wg sync.WaitGroup
	for w := range 4 {
		wg.Go(func() {
			for i := range 200 {
				e := bodyEntry(strconv.Itoa(w) + "-" + strconv.Itoa(i))
				st.add(e)
				if _, _, _, err := st.update(e.ID, e.Seq, func(cp *api.Entry) bool {
					cp.AppSec = &api.AppSecVerdict{Action: "ban"}
					return true
				}); err != nil {
					t.Error(err)
				}
				st.rowJSON(e)
			}
		})
		wg.Go(func() {
			for range 100 {
				st.recentRows(32, nil)
			}
		})
	}
	wg.Wait()
	st.mu.RLock()
	defer st.mu.RUnlock()
	var n int64
	for i := range st.raw {
		n += int64(len(st.raw[i]) + len(st.rows[i].b))
		if st.rows[i].e != nil && st.rows[i].e != st.buf[i] {
			t.Fatalf("slot %d holds a row for another entry", i)
		}
	}
	if st.retainedBytes != n {
		t.Fatalf("retainedBytes = %d, slots hold %d", st.retainedBytes, n)
	}
}

func TestCompactEntryRetainsGRPCStatus(t *testing.T) {
	status := 0
	row := compactEntry(&api.Entry{HTTP2: &api.HTTP2Detail{
		StreamID: 3, Outcome: "complete", GRPC: &api.GRPCDetail{Service: "demo.Users", Status: &status},
	}})
	if row.HTTP2 == nil || row.HTTP2.GRPC == nil || row.HTTP2.GRPC.Status == nil ||
		*row.HTTP2.GRPC.Status != 0 || row.HTTP2.GRPC.Service != "" {
		t.Fatalf("unexpected compact HTTP/2 projection: %+v", row.HTTP2)
	}
}
