package hub

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pablocolson/k8shark/pkg/api"
)

func TestHandleMetrics(t *testing.T) {
	s := New(slog.Default(), Options{})
	s.store.add(&api.Entry{ID: "x", Protocol: api.ProtocolHTTP, Status: "success", Timestamp: time.Now()})

	rec := httptest.NewRecorder()
	s.handleMetrics(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))

	body := rec.Body.String()
	for _, want := range []string{
		"# HELP", "# TYPE",
		"k8shark_hub_entries_total",
		"k8shark_hub_front_clients",
		"k8shark_hub_workers",
		"k8shark_hub_broadcast_dropped_total",
		"k8shark_hub_entries_total 1",
		"k8shark_hub_entries_per_sec",
		"k8shark_hub_buffer_capacity",
		"k8shark_hub_buffer_entries 1",
		`k8shark_hub_entries_by_protocol_total{protocol="http"} 1`,
		`k8shark_hub_entries_by_status_total{status="success"} 1`,
		// Not in a cluster in this test, so the resolver is disabled and never
		// fails a refresh -- the counter must still be exposed at 0, not omitted.
		"k8shark_hub_k8s_enrich_failures_total 0",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics output missing %q\n%s", want, body)
		}
	}

	// With a registered worker, per-node series appear.
	s.workerUpdate("node-a", func(wi *workerInfo) { wi.Connected = true; wi.Entries = 7; wi.Dropped = 3 })
	rec = httptest.NewRecorder()
	s.handleMetrics(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body = rec.Body.String()
	for _, want := range []string{
		`k8shark_worker_entries_total{node="node-a"} 7`,
		`k8shark_worker_dropped_total{node="node-a"} 3`,
		`k8shark_worker_connected{node="node-a"} 1`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics output missing %q\n%s", want, body)
		}
	}
}

func TestWorkerMetricsUsePrometheusLabelEscapes(t *testing.T) {
	s := New(slog.Default(), Options{})
	s.workerUpdate("node-\u00e9\t\n\"\\", func(wi *workerInfo) { wi.Connected = true })
	w := httptest.NewRecorder()
	s.handleMetrics(w, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	want := "k8shark_worker_connected{node=\"node-\u00e9\t\\n\\\"\\\\\"} 1\n"
	if !strings.Contains(w.Body.String(), want) {
		t.Fatalf("metrics missing line %q", want)
	}
}

func TestBroadcastBoundsPendingBacklog(t *testing.T) {
	for _, tt := range []struct {
		name string
		size int
		want int
	}{
		{"entries", 2, broadcastPendingLimit},
		{"bytes", 1 << 20, broadcastPendingBytes >> 20},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := &Server{}
			s.frontCount.Store(1)
			s.flushMu.Lock()
			defer s.flushMu.Unlock()
			e, raw := &api.Entry{}, make([]byte, tt.size)
			for i := 0; i < tt.want+1; i++ {
				s.broadcast(e, raw)
			}
			if got, dropped := len(s.pending), atomic.LoadInt64(&s.broadcastDropped); got != tt.want || dropped != 1 {
				t.Fatalf("queued=%d dropped=%d, want queued=%d dropped=1", got, dropped, tt.want)
			}
		})
	}
}

func TestFrontClientsShareQueueBudget(t *testing.T) {
	var shared atomic.Int64
	frame := make([]byte, frontQueueBytes)
	clients := make([]*frontClient, frontSharedQueueBytes/frontQueueBytes)
	for i := range clients {
		c := &frontClient{send: make(chan []byte, 1), sharedBytes: &shared}
		if !c.trySend(frame) {
			t.Fatalf("shared budget rejected client %d", i)
		}
		clients[i] = c
	}
	waiting := &frontClient{send: make(chan []byte, 1), sharedBytes: &shared}
	if waiting.trySend(frame) || waiting.queuedBytes.Load() != 0 || shared.Load() != frontSharedQueueBytes {
		t.Fatal("rejected send did not preserve the queue reservations")
	}
	clients[0].release(len(<-clients[0].send))
	if !waiting.trySend(frame) {
		t.Fatal("released bytes were not available to another client")
	}
}

// since/until narrow /api/entries to a time window.
func TestHandleEntriesTimeRange(t *testing.T) {
	s := New(slog.Default(), Options{})
	now := time.Now()
	s.store.add(&api.Entry{ID: "old", Protocol: api.ProtocolHTTP, Timestamp: now.Add(-time.Hour)})
	s.store.add(&api.Entry{ID: "new", Protocol: api.ProtocolHTTP, Timestamp: now})

	rec := httptest.NewRecorder()
	s.handleEntries(rec, httptest.NewRequest(http.MethodGet, "/api/entries?since=30m", nil))
	body := rec.Body.String()
	if !strings.Contains(body, `"new"`) || strings.Contains(body, `"old"`) {
		t.Errorf("since=30m returned wrong window:\n%s", body)
	}

	rec = httptest.NewRecorder()
	q := "/api/entries?since=" + now.Add(-time.Hour).UTC().Format(time.RFC3339Nano) +
		"&until=" + now.UTC().Format(time.RFC3339Nano)
	s.handleEntries(rec, httptest.NewRequest(http.MethodGet, q, nil))
	body = rec.Body.String()
	if !strings.Contains(body, `"old"`) || strings.Contains(body, `"new"`) {
		t.Errorf("[since, until) returned wrong window:\n%s", body)
	}

	rec = httptest.NewRecorder()
	s.handleEntries(rec, httptest.NewRequest(http.MethodGet, "/api/entries?since=bogus", nil))
	if rec.Code != http.StatusBadRequest {
		t.Errorf("since=bogus status = %d, want 400", rec.Code)
	}
}

// ?before_seq= pages strictly-older entries by the numeric Seq the store
// assigns on ingest (HUB-3), and rejects a non-numeric value with 400.
func TestHandleEntriesBeforeSeq(t *testing.T) {
	s := New(slog.Default(), Options{})
	s.store.add(&api.Entry{ID: "a", Protocol: api.ProtocolHTTP})
	s.store.add(&api.Entry{ID: "b", Protocol: api.ProtocolHTTP})
	s.store.add(&api.Entry{ID: "c", Protocol: api.ProtocolHTTP})

	rec := httptest.NewRecorder()
	s.handleEntries(rec, httptest.NewRequest(http.MethodGet, "/api/entries?before_seq=2", nil))
	var got []api.Entry
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decoding entries: %v", err)
	}
	if len(got) != 1 || got[0].ID != "a" {
		t.Fatalf("before_seq=2 = %+v, want just [a]", got)
	}

	rec = httptest.NewRecorder()
	s.handleEntries(rec, httptest.NewRequest(http.MethodGet, "/api/entries?before_seq=bogus", nil))
	if rec.Code != http.StatusBadRequest {
		t.Errorf("before_seq=bogus status = %d, want 400", rec.Code)
	}

	// before_seq=0 parses fine and clamps to nothing, so it reaches the store
	// as a real cursor. Seq is 1-indexed, so it must page off the start of the
	// stream and return []. If the store treats 0 as "no cursor" the client
	// gets the newest full page back instead and its backwards paging loop
	// wraps to the head and never terminates.
	rec = httptest.NewRecorder()
	s.handleEntries(rec, httptest.NewRequest(http.MethodGet, "/api/entries?before_seq=0", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("before_seq=0 status = %d, want 200", rec.Code)
	}
	got = nil
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decoding entries: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("before_seq=0 = %+v, want [] (past the start of the stream)", got)
	}
}

func TestTimeQueryRejectsUnserializableUnixSeconds(t *testing.T) {
	s := New(discardLogger(), Options{})
	for _, path := range []string{
		"/api/entries?since=-62167219201",
		"/api/timeline?until=253402300800",
		"/api/traffic/diff?baselineSince=0&baselineUntil=1&currentSince=1&currentUntil=253402300800",
	} {
		rec := httptest.NewRecorder()
		s.handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s = %d, want 400", path, rec.Code)
		}
	}
}

func TestPolicyInventoryKeepsLastCompleteSnapshot(t *testing.T) {
	var fail atomic.Bool
	started, release := make(chan struct{}, 1), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	kube := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/networkpolicies"):
			if fail.Load() {
				http.Error(w, "unavailable", http.StatusServiceUnavailable)
				return
			}
			started <- struct{}{}
			<-release
			_, _ = io.WriteString(w, `{"items":[{"metadata":{"name":"keep","namespace":"shop"}}]}`)
		default:
			_, _ = io.WriteString(w, `{"items":[]}`)
		}
	}))
	defer kube.Close()
	defer unblock()
	s := New(discardLogger(), Options{})
	s.policies.resolve = &resolver{api: kube.URL, client: kube.Client(), log: discardLogger()}
	get := func(ctx context.Context) (int, string) {
		req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/api/policies", nil)
		rec := httptest.NewRecorder()
		s.handler().ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}
	clientCtx, cancel := context.WithCancel(t.Context())
	defer cancel()
	returned := make(chan string, 1)
	go func() {
		_, body := get(clientCtx)
		returned <- body
	}()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("inventory refresh did not start")
	}
	cancel()
	select {
	case body := <-returned:
		if body != "" {
			t.Errorf("canceled client received %q", body)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("canceled client did not stop waiting for the inventory")
	}
	unblock()
	if code, body := get(t.Context()); code != http.StatusOK || !strings.Contains(body, `"name":"keep"`) {
		t.Fatalf("canceled client interrupted shared refresh: %d %s", code, body)
	}
	s.policies.invMu.Lock()
	s.policies.invAt = time.Time{}
	s.policies.invMu.Unlock()
	fail.Store(true)
	if code, body := get(t.Context()); code != http.StatusOK || !strings.Contains(body, `"name":"keep"`) || !strings.Contains(body, `"inventoryError"`) {
		t.Errorf("failed refresh must serve last complete inventory with error: %d %s", code, body)
	}
}

// ?sort=&order= returns the top-N entries by numeric field value, and
// rejects a bad field/order with 400 instead of silently ignoring it.
func TestHandleEntriesSort(t *testing.T) {
	s := New(slog.Default(), Options{})
	s.store.add(&api.Entry{ID: "a", Protocol: api.ProtocolHTTP, ElapsedMs: 10})
	s.store.add(&api.Entry{ID: "b", Protocol: api.ProtocolHTTP, ElapsedMs: 90})
	s.store.add(&api.Entry{ID: "c", Protocol: api.ProtocolHTTP, ElapsedMs: 30})

	rec := httptest.NewRecorder()
	s.handleEntries(rec, httptest.NewRequest(http.MethodGet, "/api/entries?sort=elapsedMs&limit=2", nil))
	var got []api.Entry
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decoding entries: %v", err)
	}
	if len(got) != 2 || got[0].ID != "b" || got[1].ID != "c" {
		t.Fatalf("sort=elapsedMs (default desc) limit=2 = %+v, want [b(90), c(30)]", got)
	}

	rec = httptest.NewRecorder()
	s.handleEntries(rec, httptest.NewRequest(http.MethodGet, "/api/entries?sort=elapsedMs&order=asc&limit=2", nil))
	got = nil
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decoding entries: %v", err)
	}
	if len(got) != 2 || got[0].ID != "a" || got[1].ID != "c" {
		t.Fatalf("sort=elapsedMs order=asc limit=2 = %+v, want [a(10), c(30)]", got)
	}

	rec = httptest.NewRecorder()
	s.handleEntries(rec, httptest.NewRequest(http.MethodGet, "/api/entries?sort=protocol", nil))
	if rec.Code != http.StatusBadRequest {
		t.Errorf("sort on a non-numeric field status = %d, want 400", rec.Code)
	}

	rec = httptest.NewRecorder()
	s.handleEntries(rec, httptest.NewRequest(http.MethodGet, "/api/entries?sort=elapsedMs&order=sideways", nil))
	if rec.Code != http.StatusBadRequest {
		t.Errorf("bad order status = %d, want 400", rec.Code)
	}
}

// /api/entries splices the store's cached per-entry JSON into the response
// array instead of re-marshaling the structs (writeJSONArray). That is a
// rewritten renderer whose output must stay byte-identical to the old
// json.Encoder path — including the trailing newline and the HTML escaping of
// characters like & and < inside paths — or clients see a silently different
// wire shape. Every page variant is compared against what writeJSON would
// have produced for the equivalent []*api.Entry.
func TestHandleEntriesRawJSONMatchesStructs(t *testing.T) {
	s := New(slog.Default(), Options{})
	base := time.Unix(1_700_000_000, 0)
	for i := 0; i < 5; i++ {
		proto := api.ProtocolHTTP
		if i%2 == 1 {
			proto = api.ProtocolRedis
		}
		s.store.add(&api.Entry{
			ID:        fmt.Sprintf("e%d", i),
			Protocol:  proto,
			Timestamp: base.Add(time.Duration(i) * time.Second),
			Status:    "success",
			// & and < exercise the encoder's HTML escaping, which the cached
			// bytes must reproduce exactly.
			Request:  api.Payload{Method: "GET", Path: fmt.Sprintf("/a?x=%d&y=<%d>", i, i)},
			Response: api.Payload{StatusCode: 200},
		})
	}

	httpOnly, err := CompileFilter(`protocol == "http"`)
	if err != nil {
		t.Fatalf("compiling filter: %v", err)
	}

	cases := []struct {
		name  string
		query string
		want  []*api.Entry
	}{
		{"all", "", s.store.recent(200, nil)},
		{"limit", "?limit=2", s.store.recent(2, nil)},
		{"filter", `?filter=protocol+%3D%3D+%22http%22`, s.store.recent(200, httpOnly)},
		{"before", "?before=e3", s.store.recentBefore("e3", 200, nil)},
		{"before_seq", "?before_seq=3", s.store.recentBeforeSeq(3, 200, nil)},
		{"empty", "?before=nope", s.store.recentBefore("nope", 200, nil)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			s.handleEntries(rec, httptest.NewRequest(http.MethodGet, "/api/entries"+tc.query, nil))

			var want bytes.Buffer
			if err := json.NewEncoder(&want).Encode(tc.want); err != nil {
				t.Fatalf("encoding expectation: %v", err)
			}
			if rec.Body.String() != want.String() {
				t.Errorf("cached-JSON response differs from the struct-marshaled one\n got: %s\nwant: %s",
					rec.Body.String(), want.String())
			}
			if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
				t.Errorf("content-type = %q, want application/json", ct)
			}
		})
	}
}

// flushBroadcast groups clients by filter and assembles one frame per group.
// A mis-grouping would silently deliver another client's filtered feed, so
// both the per-group content and the sharing itself are asserted.
func TestFlushBroadcastGroupsByFilter(t *testing.T) {
	s := New(discardLogger(), Options{})
	const httpFilter = `protocol == "http"`
	const redisFilter = `protocol == "redis"`

	register := func(filter string) *frontClient {
		pred, err := CompileFilter(filter)
		if err != nil {
			t.Fatalf("compiling %q: %v", filter, err)
		}
		c := &frontClient{send: make(chan []byte, 8), pred: pred, filterKey: filterKeySource(filter)}
		s.mu.Lock()
		s.frontClients[c] = struct{}{}
		s.frontCount.Store(int32(len(s.frontClients)))
		s.mu.Unlock()
		return c
	}
	a, b := register(httpFilter), register(httpFilter)
	r := register(redisFilter)

	h := &api.Entry{ID: "h1", Protocol: api.ProtocolHTTP, Timestamp: time.Now()}
	d := &api.Entry{ID: "r1", Protocol: api.ProtocolRedis, Timestamp: time.Now()}
	s.broadcast(h, s.store.add(h))
	s.broadcast(d, s.store.add(d))
	s.flushBroadcast()

	frame := func(c *frontClient, who string) []byte {
		select {
		case got := <-c.send:
			return got
		default:
			t.Fatalf("%s received no frame", who)
			return nil
		}
	}
	fa, fb, fr := frame(a, "client a"), frame(b, "client b"), frame(r, "redis client")

	if !bytes.Equal(fa, fb) {
		t.Errorf("same-filter clients got different frames:\n%s\n%s", fa, fb)
	}
	// Same-filter clients must get the *same* buffer, not merely equal ones —
	// that shared assembly is the point of the grouping.
	if reflect.ValueOf(fa).Pointer() != reflect.ValueOf(fb).Pointer() {
		t.Error("same-filter clients got separately assembled frames; the batch is not being shared")
	}
	if !strings.Contains(string(fa), `"h1"`) || strings.Contains(string(fa), `"r1"`) {
		t.Errorf("http client frame = %s, want just h1", fa)
	}
	if !strings.Contains(string(fr), `"r1"`) || strings.Contains(string(fr), `"h1"`) {
		t.Errorf("redis client frame = %s, want just r1", fr)
	}
	if reflect.ValueOf(fr).Pointer() == reflect.ValueOf(fa).Pointer() {
		t.Error("clients with different filters must not share a frame")
	}
}

func TestFlushBroadcastKeepsEntryThatMatchesAgainInSameBatch(t *testing.T) {
	s := New(discardLogger(), Options{})
	c := &frontClient{
		send: make(chan []byte, 1),
		pred: func(e *api.Entry) bool { return e.Status == "success" },
	}
	s.frontClients[c] = struct{}{}
	original := &api.Entry{ID: "entry", Seq: 1, Status: "success"}
	excluded := &api.Entry{ID: "entry", Seq: 1, Rev: 1, Status: "error"}
	matching := &api.Entry{ID: "entry", Seq: 1, Rev: 2, Status: "success"}
	raw, err := json.Marshal(matching)
	if err != nil {
		t.Fatal(err)
	}
	s.pending = []pendingEntry{{entry: excluded, prev: original}, {entry: matching, raw: raw, prev: excluded}}
	s.flushBroadcast()
	select {
	case frame := <-c.send:
		var got api.Envelope
		if err := json.Unmarshal(frame, &got); err != nil {
			t.Fatal(err)
		}
		if len(got.Entries) != 1 || got.Entries[0].Rev != matching.Rev || len(got.RemovedIDs) != 0 || len(got.Retracted) != 0 {
			t.Fatalf("want the final matching revision without a retraction, got %+v", got)
		}
	default:
		t.Fatal("no live batch sent")
	}
}

// The per-client send queue is bounded by bytes as well as by slot count, so
// one stalled tab can't pin hundreds of megabytes of batch frames.
func TestTrySendByteBudget(t *testing.T) {
	c := &frontClient{send: make(chan []byte, 256)}
	const frameSize = 1 << 20
	frame := make([]byte, frameSize)

	admitted := 0
	for i := 0; i < 32; i++ {
		if c.trySend(frame) {
			admitted++
		}
	}
	if want := frontQueueBytes / frameSize; admitted != want {
		t.Errorf("admitted %d frames of %d bytes, want %d (an %d-byte budget)", admitted, frameSize, want, frontQueueBytes)
	}

	// Draining one frame (as frontWriter does) frees its share of the budget.
	<-c.send
	c.queuedBytes.Add(-frameSize)
	if !c.trySend(frame) {
		t.Error("a frame was refused after the queue drained below the budget")
	}

	// A single frame bigger than the whole budget is still admitted into an
	// empty queue, so an outsized batch can't permanently starve a client.
	big := &frontClient{send: make(chan []byte, 4)}
	if !big.trySend(make([]byte, frontQueueBytes+1)) {
		t.Error("an oversized frame was refused by an empty queue; the client would never catch up")
	}
	if big.trySend([]byte("x")) {
		t.Error("a second frame was admitted while the queue was already over budget")
	}
}

// An unknown filter field is a 400, not an empty result set.
func TestHandleEntriesUnknownFilterField(t *testing.T) {
	s := New(slog.Default(), Options{})
	rec := httptest.NewRecorder()
	s.handleEntries(rec, httptest.NewRequest(http.MethodGet, "/api/entries?filter=http.status_code+%3D%3D+500", nil))
	if rec.Code != http.StatusBadRequest {
		t.Errorf("unknown field status = %d, want 400", rec.Code)
	}
}

func TestWithAuth(t *testing.T) {
	s := New(slog.Default(), Options{APIToken: "sekret"})
	h := s.withAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	get := func(path, header, query string) int {
		req := httptest.NewRequest(http.MethodGet, path+query, nil)
		if header != "" {
			req.Header.Set("Authorization", header)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	if got := get("/api/entries", "", ""); got != http.StatusUnauthorized {
		t.Errorf("no token = %d, want 401", got)
	}
	if got := get("/api/entries", "Bearer wrong", ""); got != http.StatusUnauthorized {
		t.Errorf("wrong token = %d, want 401", got)
	}
	if got := get("/api/entries", "Bearer sekret", ""); got != http.StatusOK {
		t.Errorf("bearer token = %d, want 200", got)
	}
	if got := get("/ws", "", "?token=sekret"); got != http.StatusOK {
		t.Errorf("query token = %d, want 200", got)
	}
	if got := get("/healthz", "", ""); got != http.StatusOK {
		t.Errorf("healthz should stay open, got %d", got)
	}

	// No token configured: everything stays open.
	open := New(slog.Default(), Options{}).withAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequest(http.MethodGet, "/api/entries", nil)
	rec := httptest.NewRecorder()
	open.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("open hub = %d, want 200", rec.Code)
	}
}

// The /api/workers registry keeps disconnected workers, with their counters.
func TestHandleWorkers(t *testing.T) {
	s := New(slog.Default(), Options{})
	s.workerUpdate("node-b", func(wi *workerInfo) { wi.Connected = true; wi.Entries = 5 })
	s.workerUpdate("node-a", func(wi *workerInfo) { wi.Connected = false; wi.Dropped = 9 })

	rec := httptest.NewRecorder()
	s.handleWorkers(rec, httptest.NewRequest(http.MethodGet, "/api/workers", nil))
	var out []workerInfo
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decoding workers: %v", err)
	}
	if len(out) != 2 || out[0].Node != "node-a" || out[1].Node != "node-b" {
		t.Fatalf("workers = %+v, want node-a then node-b", out)
	}
	if out[0].Dropped != 9 || out[0].Connected {
		t.Errorf("node-a = %+v, want disconnected with 9 drops", out[0])
	}
	if out[1].Entries != 5 || !out[1].Connected {
		t.Errorf("node-b = %+v, want connected with 5 entries", out[1])
	}

	// Pre-hello connections are not tracked.
	s.workerUpdate("unknown", func(wi *workerInfo) { wi.Entries++ })
	if len(s.workerSnapshot()) != 2 {
		t.Error(`"unknown" node leaked into the registry`)
	}
}

// gcWorkers prunes a disconnected worker once it's aged past workerGCTTL, but
// never a still-connected one and never a disconnected-but-recent one.
func TestGCWorkers(t *testing.T) {
	s := New(slog.Default(), Options{})
	old := time.Now().Add(-workerGCTTL - time.Minute)
	recent := time.Now().Add(-time.Minute)

	s.workerUpdate("stale", func(wi *workerInfo) { wi.Connected = false; wi.LastSeen = old })
	s.workerUpdate("fresh", func(wi *workerInfo) { wi.Connected = false; wi.LastSeen = recent })
	s.workerUpdate("stuck-connected", func(wi *workerInfo) { wi.Connected = true; wi.LastSeen = old })

	s.gcWorkers()

	present := map[string]bool{}
	for _, wi := range s.workerSnapshot() {
		present[wi.Node] = true
	}
	if present["stale"] {
		t.Error("a disconnected worker past workerGCTTL should have been GC'd")
	}
	if !present["fresh"] {
		t.Error("a recently-disconnected worker should not have been GC'd")
	}
	if !present["stuck-connected"] {
		t.Error("a still-connected worker must never be GC'd regardless of LastSeen")
	}
}

// TestSendWorkerCommand exercises the hub -> worker delivery path directly
// (no real WebSocket needed: workerConns just holds a channel per connected
// node, which handleWorker registers on MsgHello — see server.go).
func TestSendWorkerCommand(t *testing.T) {
	s := New(slog.Default(), Options{})
	nodeA := make(chan []byte, 8)
	nodeB := make(chan []byte, 8)
	s.workerConns["node-a"] = nodeA
	s.workerConns["node-b"] = nodeB

	// Targeting one node reaches only that node.
	if sent := s.sendWorkerCommand("node-a", api.WorkerCommand{Paused: true}); sent != 1 {
		t.Fatalf("sendWorkerCommand(node-a) sent = %d, want 1", sent)
	}
	select {
	case b := <-nodeA:
		var env api.Envelope
		if err := json.Unmarshal(b, &env); err != nil {
			t.Fatalf("decoding delivered command: %v", err)
		}
		if env.Type != api.MsgWorkerCommand || env.WorkerCommand == nil || !env.WorkerCommand.Paused {
			t.Errorf("delivered envelope = %+v, want workerCommand{paused:true}", env)
		}
	default:
		t.Fatal("node-a received nothing")
	}
	select {
	case <-nodeB:
		t.Error("node-b should not have received node-a's command")
	default:
	}

	// An empty node targets every connected worker.
	if sent := s.sendWorkerCommand("", api.WorkerCommand{Paused: false}); sent != 2 {
		t.Fatalf("sendWorkerCommand(\"\") sent = %d, want 2", sent)
	}

	// An unknown node is a silent no-op, not an error.
	if sent := s.sendWorkerCommand("node-c", api.WorkerCommand{Paused: true}); sent != 0 {
		t.Fatalf("sendWorkerCommand(node-c) sent = %d, want 0 (not connected)", sent)
	}
}

func TestHandleWorkerCapture(t *testing.T) {
	for _, tc := range []struct {
		name   string
		body   string
		status int
		sent   int
		paused bool
	}{
		{name: "missing", body: `{}`, status: http.StatusBadRequest},
		{name: "null", body: `{"paused":null}`, status: http.StatusBadRequest},
		{name: "mistyped", body: `{"paused":"false"}`, status: http.StatusBadRequest},
		{name: "pause node", body: `{"node":"node-a","paused":true}`, status: http.StatusOK, sent: 1, paused: true},
		{name: "resume node", body: `{"node":"node-a","paused":false}`, status: http.StatusOK, sent: 1},
		{name: "pause all", body: `{"paused":true}`, status: http.StatusOK, sent: 2, paused: true},
		{name: "resume all", body: `{"paused":false}`, status: http.StatusOK, sent: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := New(slog.Default(), Options{})
			nodeA, nodeB := make(chan []byte, 2), make(chan []byte, 2)
			s.workerConns["node-a"], s.workerConns["node-b"] = nodeA, nodeB

			rec := httptest.NewRecorder()
			s.handleWorkerCapture(rec, httptest.NewRequest(http.MethodPost, "/api/workers/capture", strings.NewReader(tc.body)))
			if rec.Code != tc.status {
				t.Fatalf("status = %d, want %d (body: %s)", rec.Code, tc.status, rec.Body.String())
			}
			if tc.status == http.StatusOK {
				var resp struct{ Sent int }
				if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || resp.Sent != tc.sent {
					t.Fatalf("sent = %d, want %d (decode error: %v)", resp.Sent, tc.sent, err)
				}
			}
			for i, ch := range []chan []byte{nodeA, nodeB} {
				want := i < tc.sent
				if got := len(ch); got > 1 || (got == 1) != want {
					t.Fatalf("worker %d got %d commands, want delivery: %v", i, got, want)
				}
				if want {
					var envelope api.Envelope
					if err := json.Unmarshal(<-ch, &envelope); err != nil ||
						envelope.Type != api.MsgWorkerCommand || envelope.WorkerCommand == nil ||
						envelope.WorkerCommand.Paused != tc.paused {
						t.Errorf("worker %d got %+v, want paused=%v (decode error: %v)", i, envelope.WorkerCommand, tc.paused, err)
					}
				}
			}
		})
	}

	s := New(slog.Default(), Options{})
	// GET is rejected — this is a control action, not a read.
	rec := httptest.NewRecorder()
	s.handleWorkerCapture(rec, httptest.NewRequest(http.MethodGet, "/api/workers/capture", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET status = %d, want 405", rec.Code)
	}
}
