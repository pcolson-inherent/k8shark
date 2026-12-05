package hub

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/pablocolson/k8shark/pkg/api"
)

var coverageTestStart = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

func coverageTestQuery(since, until time.Time) coverageQuery {
	return coverageQuery{queryWindow: queryWindow{Since: since, Until: until}, limit: coverageReplyPointCap}
}

func TestCoverageWorkerTransitions(t *testing.T) {
	var h observationHistory
	const node = "node-a"
	at := coverageTestStart
	advance := func(d time.Duration) {
		at = at.Add(d)
	}
	query := func() coverageSeriesReport {
		t.Helper()
		now := at.Add(time.Millisecond)
		q := coverageTestQuery(coverageTestStart.Add(-time.Minute), now)
		q.node = node
		return h.report(q, now).Series[0]
	}
	expect := func(state coverageState, delta, reset bool) coveragePoint {
		t.Helper()
		r := query()
		if len(r.Samples) == 0 {
			t.Fatal("expected a retained sample")
		}
		p := r.Samples[len(r.Samples)-1]
		if r.Latest.State != state || p.State != state || (p.DeltaSince != nil) != delta || p.CounterReset != reset {
			t.Fatalf("latest=%+v sample=%+v, want state=%s delta=%v reset=%v", r.Latest, p, state, delta, reset)
		}
		return p
	}
	h.workerConnection(node, at, coverageNoTelemetry)
	expect(coverageNoTelemetry, false, false)

	advance(10 * time.Second)
	stats := api.WorkerStats{CaptureLive: true, RingPackets: 100, RingDrops: 20}
	h.workerHeartbeat(node, at, &stats)
	first := expect(coverageActive, false, false)
	if first.AFPacket != coverageActive || first.EBPFTLS != coverageInactive {
		t.Fatalf("unattested source shown active: %+v", first)
	}
	advance(10 * time.Second)
	stats.RingDrops += 2
	stats.Dropped += 4
	stats.QueueBudgetDrops++
	h.workerHeartbeat(node, at, &stats)
	loss := expect(coverageDegraded, true, false)
	if !loss.DeltaSince.Equal(first.At) || *loss.Loss != (coverageCounters{RingDrops: 2, SinkDropped: 4, QueueBudgetDrops: 1}) {
		t.Fatalf("wrong loss bracket or values: %+v / %+v", loss, loss.Loss)
	}

	advance(10 * time.Second)
	stats.RingPackets = 1 // socket reset even if no loss counter visibly decreased
	stats.Dropped += 40
	h.workerHeartbeat(node, at, &stats)
	expect(coverageActive, false, true)
	advance(10 * time.Second)
	h.workerHeartbeat(node, at, &stats)
	expect(coverageActive, true, false)

	advance(10 * time.Second)
	stats.CaptureLive, stats.CaptureTLS, stats.CapturePaused = false, true, true
	h.workerHeartbeat(node, at, &stats)
	expect(coveragePaused, false, false)
	advance(10 * time.Second)
	stats.CapturePaused = false
	h.workerHeartbeat(node, at, &stats)
	expect(coverageActive, false, false)
	advance(10 * time.Second)
	stats.CaptureTLS = false
	h.workerHeartbeat(node, at, &stats)
	expect(coverageInactive, false, false)
	advance(10 * time.Second)
	stats.CaptureLive = true
	h.workerHeartbeat(node, at, &stats)
	expect(coverageActive, false, false)

	advance(31 * time.Second)
	if last := query().Latest; last.State != coverageStale || !last.ObservedAt.Equal(at.Add(-31*time.Second)) {
		t.Fatalf("latest=%+v, want stale with its original report time", last)
	}
	stats.RingDrops += 100
	h.workerHeartbeat(node, at, &stats)
	expect(coverageActive, false, false)
	advance(time.Second)
	h.workerConnection(node, at, coverageDisconnected)
	expect(coverageDisconnected, false, false)
	advance(time.Second)
	h.workerConnection(node, at, coverageNoTelemetry)
	expect(coverageNoTelemetry, false, false)
	advance(time.Second)
	stats.RingDrops += 100
	h.workerHeartbeat(node, at, &stats)
	expect(coverageActive, false, false)
}

func TestCoverageHubbleRelayScopeAndStreamBoundary(t *testing.T) {
	base := coverageTestStart
	h := observationHistory{}
	h.sampleHubble(base, hubbleStatus{})
	first := base.Add(time.Second)
	st := hubbleStatus{Enabled: true, Streaming: true, Connected: true, ConnectedSince: &first, Rejected: 11}
	h.sampleHubble(first, st)
	st.Rejected += 2
	h.sampleHubble(base.Add(10*time.Second), st)
	second := base.Add(19 * time.Second)
	st.ConnectedSince = &second // reconnect entirely between samples
	st.Rejected += 4
	h.sampleHubble(base.Add(20*time.Second), st)
	st.Streaming = false
	h.sampleHubble(base.Add(30*time.Second), st)
	st.Streaming, st.Connected = true, false
	h.sampleHubble(base.Add(40*time.Second), st)
	now := base.Add(41 * time.Second)
	q := coverageTestQuery(base, now)
	r := h.report(q, now)
	if len(r.Series) != 1 || r.Series[0].Source != coverageHubble || r.Series[0].Node != "" {
		t.Fatalf("relay must be a single node-less series: %+v", r.Series)
	}
	samples := r.Series[0].Samples
	want := []coverageState{coverageDisabled, coverageActive, coverageDegraded, coverageActive, coveragePaused, coverageDisconnected}
	if len(samples) != len(want) {
		t.Fatalf("got %d relay samples, want %d", len(samples), len(want))
	}
	for i, state := range want {
		delta := i == 2
		if p := samples[i]; p.State != state || p.Basis != coverageRelay ||
			(p.DeltaSince != nil) != delta || (p.Loss != nil) != delta || p.AFPacket != "" || p.EBPFTLS != "" {
			t.Fatalf("relay sample[%d]=%+v, want %s, delta=%v", i, p, state, delta)
		}
	}
	if n := samples[2].Loss.RelayRejected; n != 2 {
		t.Fatalf("relay rejected delta=%d, want 2", n)
	}
	q.node = "node-a"
	if series := h.report(q, now).Series; len(series) != 1 || series[0].Latest.State != coverageUnavailable {
		t.Fatalf("relay evidence leaked into node selection: %+v", series)
	}
}

func TestCoverageBudgetsAndWindowEdges(t *testing.T) {
	var h observationHistory
	base := coverageTestStart
	stats := api.WorkerStats{CaptureLive: true}
	for i := 0; i <= coverageSampleCap; i++ {
		h.workerHeartbeat("oldest", base.Add(time.Duration(i)*time.Second), &stats)
	}
	now := base.Add(time.Duration(coverageSampleCap+1) * time.Second)
	for i := 1; i < coverageWorkerCap; i++ {
		h.workerConnection(fmt.Sprintf("node-%03d", i), now, coverageNoTelemetry)
	}
	q := coverageTestQuery(base.Add(time.Second), now)
	q.node = "oldest"
	q.limit = 2
	before := h.report(q, now).Series[0]
	if before.OldestRetained == nil || !before.OldestRetained.Equal(q.Since) || !before.MoreSamples ||
		len(before.Samples) != 2 || !before.Samples[1].At.Equal(now.Add(-time.Second)) {
		t.Fatalf("wrong retained or output sample limit: %+v", before)
	}
	q.Until = q.Since.Add(time.Second)
	edge := h.report(q, now).Series[0]
	if len(edge.Samples) != 1 || !edge.Samples[0].At.Equal(q.Since) || edge.MoreSamples {
		t.Fatalf("window is not half-open: %+v", edge)
	}
	q.Since, q.Until = now, now.Add(time.Second)
	if gap := h.report(q, q.Until).Series[0]; len(gap.Samples) != 0 || gap.OldestRetained == nil ||
		!gap.OldestRetained.Equal(base.Add(time.Second)) || gap.Latest.ObservedAt == nil {
		t.Fatalf("empty window lost its retained bounds or prior observation: %+v", gap)
	}

	now = now.Add(time.Second)
	h.workerConnection("new-node", now, coverageNoTelemetry)
	now = now.Add(time.Second)
	q = coverageTestQuery(base, now)
	r := h.report(q, now)
	if len(h.workers) != coverageWorkerCap || len(r.Series) != coverageReplySeriesCap || !r.WorkerSeriesCapped || !r.MoreSeries {
		t.Fatalf("worker/output series cap: %d stored, %d returned, capped=%v more=%v", len(h.workers), len(r.Series), r.WorkerSeriesCapped, r.MoreSeries)
	}
	q.node = "oldest"
	if old := h.report(q, now).Series[0]; old.Latest.State != coverageUnavailable || len(old.Samples) != 0 {
		t.Fatalf("evicted node still available: %+v", old)
	}
	h.workerHeartbeat("oldest", now, &stats)
	now = now.Add(time.Second)
	q.Until = now
	if old := h.report(q, now).Series[0]; len(old.Samples) != 1 || old.Samples[0].DeltaSince != nil {
		t.Fatalf("reappearing node inherited an evicted baseline: %+v", old)
	}
	now = now.Add(coverageRetention + time.Second)
	h.sampleHubble(now, hubbleStatus{})
	if report := h.report(q, now); len(h.workers) != 0 || report.Series[0].Latest.State != coverageUnavailable ||
		report.WorkerSeriesCapped || !report.RetentionCutoff.Equal(now.Add(-coverageRetention)) {
		t.Fatalf("time retention did not remove history: %d stored, %+v", len(h.workers), report)
	}
}

func TestCoverageHTTPAuthBoundsAndWorkerWiring(t *testing.T) {
	s := New(discardLogger(), Options{APIToken: "read", AdminToken: "admin", WorkerToken: "worker", BufferSize: 1})
	handler := s.handler()
	request := func(method, suffix, token string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, coveragePath+suffix, nil)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w
	}
	lastViewer := s.lastViewer.Load()
	for _, tt := range []struct {
		method, suffix, token string
		status                int
	}{
		{http.MethodGet, "", "", http.StatusUnauthorized},
		{http.MethodGet, "", "worker", http.StatusUnauthorized},
		{http.MethodGet, "", "read", http.StatusOK},
		{http.MethodGet, "", "admin", http.StatusOK},
		{http.MethodPost, "", "admin", http.StatusMethodNotAllowed},
		{http.MethodGet, "?limit=61", "read", http.StatusBadRequest},
		{http.MethodGet, "?limit=1&limit=2", "read", http.StatusBadRequest},
		{http.MethodGet, "?node=node-a&source=hubble", "read", http.StatusBadRequest},
		{http.MethodGet, "?since=31m", "read", http.StatusBadRequest},
		{http.MethodGet, "?until=2099-01-01T00:00:00Z", "read", http.StatusBadRequest},
		{http.MethodGet, "?until=0000-01-01T00:00:00Z", "read", http.StatusBadRequest},
		{http.MethodGet, "?since=0001-01-01T00:00:00Z", "read", http.StatusBadRequest},
		{http.MethodGet, "?node=" + strings.Repeat("x", 4096), "read", http.StatusBadRequest},
	} {
		if w := request(tt.method, tt.suffix, tt.token); w.Code != tt.status {
			t.Fatalf("%s %q with token %q: status %d, want %d: %s", tt.method, tt.suffix, tt.token, w.Code, tt.status, w.Body)
		}
	}
	if s.lastViewer.Load() != lastViewer {
		t.Fatal("coverage requests changed viewer activity")
	}
	open := New(discardLogger(), Options{})
	resp := httptest.NewRecorder()
	open.handler().ServeHTTP(resp, httptest.NewRequest(http.MethodGet, coveragePath, nil))
	if resp.Code != http.StatusServiceUnavailable {
		t.Fatalf("hub without an API token returned %d for coverage", resp.Code)
	}

	ts := httptest.NewServer(handler)
	defer ts.Close()
	worker := dialWS(t, wsURL(ts.URL, "/ws/worker"), http.Header{"Authorization": {"Bearer worker"}})
	defer worker.Close()
	writeEnvelope(t, worker, api.Envelope{Type: api.MsgHello, Hello: &api.Hello{Node: "node-a"}})
	writeEnvelope(t, worker, api.Envelope{Type: api.MsgWorkerStats, WorkerStats: &api.WorkerStats{CaptureLive: true}})
	writeEnvelope(t, worker, api.Envelope{Type: api.MsgEntry, Entry: httpEntry("synthetic-secret")})
	waitFor(t, func() bool { return s.store.size() == 1 }, "synthetic entry and preceding heartbeat")
	_ = worker.Close()
	waitFor(t, func() bool {
		rows := s.workerSnapshot()
		return len(rows) == 1 && !rows[0].Connected
	}, "worker disconnect")
	w := request(http.MethodGet, "?node=node-a", "read")
	var got struct {
		coverageReport
		EntryBuffer coverageEntryBuffer `json:"entryBuffer"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if w.Header().Get("Cache-Control") != "no-store" || strings.Contains(w.Body.String(), "synthetic-secret") ||
		got.EntryBuffer.Entries != 1 || len(got.Series) != 1 || got.Series[0].Latest.State != coverageDisconnected ||
		len(got.Series[0].Samples) != 3 || got.Series[0].Samples[1].AFPacket != coverageActive {
		t.Fatalf("coverage must contain hub/heartbeat metadata, not entries: %s", w.Body)
	}
}
