package hub

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/pablocolson/k8shark/pkg/api"
)

// mkEntry builds a minimal entry for aggregation tests.
func mkEntry(ts time.Time, proto api.Protocol, status string, elapsed int64, src, dst api.Endpoint) *api.Entry {
	return &api.Entry{
		Protocol:    proto,
		Timestamp:   ts,
		ElapsedMs:   elapsed,
		Status:      status,
		Source:      src,
		Destination: dst,
	}
}

func TestSummarizeByWorkload(t *testing.T) {
	now := time.Now()
	web := api.Endpoint{IP: "10.0.0.1", Name: "web-abc123", Namespace: "shop", Workload: "web"}
	pay := api.Endpoint{IP: "10.0.0.2", Name: "payment-def456", Namespace: "shop", Workload: "payment"}
	entries := []*api.Entry{
		mkEntry(now, api.ProtocolHTTP, "success", 10, web, pay),
		mkEntry(now, api.ProtocolHTTP, "error", 200, web, pay),
		mkEntry(now, api.ProtocolRedis, "success", 5, pay, api.Endpoint{IP: "10.0.0.3"}),
	}

	groups := summarize(entries, "workload", "count", true)
	byKey := map[string]GroupSummary{}
	for _, g := range groups {
		byKey[g.Key] = g
	}

	p := byKey["shop/payment"]
	if p.Count != 3 || p.Errors != 1 {
		t.Errorf("shop/payment = count %d errors %d, want 3/1", p.Count, p.Errors)
	}
	if len(p.Protocols) != 2 { // http + redis
		t.Errorf("shop/payment protocols = %v, want http+redis", p.Protocols)
	}
	if w := byKey["shop/web"]; w.Count != 2 {
		t.Errorf("shop/web count = %d, want 2", w.Count)
	}
	// The bare-IP peer falls back to its IP as the key.
	if ip := byKey["10.0.0.3"]; ip.Count != 1 {
		t.Errorf("10.0.0.3 count = %d, want 1", ip.Count)
	}
	// Busiest group first.
	if groups[0].Key != "shop/payment" {
		t.Errorf("groups[0] = %q, want shop/payment (busiest)", groups[0].Key)
	}
}

func TestSummarizeByNamespaceDedupesSelfCalls(t *testing.T) {
	now := time.Now()
	a := api.Endpoint{IP: "1", Namespace: "shop"}
	b := api.Endpoint{IP: "2", Namespace: "shop"}
	entries := []*api.Entry{mkEntry(now, api.ProtocolHTTP, "success", 1, a, b)}
	groups := summarize(entries, "namespace", "count", true)
	if len(groups) != 1 || groups[0].Key != "shop" || groups[0].Count != 1 {
		t.Fatalf("groups = %+v, want one shop group with count 1", groups)
	}
}

func TestSummarizePercentiles(t *testing.T) {
	now := time.Now()
	dst := api.Endpoint{IP: "1", Name: "svc"}
	var entries []*api.Entry
	for i := int64(1); i <= 100; i++ {
		entries = append(entries, mkEntry(now, api.ProtocolHTTP, "success", i, api.Endpoint{IP: "2"}, dst))
	}
	groups := summarize(entries, "dst.name", "count", true)
	if len(groups) != 1 {
		t.Fatalf("got %d groups, want 1", len(groups))
	}
	g := groups[0]
	if g.P50Ms != 50 || g.P95Ms != 95 || g.MaxMs != 100 {
		t.Errorf("p50/p95/max = %d/%d/%d, want 50/95/100", g.P50Ms, g.P95Ms, g.MaxMs)
	}
}

func TestSummarizeUnknownFieldYieldsNothing(t *testing.T) {
	if validGroupBy("no.such.field") {
		t.Error("validGroupBy(no.such.field) = true, want false")
	}
	if validGroupBy("workload") == false || validGroupBy("dst.name") == false {
		t.Error("workload / dst.name should be valid groupBy keys")
	}
}

func TestHandleSummaryCountsContributionsBeforeLimit(t *testing.T) {
	s := New(discardLogger(), Options{})
	now := time.Now()
	web := api.Endpoint{Namespace: "shop", Workload: "web"}
	apiServer := api.Endpoint{Namespace: "prod", Workload: "api"}
	unknown := api.Endpoint{}
	for _, entry := range []*api.Entry{
		mkEntry(now, api.ProtocolHTTP, "success", 1, web, apiServer),
		mkEntry(now, api.ProtocolHTTP, "success", 1, web, apiServer),
		mkEntry(now, api.ProtocolHTTP, "success", 1, web, web),
		mkEntry(now, api.ProtocolHTTP, "success", 1, web, unknown),
		mkEntry(now, api.ProtocolHTTP, "success", 1, unknown, unknown),
		mkEntry(now, api.ProtocolDNS, "success", 1, apiServer, web),
	} {
		s.store.add(entry)
	}
	for _, tc := range []struct {
		groupBy, mode, key string
		contributions      int64
		count              int64
	}{
		{"workload", "distinctEndpoints", "shop/web", 6, 4},
		{"namespace", "distinctEndpoints", "shop", 6, 4},
		{"ns", "distinctEndpoints", "shop", 6, 4}, // alias: identical to namespace
		{"dst.namespace", "fieldValue", "prod", 3, 2},
		{"protocol", "fieldValue", "http", 5, 5},
	} {
		t.Run(tc.groupBy, func(t *testing.T) {
			rec := httptest.NewRecorder()
			s.handleSummary(rec, httptest.NewRequest(http.MethodGet,
				"/api/summary?limit=1&filter=protocol%20%3D%3D%20http&groupBy="+tc.groupBy, nil))
			var out summaryResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &out); rec.Code != http.StatusOK || err != nil {
				t.Fatalf("status = %d, decode = %v: %s", rec.Code, err, rec.Body.String())
			}
			if out.Total != 5 || out.TotalContributions != tc.contributions || out.GroupCountMode != tc.mode {
				t.Errorf("summary = %+v, want total 5, contributions %d, mode %s", out, tc.contributions, tc.mode)
			}
			if len(out.Groups) != 1 || out.Groups[0].Key != tc.key || out.Groups[0].Count != tc.count {
				t.Errorf("groups = %+v, want only %q with count %d", out.Groups, tc.key, tc.count)
			}
		})
	}
}

func TestHandleSummaryNsAliasParity(t *testing.T) {
	s := New(discardLogger(), Options{})
	now := time.Now()
	shop := api.Endpoint{IP: "10.0.0.1", Namespace: "shop", Workload: "web"}
	billing := api.Endpoint{IP: "10.0.0.2", Namespace: "billing", Workload: "api"}
	anon := api.Endpoint{IP: "10.0.0.3"} // no namespace
	for _, e := range []*api.Entry{
		mkEntry(now, api.ProtocolHTTP, "success", 1, shop, billing), // cross-namespace: both groups
		mkEntry(now, api.ProtocolHTTP, "success", 2, shop, shop),    // self-call: one group
		mkEntry(now, api.ProtocolHTTP, "error", 3, anon, billing),   // missing source namespace
	} {
		s.store.add(e)
	}

	fetch := func(groupBy string) summaryResponse {
		t.Helper()
		rec := httptest.NewRecorder()
		s.handleSummary(rec, httptest.NewRequest(http.MethodGet, "/api/summary?limit=10&groupBy="+groupBy, nil))
		var out summaryResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &out); rec.Code != http.StatusOK || err != nil {
			t.Fatalf("groupBy=%s: status = %d, decode = %v: %s", groupBy, rec.Code, err, rec.Body.String())
		}
		return out
	}

	canonical := fetch("namespace")
	if canonical.GroupCountMode != "distinctEndpoints" || canonical.TotalContributions != 4 {
		t.Fatalf("namespace summary = %+v, want distinctEndpoints mode and 4 contributions", canonical)
	}
	// The cross-namespace entry counts in BOTH namespaces; the self-call once;
	// the namespace-less source contributes only its destination.
	if len(canonical.Groups) != 2 {
		t.Fatalf("groups = %+v, want shop and billing", canonical.Groups)
	}
	for _, g := range canonical.Groups {
		switch g.Key {
		case "shop", "billing":
			if g.Count != 2 {
				t.Errorf("group %q count = %d, want 2", g.Key, g.Count)
			}
		default:
			t.Errorf("unexpected group %q", g.Key)
		}
	}

	// The ns alias — any casing, like IFL field names — must group, report its
	// metadata and echo exactly like the canonical key.
	for _, alias := range []string{"ns", "NS", "Namespace", "NAMESPACE"} {
		got := fetch(alias)
		if got.GroupBy != "namespace" {
			t.Errorf("groupBy=%s: echo = %q, want canonical namespace", alias, got.GroupBy)
		}
		if got.GroupCountMode != canonical.GroupCountMode || got.TotalContributions != canonical.TotalContributions {
			t.Errorf("groupBy=%s: mode/contributions = %s/%d, want %s/%d",
				alias, got.GroupCountMode, got.TotalContributions, canonical.GroupCountMode, canonical.TotalContributions)
		}
		if !slices.EqualFunc(got.Groups, canonical.Groups, func(a, b GroupSummary) bool {
			return a.Key == b.Key && a.Count == b.Count && a.Errors == b.Errors
		}) {
			t.Errorf("groupBy=%s: groups = %+v, want %+v", alias, got.Groups, canonical.Groups)
		}
	}

	// The directional fields stay directional: each sees only its own side.
	if src := fetch("src.namespace"); len(src.Groups) != 1 || src.Groups[0].Key != "shop" || src.Groups[0].Count != 2 {
		t.Errorf("src.namespace groups = %+v, want only shop with count 2", src.Groups)
	}
	dst := fetch("dst.namespace")
	if len(dst.Groups) != 2 {
		t.Fatalf("dst.namespace groups = %+v, want billing and shop", dst.Groups)
	}
	for _, g := range dst.Groups {
		switch g.Key {
		case "billing":
			if g.Count != 2 {
				t.Errorf("dst.namespace billing count = %d, want 2", g.Count)
			}
		case "shop":
			if g.Count != 1 {
				t.Errorf("dst.namespace shop count = %d, want 1", g.Count)
			}
		default:
			t.Errorf("dst.namespace unexpected group %q", g.Key)
		}
	}
}

func TestTimeline(t *testing.T) {
	base := time.Date(2026, 7, 15, 14, 0, 0, 0, time.UTC)
	e := func(offset time.Duration, status string) *api.Entry {
		return mkEntry(base.Add(offset), api.ProtocolHTTP, status, 1, api.Endpoint{IP: "1"}, api.Endpoint{IP: "2"})
	}
	entries := []*api.Entry{
		e(10*time.Second, "success"),
		e(20*time.Second, "error"),
		e(70*time.Second, "success"),
		// outside the range: dropped
		e(-time.Minute, "success"),
		e(10*time.Minute, "success"),
	}
	buckets, seconds := timeline(entries, base, base.Add(2*time.Minute), time.Minute)
	if seconds != 60 {
		t.Fatalf("effective width = %d, want 60", seconds)
	}
	if len(buckets) != 3 {
		t.Fatalf("got %d buckets, want 3", len(buckets))
	}
	if buckets[0].Entries != 2 || buckets[0].Errors != 1 {
		t.Errorf("bucket[0] = %d entries %d errors, want 2/1", buckets[0].Entries, buckets[0].Errors)
	}
	if buckets[1].Entries != 1 {
		t.Errorf("bucket[1] entries = %d, want 1", buckets[1].Entries)
	}
	if buckets[2].Entries != 0 {
		t.Errorf("bucket[2] entries = %d, want 0 (zero-filled)", buckets[2].Entries)
	}

	// A tiny requested bucket coarsens without dropping the oldest bucket.
	until := base.Add(24 * time.Hour)
	huge, seconds := timeline(entries, base, until, time.Second)
	if seconds <= 1 || len(huge) > maxTimelineBuckets || huge[0].Start.After(base) ||
		huge[len(huge)-1].Start.Add(time.Duration(seconds)*time.Second).Before(until) {
		t.Fatalf("got %d buckets × %ds, want bounded coverage of %s through %s", len(huge), seconds, base, until)
	}
}

func TestHandleSummaryRanksBeforeLimit(t *testing.T) {
	s := New(discardLogger(), Options{})
	now := time.Now().UTC().Truncate(time.Second)
	for _, sample := range []struct {
		key, status string
		elapsed     int64
		offset      time.Duration
	}{
		{"busy", "success", 5, 0},
		{"busy", "success", 8, 0},
		{"busy", "success", 15, 0},
		{"slow", "error", 125, 0},
		{"slow", "error", 300, 0},
		{"rare", "error", 900, 0},
		{"outside", "error", 5000, time.Minute},
	} {
		s.store.add(mkEntry(now.Add(sample.offset), api.ProtocolHTTP, sample.status, sample.elapsed,
			api.Endpoint{}, api.Endpoint{Workload: sample.key}))
	}
	for _, tc := range []struct {
		params string
		key    string
		groups int
	}{
		{"", "busy", 3},
		{"&sort=errors", "slow", 3},
		{"&sort=errorRate&minCount=3", "busy", 1},
		{"&sort=count&minCount=3&order=asc", "rare", 3},
		{"&sort=p95", "rare", 3},
		{"&sort=p95&minCount=2", "slow", 2},
		{"&sort=p50&order=asc", "busy", 3},
		{"&sort=invalid", "", 0},
		{"&order=invalid", "", 0},
		{"&minCount=0", "", 0},
		{"&minCount=1.5", "", 0},
	} {
		t.Run(tc.params, func(t *testing.T) {
			rec := httptest.NewRecorder()
			query := "/api/summary?groupBy=dst.workload&limit=1&since=" + now.Format(time.RFC3339) +
				"&until=" + now.Add(time.Second).Format(time.RFC3339) + tc.params
			s.handleSummary(rec, httptest.NewRequest(http.MethodGet, query, nil))
			if tc.key == "" {
				if rec.Code != http.StatusBadRequest {
					t.Fatalf("status = %d, want 400: %s", rec.Code, rec.Body)
				}
				return
			}
			var got summaryResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &got); rec.Code != http.StatusOK || err != nil {
				t.Fatalf("status = %d, decode = %v: %s", rec.Code, err, rec.Body)
			}
			if got.Total != 6 || got.TotalContributions != 6 || got.TotalGroups != tc.groups ||
				got.Truncated != (tc.groups > 1) || len(got.Groups) != 1 || got.Groups[0].Key != tc.key {
				t.Fatalf("unexpected summary: %+v", got)
			}
		})
	}
}

func TestHandleTimelineCoarsensAcrossWholeWindow(t *testing.T) {
	s := New(discardLogger(), Options{})
	for _, ts := range []int64{1000, 1500, 87400} {
		s.store.add(mkEntry(time.Unix(ts, 0), api.ProtocolHTTP, "error", 1, api.Endpoint{}, api.Endpoint{}))
	}
	rec := httptest.NewRecorder()
	s.handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet,
		"/api/timeline?since=1000&until=87400&bucket=1", nil))
	var got struct {
		BucketSeconds int64
		Buckets       []TimelineBucket
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); rec.Code != http.StatusOK || err != nil {
		t.Fatalf("status = %d, decode = %v", rec.Code, err)
	}
	if got.BucketSeconds <= 1 || len(got.Buckets) > maxTimelineBuckets || len(got.Buckets) == 0 ||
		got.Buckets[0].Errors != 1 || got.Buckets[len(got.Buckets)-1].Errors != 1 || rec.Body.Len() > 100_000 {
		t.Fatalf("unexpected timeline: %d buckets × %ds, %d bytes", len(got.Buckets), got.BucketSeconds, rec.Body.Len())
	}
}

func TestHandleTimelineExclusiveEnd(t *testing.T) {
	s := New(discardLogger(), Options{})
	for _, ts := range []int64{120, 239, 240} {
		s.store.add(mkEntry(time.Unix(ts, 0), api.ProtocolHTTP, "error", 1, api.Endpoint{}, api.Endpoint{}))
	}

	for _, tc := range []struct {
		query       string
		bucketCount int
		entries     int64
	}{
		{query: "since=120&until=240", bucketCount: 3, entries: 3},
		{query: "since=120&until=240&endExclusive=true", bucketCount: 2, entries: 2},
		{query: "since=120&until=240", bucketCount: 3, entries: 3},
	} {
		rec := httptest.NewRecorder()
		s.handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/timeline?"+tc.query, nil))
		var got struct{ Buckets []TimelineBucket }
		if err := json.Unmarshal(rec.Body.Bytes(), &got); rec.Code != http.StatusOK || err != nil {
			t.Fatalf("%s: status = %d, decode = %v", tc.query, rec.Code, err)
		}
		var total int64
		for _, bucket := range got.Buckets {
			total += bucket.Entries
		}
		if len(got.Buckets) != tc.bucketCount || total != tc.entries {
			t.Errorf("%s: got %d buckets and %d entries, want %d and %d",
				tc.query, len(got.Buckets), total, tc.bucketCount, tc.entries)
		}
	}
}

func TestStandaloneLatency(t *testing.T) {
	now := time.Now()
	src := api.Endpoint{Workload: "caller"}
	dst := api.Endpoint{Workload: "service"}
	for _, proto := range []api.Protocol{api.ProtocolAMQP, api.ProtocolWS, api.ProtocolICMP, api.ProtocolCilium} {
		t.Run(string(proto), func(t *testing.T) {
			var legacy api.Entry
			if err := json.Unmarshal([]byte(`{"protocol":"`+string(proto)+`","elapsedMs":0}`), &legacy); err != nil {
				t.Fatal(err)
			}
			legacy.Timestamp, legacy.Source, legacy.Destination = now, src, dst
			timed := mkEntry(now, api.ProtocolHTTP, "success", 100, src, dst)
			zero := mkEntry(now, api.ProtocolHTTP, "success", 0, src, dst)
			for _, filter := range []string{"elapsedMs == 0", "elapsedMs <= 0", "latency in (0, 100)", "elapsedMs != 100"} {
				pred, err := CompileFilter(filter)
				if err != nil {
					t.Fatal(err)
				}
				if pred(&legacy) || !pred(zero) {
					t.Errorf("%s matched standalone=%t and measured zero=%t", filter, pred(&legacy), pred(zero))
				}
			}
			for _, sample := range []struct {
				entry   *api.Entry
				count   int64
				timings int
				p50     int64
			}{
				{nil, 1, 0, 0},
				{timed, 2, 1, 100},
				{zero, 2, 1, 0},
			} {
				entries := []*api.Entry{&legacy}
				if sample.entry != nil {
					entries = append(entries, sample.entry)
				}
				group := aggregateGroups(entries, "dst.workload")[0]
				if group.Count != sample.count || group.LatencySamples != sample.timings || group.P50Ms != sample.p50 {
					t.Errorf("summary: %+v", group)
				}
				edge := serviceGraph(entries, "", "", false)[0]
				if edge.Count != sample.count || edge.LatencySamples != sample.timings || edge.P50Ms != sample.p50 {
					t.Errorf("graph: %+v", edge)
				}
			}
		})
	}
}

func TestOneWayLatencySamples(t *testing.T) {
	for _, tc := range []struct {
		name  string
		entry api.Entry
	}{
		{"redis push", api.Entry{Protocol: api.ProtocolRedis, LatencyUnknown: true}},
		{"valkey push", api.Entry{Protocol: api.ProtocolValkey, LatencyUnknown: true}},
		{"memcached noreply", api.Entry{Protocol: api.ProtocolMemcached, LatencyUnknown: true, Request: api.Payload{Memcached: &api.MemcachedDetail{Command: "set", Outcome: "noreply"}}}},
		{"legacy memcached noreply", api.Entry{Protocol: api.ProtocolMemcached, Request: api.Payload{Memcached: &api.MemcachedDetail{Command: "set", Outcome: "noreply"}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src, dst := api.Endpoint{Workload: "caller"}, api.Endpoint{Workload: "service"}
			tc.entry.Source, tc.entry.Destination = src, dst
			zero := mkEntry(time.Now(), tc.entry.Protocol, "success", 0, src, dst)
			zero.ID = "node-push-normal-request"
			pred, err := CompileFilter("elapsedMs == 0")
			if err != nil {
				t.Fatal(err)
			}
			if pred(&tc.entry) || !pred(zero) {
				t.Error("filter must match only the measured zero")
			}
			group := aggregateGroups([]*api.Entry{&tc.entry, zero}, "dst.workload")[0]
			if group.Count != 2 || group.LatencySamples != 1 || group.P50Ms != 0 {
				t.Errorf("summary: %+v", group)
			}
		})
	}
}
