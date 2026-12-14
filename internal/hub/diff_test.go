package hub

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"testing"
	"time"

	"github.com/pablocolson/k8shark/pkg/api"
)

func TestHandleTrafficDiff(t *testing.T) {
	s := New(discardLogger(), Options{})
	for _, sample := range []struct {
		ts           int64
		path, status string
		elapsed      int64
		protocol     api.Protocol
	}{
		{10, "/steady?page=1", "success", 5, api.ProtocolHTTP},
		{12, "/steady?page=2", "success", 6, api.ProtocolHTTP},
		{13, "/gone", "error", 15, api.ProtocolHTTP},
		{16, "/latency", "success", 4, api.ProtocolHTTP},
		{20, "/steady?page=3", "success", 7, api.ProtocolHTTP},
		{20, "/errors", "error", 50, api.ProtocolHTTP},
		{21, "/latency?secret=123", "success", 500, api.ProtocolHTTP},
		{22, "/steady?page=4", "success", 8, api.ProtocolHTTP},
		{28, "/steady?page=5", "success", 8, api.ProtocolHTTP},
		{28, "/steady?page=6", "success", 10, api.ProtocolHTTP},
		{28, "/ignored", "error", 999, api.ProtocolRedis},
		{30, "/boundary", "error", 999, api.ProtocolHTTP},
	} {
		e := mkEntry(time.Unix(sample.ts, 0), sample.protocol, sample.status, sample.elapsed,
			api.Endpoint{}, api.Endpoint{Namespace: "shop", Workload: "db"})
		e.Request.Method, e.Request.Path = "GET", sample.path
		s.store.add(e)
	}
	for _, tc := range []struct {
		name, baselineSince, baselineUntil, currentSince, currentUntil, extra string
		bCoverage, cCoverage, key, novelty                                    string
		groups                                                                int
		b, c, delta                                                           diffMetrics
	}{
		{"default before limit", "10", "20", "20", "30", "", "full", "full", "/errors", "appeared", 4,
			diffMetrics{}, diffMetrics{1, 1, 1, 50, 50}, diffMetrics{1, 1, 1, 50, 50}},
		{"p95 rank and route grouping", "10", "20", "20", "30", "&rank=p95Delta", "full", "full", "/latency", "both", 4,
			diffMetrics{1, 0, 0, 4, 4}, diffMetrics{1, 0, 0, 500, 500}, diffMetrics{0, 0, 0, 496, 496}},
		{"volume and min count", "10", "20", "20", "30", "&rank=volumeDelta&minCount=3", "full", "full", "/steady", "both", 1,
			diffMetrics{2, 0, 0, 5, 6}, diffMetrics{4, 0, 0, 8, 10}, diffMetrics{2, 0, 0, 3, 4}},
		{"partial baseline", "5", "20", "20", "30", "", "partial", "full", "/errors", "appeared", 4,
			diffMetrics{}, diffMetrics{1, 1, 1, 50, 50}, diffMetrics{1, 1, 1, 50, 50}},
		{"missing baseline", "5", "10", "20", "30", "", "none", "full", "/errors", "unknown", 3,
			diffMetrics{}, diffMetrics{1, 1, 1, 50, 50}, diffMetrics{1, 1, 1, 50, 50}},
		{"missing current", "19", "20", "31", "40", "", "full", "none", "", "", 0,
			diffMetrics{}, diffMetrics{}, diffMetrics{}},
		{"covered but filtered out", "10", "20", "20", "30", "&filter=request.path%20%3D%3D%20%22%2Fgone%22", "full", "full", "/gone", "disappeared", 1,
			diffMetrics{1, 1, 1, 15, 15}, diffMetrics{}, diffMetrics{-1, -1, -1, -15, -15}},
		{"partial current end", "10", "20", "20", "31", "", "full", "partial", "/boundary", "appeared", 5,
			diffMetrics{}, diffMetrics{1, 1, 1, 999, 999}, diffMetrics{1, 1, 1, 999, 999}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := fmt.Sprintf("/api/traffic/diff?groupBy=http_route&limit=1&baselineSince=%s&baselineUntil=%s&currentSince=%s&currentUntil=%s%s",
				tc.baselineSince, tc.baselineUntil, tc.currentSince, tc.currentUntil, tc.extra)
			rec := httptest.NewRecorder()
			s.handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
			var got diffResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &got); rec.Code != http.StatusOK || err != nil {
				t.Fatalf("status = %d, decode = %v: %s", rec.Code, err, rec.Body)
			}
			if got.TotalGroups != tc.groups || got.Truncated != (tc.groups > 1) ||
				got.Coverage != (diffCoverage{tc.bCoverage, tc.cCoverage}) || len(got.Groups) != min(1, tc.groups) {
				t.Fatalf("response: %+v", got)
			}
			if tc.key != "" {
				want := diffGroup{Key: "shop/db GET " + tc.key, Baseline: tc.b, Current: tc.c, Delta: tc.delta, Novelty: tc.novelty}
				if got.Groups[0] != want {
					t.Fatalf("group = %+v, want %+v", got.Groups[0], want)
				}
			}
		})
	}
}

func TestHandleTrafficDiffLookback(t *testing.T) {
	s := New(discardLogger(), Options{})
	now := time.Now()
	s.store.add(mkEntry(now.Add(-15*time.Minute), api.ProtocolHTTP, "success", 2, api.Endpoint{},
		api.Endpoint{Workload: "db"}))
	s.store.add(mkEntry(now.Add(-5*time.Minute), api.ProtocolHTTP, "error", 5, api.Endpoint{},
		api.Endpoint{Workload: "db"}))
	rec := httptest.NewRecorder()
	s.handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/traffic/diff?lookback=10m", nil))
	var got diffResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &got); rec.Code != http.StatusOK || err != nil {
		t.Fatalf("status = %d, decode = %v: %s", rec.Code, err, rec.Body)
	}
	b, c := got.Windows.Baseline, got.Windows.Current
	if b.Until.Sub(b.Since) != 10*time.Minute || c.Until.Sub(c.Since) != 10*time.Minute ||
		!b.Until.Equal(c.Since) || c.Until.Before(now) || got.Coverage != (diffCoverage{"partial", "partial"}) ||
		len(got.Groups) != 1 || got.Groups[0].Delta.ErrorRate != 1 {
		t.Fatalf("response: %+v", got)
	}
	for _, query := range []string{
		"lookback=0s", "lookback=-10m", "lookback=10m&baselineSince=10", "baselineSince=10",
		"baselineSince=10&baselineUntil=5&currentSince=20&currentUntil=30",
		"lookback=1m&rank=invalid", "lookback=1m&minCount=0", "lookback=1m&limit=0",
	} {
		t.Run(query, func(t *testing.T) {
			rec := httptest.NewRecorder()
			s.handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/traffic/diff?"+query, nil))
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400: %s", rec.Code, rec.Body)
			}
		})
	}
}

func TestHandleTrafficDiffNsAliasParity(t *testing.T) {
	s := New(discardLogger(), Options{})
	shop := api.Endpoint{IP: "10.0.0.1", Namespace: "shop", Workload: "web"}
	billing := api.Endpoint{IP: "10.0.0.2", Namespace: "billing", Workload: "api"}
	anon := api.Endpoint{IP: "10.0.0.3"} // no namespace
	for _, sample := range []struct {
		ts       int64
		status   string
		src, dst api.Endpoint
	}{
		{12, "success", shop, billing}, // cross-namespace: both groups
		{14, "success", shop, shop},    // self-call: one group
		{16, "error", anon, billing},   // missing source namespace
		{22, "error", shop, billing},
		{24, "success", shop, shop},
		{26, "success", anon, billing},
	} {
		s.store.add(mkEntry(time.Unix(sample.ts, 0), api.ProtocolHTTP, sample.status, 5, sample.src, sample.dst))
	}

	fetch := func(groupBy string) diffResponse {
		t.Helper()
		rec := httptest.NewRecorder()
		s.handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet,
			"/api/traffic/diff?groupBy="+groupBy+"&limit=10&baselineSince=10&baselineUntil=20&currentSince=20&currentUntil=30", nil))
		var got diffResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &got); rec.Code != http.StatusOK || err != nil {
			t.Fatalf("groupBy=%s: status = %d, decode = %v: %s", groupBy, rec.Code, err, rec.Body.String())
		}
		return got
	}
	byKey := func(groups []diffGroup) map[string]diffGroup {
		m := map[string]diffGroup{}
		for _, g := range groups {
			m[g.Key] = g
		}
		return m
	}

	canonical := fetch("namespace")
	canonicalByKey := byKey(canonical.Groups)
	// The cross-namespace entries must contribute to BOTH namespaces in each
	// window; the namespace-less source only to its destination.
	for _, key := range []string{"shop", "billing"} {
		g, ok := canonicalByKey[key]
		if !ok || g.Baseline.Count != 2 || g.Current.Count != 2 {
			t.Fatalf("namespace diff groups = %+v, want %s with baseline/current count 2/2", canonical.Groups, key)
		}
	}

	// The ns alias must produce the identical diff.
	for _, alias := range []string{"ns", "NS"} {
		got := fetch(alias)
		if got.TotalGroups != canonical.TotalGroups {
			t.Errorf("groupBy=%s: totalGroups = %d, want %d", alias, got.TotalGroups, canonical.TotalGroups)
		}
		if !reflect.DeepEqual(byKey(got.Groups), canonicalByKey) {
			t.Errorf("groupBy=%s: groups = %+v, want %+v", alias, got.Groups, canonical.Groups)
		}
	}
}

func TestHTTPRouteUsesDestinationNameWhenWorkloadIsMissing(t *testing.T) {
	e := api.Entry{Protocol: api.ProtocolHTTP, Destination: api.Endpoint{Namespace: "shop", Name: "demo"}}
	e.Request.Method, e.Request.Path = "GET", "/cart?user=42"
	if keys := groupKeys(&e, "http_route"); len(keys) != 1 || keys[0] != "shop/demo GET /cart" {
		t.Fatalf("group keys: %v", keys)
	}
}

func TestHTTPRouteFilterMatchesGroupedTraffic(t *testing.T) {
	s := New(discardLogger(), Options{})
	for _, sample := range []struct {
		method, path, namespace string
		protocol                api.Protocol
	}{
		{"GET", "/Cart?user=42", "shop", api.ProtocolHTTP},
		{"GET", "/Cart", "shop", api.ProtocolHTTP},
		{"GET", "/cart", "shop", api.ProtocolHTTP},
		{"GET", "/Cart/items", "shop", api.ProtocolHTTP},
		{"POST", "/Cart", "shop", api.ProtocolHTTP},
		{"GET", "/Cart", "other", api.ProtocolHTTP},
		{"GET", "/Cart", "shop", api.ProtocolRedis},
	} {
		e := mkEntry(time.Unix(20, 0), sample.protocol, "success", 1, api.Endpoint{},
			api.Endpoint{Namespace: sample.namespace, Name: "demo"})
		e.Request.Method, e.Request.Path = sample.method, sample.path
		s.store.add(e)
	}

	q := url.Values{"filter": {`http_route == "shop/demo GET /Cart"`}, "since": {"20"}, "until": {"21"}}
	rec := httptest.NewRecorder()
	s.handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/entries?"+q.Encode(), nil))
	var got []api.Entry
	if err := json.Unmarshal(rec.Body.Bytes(), &got); rec.Code != http.StatusOK || err != nil ||
		len(got) != 2 || got[0].Request.Path != "/Cart" || got[1].Request.Path != "/Cart?user=42" {
		t.Fatalf("status = %d, decode = %v: %s", rec.Code, err, rec.Body)
	}
}
