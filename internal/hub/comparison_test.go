package hub

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/pablocolson/k8shark/pkg/api"
)

func routeEntry(id string, ts time.Time, src, dst api.Endpoint, method, host, path string, code int) *api.Entry {
	status := "success"
	if code >= 500 {
		status = "error"
	} else if code >= 400 {
		status = "warning"
	}
	return &api.Entry{ID: id, Protocol: api.ProtocolHTTP, Timestamp: ts, Source: src, Destination: dst, Status: status,
		StatusCode: code, ElapsedMs: int64(code / 10),
		Request:  api.Payload{Method: method, Host: host, Path: path, Headers: map[string]string{"Accept": "*/*"}},
		Response: api.Payload{StatusCode: code, Summary: "HTTP " + http.StatusText(code)}}
}

func TestEntryComparison(t *testing.T) {
	now := time.Now()
	web := api.Endpoint{IP: "10.0.0.1", Namespace: "shop", Workload: "web"}
	cron := api.Endpoint{IP: "10.0.0.5", Namespace: "shop", Workload: "cron"}
	pay := api.Endpoint{IP: "10.0.0.2", Port: 8080, Namespace: "shop", Workload: "payment"}
	s := New(discardLogger(), Options{})
	fail := routeEntry("fail", now, web, pay, "POST", "payment", "/charge?id=1", 503)
	fail.Request.Headers["X-Retry"] = "1"
	for _, e := range []*api.Entry{
		routeEntry("ok-far", now.Add(-5*time.Minute), web, pay, "POST", "payment", "/charge?id=2", 200),
		routeEntry("ok-cron", now.Add(-10*time.Second), cron, pay, "POST", "payment", "/charge?id=3", 201),
		routeEntry("ok-web", now.Add(-time.Minute), web, pay, "POST", "payment", "/charge", 200),
		routeEntry("other-method", now.Add(-time.Second), web, pay, "GET", "payment", "/charge", 200),
		routeEntry("other-host", now.Add(-time.Second), web, pay, "POST", "payment.example", "/charge", 200),
		routeEntry("other-fail", now.Add(-2*time.Second), web, pay, "POST", "payment", "/charge", 500),
		fail,
		routeEntry("lonely", now, web, pay, "DELETE", "payment", "/charge/9", 500),
		routeEntry("all-fail-1", now, web, pay, "PUT", "payment", "/x", 500),
		routeEntry("all-fail-2", now, web, pay, "PUT", "payment", "/x", 502),
		{ID: "dns", Protocol: api.ProtocolDNS, Timestamp: now},
	} {
		s.store.add(e)
	}
	ts := httptest.NewServer(s.handler())
	defer ts.Close()

	for _, tc := range []struct {
		name, path  string
		wantStatus  int
		wantSuccess string
		wantReason  bool
		check       func(t *testing.T, r comparisonResponse)
	}{
		{name: "nearest success any caller", path: "/api/entry/fail/comparison", wantStatus: 200, wantSuccess: "ok-cron",
			check: func(t *testing.T, r comparisonResponse) {
				if r.TimeDeltaMs == nil || *r.TimeDeltaMs != -10000 {
					t.Errorf("timeDeltaMs = %v", r.TimeDeltaMs)
				}
				d := r.Differences
				if d == nil || len(d.Caller) != 2 || d.Query[0] != "id=1" || d.Query[1] != "id=3" ||
					d.StatusCode[0] != 503 || d.StatusCode[1] != 201 || len(d.RequestHeadersOnlyInFailure) != 1 ||
					d.RequestHeadersOnlyInFailure[0] != "x-retry" {
					t.Errorf("differences = %+v", d)
				}
				if r.Coverage.SameRoute != 4 || r.Coverage.SameRouteSuccesses != 3 || r.Coverage.SameRouteFailures != 1 {
					t.Errorf("coverage = %+v", r.Coverage)
				}
			}},
		{name: "same caller", path: "/api/entry/fail/comparison?sameCaller=true", wantStatus: 200, wantSuccess: "ok-web",
			check: func(t *testing.T, r comparisonResponse) {
				if r.Differences.Caller != nil || r.MatchedOn[len(r.MatchedOn)-1] != "src" {
					t.Errorf("same-caller result = %+v", r)
				}
			}},
		{name: "window", path: "/api/entry/fail/comparison?since=" + now.Add(-6*time.Minute).UTC().Format(time.RFC3339) +
			"&until=" + now.Add(-4*time.Minute).UTC().Format(time.RFC3339), wantStatus: 200, wantSuccess: "ok-far"},
		{name: "no other call", path: "/api/entry/lonely/comparison", wantStatus: 200, wantReason: true},
		{name: "all failed", path: "/api/entry/all-fail-1/comparison", wantStatus: 200, wantReason: true,
			check: func(t *testing.T, r comparisonResponse) {
				if r.Coverage.SameRouteFailures != 1 {
					t.Errorf("coverage = %+v", r.Coverage)
				}
			}},
		{name: "not http", path: "/api/entry/dns/comparison", wantStatus: 400},
		{name: "expired", path: "/api/entry/gone/comparison", wantStatus: 404},
		{name: "bad sameCaller", path: "/api/entry/fail/comparison?sameCaller=maybe", wantStatus: 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, err := http.Get(ts.URL + tc.path)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			if res.StatusCode != tc.wantStatus {
				t.Fatalf("status = %d, want %d", res.StatusCode, tc.wantStatus)
			}
			if res.StatusCode != 200 {
				return
			}
			var r comparisonResponse
			if err := json.NewDecoder(res.Body).Decode(&r); err != nil {
				t.Fatal(err)
			}
			switch {
			case tc.wantSuccess != "" && (r.Success == nil || r.Success.ID != tc.wantSuccess):
				t.Fatalf("success = %+v, want %s", r.Success, tc.wantSuccess)
			case tc.wantReason && (r.Success != nil || r.Reason == ""):
				t.Fatalf("want null success with reason, got %+v", r)
			}
			if tc.check != nil {
				tc.check(t, r)
			}
		})
	}

	// The plain entry route still serves the entry itself.
	res, err := http.Get(ts.URL + "/api/entry/fail")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 200 {
		t.Errorf("/api/entry/fail = %d", res.StatusCode)
	}
}

// Two calls from the same workload on different ephemeral ports are the same
// caller, and open window bounds are omitted rather than zero times.
func TestCompareHTTPIgnoresCallerPort(t *testing.T) {
	now := time.Now()
	a := api.Endpoint{IP: "10.0.0.1", Port: 45953, Namespace: "shop", Workload: "web"}
	b := a
	b.Port = 31137
	dst := api.Endpoint{IP: "10.0.0.2", Port: 8080, Namespace: "shop", Workload: "api"}
	fail := routeEntry("f", now, a, dst, "GET", "api", "/x", 500)
	ok := routeEntry("s", now.Add(-time.Second), b, dst, "GET", "api", "/x", 200)
	res := compareHTTP([]*api.Entry{ok, fail}, fail, queryWindow{}, true)
	if res.Success == nil || res.Differences.Caller != nil {
		t.Fatalf("same-workload caller treated as different: %+v", res)
	}
	if body, _ := json.Marshal(res.Coverage.Window); string(body) != "{}" {
		t.Errorf("open window = %s, want {}", body)
	}
}

func TestCompareHTTPCountsConfirmedOutcomes(t *testing.T) {
	now := time.Now()
	makeCall := func(id string, code int) *api.Entry {
		return routeEntry(id, now, api.Endpoint{}, api.Endpoint{}, "GET", "api", "/x", code)
	}
	failure := makeCall("failure", 500)
	unanswered := makeCall("unanswered", 0)
	unanswered.Pairing = api.PairingUnpairedRequest
	result := compareHTTP([]*api.Entry{failure, unanswered}, failure, queryWindow{}, false)
	if c := result.Coverage; result.Success != nil || c.SameRoute != 1 || c.SameRouteSuccesses != 0 ||
		c.SameRouteFailures != 0 || c.SameRouteInconclusive != 1 ||
		!strings.Contains(result.Reason, "0 other failures, 1 inconclusive") {
		t.Fatalf("comparison with unanswered request = %+v", result)
	}

	open := makeCall("open", 200)
	open.Response.HTTP = &api.HTTPDetail{BodyState: api.HTTPBodyOpen}
	unknown := makeCall("unknown", 200)
	unknown.HTTP2 = &api.HTTP2Detail{Outcome: "unknown"}
	reset := makeCall("reset", 503)
	reset.HTTP2 = &api.HTTP2Detail{Outcome: "reset"}
	incomplete := makeCall("incomplete", 503)
	incomplete.HTTP2 = &api.HTTP2Detail{Outcome: "incomplete"}
	grpc := makeCall("grpc-error", 200)
	grpc.Status = "error"
	grpc.HTTP2 = &api.HTTP2Detail{Outcome: "complete", GRPC: &api.GRPCDetail{Status: new(13)}}
	warning := makeCall("client-error", 404)
	success := makeCall("success", 200)
	success.Timestamp = now.Add(-time.Second)
	success.LatencyUnknown = true
	result = compareHTTP([]*api.Entry{failure, unanswered, open, unknown, reset, incomplete, grpc, warning, success},
		failure, queryWindow{}, false)
	if result.Success == nil || result.Success.ID != success.ID {
		t.Fatalf("success = %+v, want the confirmed untimed success", result.Success)
	}
	if c := result.Coverage; c.SameRoute != 8 || c.SameRouteSuccesses != 1 ||
		c.SameRouteFailures != 2 || c.SameRouteInconclusive != 5 {
		t.Errorf("coverage = %+v", c)
	}
}
