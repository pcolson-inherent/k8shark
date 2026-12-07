package hub

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/pablocolson/k8shark/pkg/api"
)

// TestAcceptanceErrorExplanationSeparateEvidence covers the two error
// explanation scenarios whose evidence the inline endpoint does not carry
// (docs/error-explanation.md): current Service readiness and capture coverage.
// Entries reach the hub over a real /ws/worker connection; the separate
// explain-connection and coverage endpoints are read for the same incident,
// and the inline endpoint is checked for what it can and cannot say. The
// Kubernetes API is a loopback fixture with no credentials or cluster access.
// The worker-side half of this synthetic incident (HTTP 500 and proxy 502) is
// internal/worker/error_explanation_acceptance_test.go.
func TestAcceptanceErrorExplanationSeparateEvidence(t *testing.T) {
	const trace = "4bf92f3577b34da6a3ce929d0e0e4736"
	at := time.Now().Add(-30 * time.Second).Truncate(time.Millisecond)
	frontend := api.Endpoint{Namespace: "shop", Name: "frontend", IP: "192.0.2.10", Port: 41000}
	catalog := api.Endpoint{Namespace: "shop", Name: "catalog", IP: "192.0.2.60", Port: 8080}
	inventory := api.Endpoint{IP: "192.0.2.70", Port: 8080}

	kube := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/namespaces/shop/pods/frontend":
			fmt.Fprint(w, `{"spec":{"nodeName":"node-b"}}`)
		case "/api/v1/namespaces/shop/services/catalog":
			fmt.Fprint(w, `{"metadata":{"uid":"svc-catalog"},"spec":{"type":"ClusterIP"}}`)
		case "/apis/discovery.k8s.io/v1/namespaces/shop/endpointslices":
			// Zero eligible backends: one not ready, one ready but terminating,
			// and a ready endpoint on a slice that is being deleted.
			fmt.Fprint(w, `{"items":[
				{"metadata":{"ownerReferences":[{"kind":"Service","uid":"svc-catalog"}]},"endpoints":[
					{"addresses":["192.0.2.61"],"conditions":{"ready":false}},
					{"addresses":["192.0.2.62"],"conditions":{"ready":true,"terminating":true}}]},
				{"metadata":{"deletionTimestamp":"2026-01-01T00:00:00Z","ownerReferences":[{"kind":"Service","uid":"svc-catalog"}]},
					"endpoints":[{"addresses":["192.0.2.63"],"conditions":{"ready":true}}]}]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer kube.Close()
	s := New(discardLogger(), Options{APIToken: "read-fixture", WorkerToken: "worker-fixture"})
	s.resolver = &resolver{api: kube.URL, client: kube.Client()}
	ts := httptest.NewServer(s.handler())
	defer ts.Close()
	client := ts.Client()
	client.Timeout = 5 * time.Second
	get := func(t *testing.T, path string, out any) (int, string) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, ts.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer read-fixture")
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		raw, err := io.ReadAll(res.Body)
		if err != nil {
			t.Fatal(err)
		}
		if out != nil && res.StatusCode == http.StatusOK {
			if err := json.Unmarshal(raw, out); err != nil {
				t.Fatalf("decode %s: %v", path, err)
			}
		}
		return res.StatusCode, string(raw)
	}

	// node-b reports live AF_PACKET capture, then ring drops, then disconnects.
	worker := dialWS(t, wsURL(ts.URL, "/ws/worker"), http.Header{"Authorization": {"Bearer worker-fixture"}})
	defer worker.Close()
	writeEnvelope(t, worker, api.Envelope{Type: api.MsgHello, Hello: &api.Hello{Node: "node-b"}})
	writeEnvelope(t, worker, api.Envelope{Type: api.MsgWorkerStats, WorkerStats: &api.WorkerStats{CaptureLive: true, RingPackets: 100}})
	unavailable := &api.Entry{ID: "catalog-503", Protocol: api.ProtocolHTTP, Timestamp: at, Node: "node-b",
		Source: frontend, Destination: catalog, TraceID: trace, Status: "error", StatusCode: 503,
		Request: api.Payload{Method: "GET", Path: "/catalog"}, Response: api.Payload{StatusCode: 503}}
	failed := &api.Entry{ID: "inventory-unanswered", Protocol: api.ProtocolHTTP, Timestamp: at.Add(time.Second), Node: "node-b",
		Source: frontend, Destination: inventory, TraceID: trace, Status: "warning",
		Pairing: api.PairingUnpairedRequest, PairingReason: "pending request expired",
		Request: api.Payload{Method: "GET", Path: "/inventory"}}
	writeEnvelope(t, worker, api.Envelope{Type: api.MsgEntryBatch, Entries: []*api.Entry{unavailable, failed}})
	writeEnvelope(t, worker, api.Envelope{Type: api.MsgWorkerStats, WorkerStats: &api.WorkerStats{CaptureLive: true, RingPackets: 220, RingDrops: 7}})
	waitFor(t, func() bool { return s.store.size() == 2 }, "incident entries from node-b")
	_ = worker.Close()
	waitFor(t, func() bool {
		rows := s.workerSnapshot()
		return len(rows) == 1 && !rows[0].Connected
	}, "node-b disconnect")

	explainConn := func(t *testing.T, destination string) (connectionExplanation, time.Time) {
		t.Helper()
		asked := time.Now()
		q := url.Values{"source": {"shop/frontend"}, "destination": {destination},
			"since": {at.Add(-time.Second).Format(time.RFC3339Nano)}, "until": {"now"}}
		var got connectionExplanation
		if code, raw := get(t, "/api/explain-connection?"+q.Encode(), &got); code != http.StatusOK || strings.Contains(raw, "/catalog") || strings.Contains(raw, "/inventory") {
			t.Fatalf("explain-connection %d: %s", code, raw)
		}
		return got, asked
	}
	missingHas := func(t *testing.T, res connectionExplanation, want string) {
		t.Helper()
		if !strings.Contains(strings.Join(res.Missing, "\n"), want) {
			t.Fatalf("missing %q in %q", want, res.Missing)
		}
	}
	noCause := func(t *testing.T, res connectionExplanation) {
		t.Helper()
		if res.Cause != "Unknown" {
			t.Fatalf("a network cause was inferred: %q", res.Cause)
		}
	}

	t.Run("http 503 with current readiness and unknown history", func(t *testing.T) {
		var inline map[string]any
		code, raw := get(t, "/api/entry/catalog-503/explanation", &inline)
		if code != http.StatusOK || inline["statusCode"] != float64(503) || inline["backendReset"] != nil {
			t.Fatalf("inline %d: %s", code, raw)
		}
		res, asked := explainConn(t, "service:shop/catalog")
		noCause(t, res)
		if res.Current == nil || res.Current.Status != "no_ready_backend" || res.Current.CheckedAt.Before(asked) ||
			!strings.Contains(res.Current.Detail, "Historical backend readiness is unknown") {
			t.Fatalf("current readiness %+v, want a snapshot taken at query time", res.Current)
		}
		if len(res.Observed) != 1 || res.Observed[0].Kind != "traffic" || !res.Observed[0].At.Equal(at) ||
			!strings.Contains(res.Observed[0].Detail, "503") || !strings.HasPrefix(res.Observed[0].Match, "candidate") {
			t.Fatalf("observed %+v", res.Observed)
		}
	})

	t.Run("failed request with incomplete telemetry", func(t *testing.T) {
		code, raw := get(t, "/api/entry/inventory-unanswered/explanation", nil)
		if code != http.StatusBadRequest {
			t.Fatalf("inline explanation for a request without an observed response: %d %s", code, raw)
		}

		res, _ := explainConn(t, "ip:"+inventory.IP+":8080")
		noCause(t, res)
		if len(res.Observed) != 1 || res.Observed[0].Node != "node-b" || !strings.Contains(res.Observed[0].Detail, api.PairingUnpairedRequest) {
			t.Fatalf("observed %+v", res.Observed)
		}
		missingHas(t, res, "Worker evidence may be missing on node-b (capture node in retained evidence).")
		missingHas(t, res, "Hubble verdict coverage for the full window is unknown.")
		missingHas(t, res, "continuous worker capture are unknown")

		var cov coverageReport
		q := url.Values{"since": {at.Add(-time.Minute).Format(time.RFC3339Nano)}}
		if code, raw := get(t, coveragePath+"?"+q.Encode(), &cov); code != http.StatusOK || strings.Contains(raw, trace) {
			t.Fatalf("coverage %d: %s", code, raw)
		}
		series := map[string]coverageSeriesReport{}
		for _, r := range cov.Series {
			series[r.Source+"/"+r.Node] = r
		}
		hubble, node := series["hubble/"], series["worker/node-b"]
		// The missing signal is named exactly: no Hubble relay is configured.
		if len(cov.Series) != 2 || hubble.Latest.State != coverageDisabled {
			t.Fatalf("hubble coverage %+v", cov.Series)
		}
		var degraded *coveragePoint
		for i, p := range node.Samples {
			if p.Basis == coverageHeartbeat && p.State == coverageDegraded {
				degraded = &node.Samples[i]
			}
		}
		if node.Latest.State != coverageDisconnected || degraded == nil || degraded.Loss == nil ||
			degraded.Loss.RingDrops != 7 || degraded.EBPFTLS != coverageInactive || degraded.AFPacket != coverageActive {
			t.Fatalf("node-b coverage %+v", node)
		}
	})
}
