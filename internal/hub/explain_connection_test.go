package hub

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/pablocolson/k8shark/pkg/api"
)

func TestExplainConnection(t *testing.T) {
	now := time.Now().Add(-time.Minute).Truncate(time.Second)
	src := api.Endpoint{Namespace: "shop", Name: "frontend", IP: "10.0.0.1", Port: 42000}
	dst := api.Endpoint{IP: "10.0.0.2", Port: 443}
	dns := func(name, qtype, outcome string, at time.Time) *api.Entry {
		return &api.Entry{
			ID: name, Protocol: api.ProtocolDNS, Timestamp: at, Node: "node-a", Source: src,
			Destination: api.Endpoint{IP: "10.0.0.53", Port: 53}, ElapsedMs: 10,
			Request:  api.Payload{DNS: &api.DNSDetail{Transport: "udp", Questions: []api.DNSQuestion{{Name: name, Type: qtype, Class: "IN"}}}},
			Response: api.Payload{DNS: &api.DNSDetail{Outcome: outcome}},
		}
	}
	deny := &api.Entry{ID: "deny", Protocol: api.ProtocolCilium, Timestamp: now, Source: src, Destination: dst,
		Policy: &api.PolicyVerdict{Verdict: "DROPPED", Direction: "egress", DropReason: "POLICY_DENIED"}}
	drop := *deny
	drop.ID = "drop"
	drop.Policy = &api.PolicyVerdict{Verdict: "DROPPED", Direction: "egress", DropReason: "CT_TRUNCATED_OR_INVALID_HEADER"}
	reverse := *deny
	reverse.ID, reverse.Source, reverse.Destination = "reverse", dst, src
	wrongPort := *deny
	wrongPort.ID, wrongPort.Destination.Port = "wrong-port", 80
	old := *deny
	old.ID, old.Timestamp = "old", now.Add(-time.Hour)
	syn := &api.Entry{ID: "syn", Protocol: api.ProtocolTCP, Timestamp: now, Source: src, Destination: dst, Node: "node-a",
		L4: &api.L4Info{ClientTCPFlags: "SYN"}, Request: api.Payload{Body: "payload fixture must stay private"}}

	for _, tc := range []struct {
		name, destination, cause, observed, current, missing string
		entries                                              []*api.Entry
	}{
		{"policy deny", "ip:10.0.0.2:443", "Cilium denied", "policy_denied", "", "", []*api.Entry{deny}},
		{"drop, reverse, wrong port and out-of-window deny", "ip:10.0.0.2:443", "Unknown", "cilium", "", "", []*api.Entry{&drop, &reverse, &wrongPort, &old}},
		{"no ready backend", "service:shop/catalog", "Unknown", "", "no_ready_backend", "", nil},
		{"DNS suffix retry", "dns:example.test", "Unknown", "dns,dns_suffix_retry", "", "",
			[]*api.Entry{dns("example.test.shop.svc.cluster.local", "A", "nxdomain", now), dns("example.test", "A", "answer", now.Add(time.Second))}},
		{"intervening DNS question", "dns:example.test", "Unknown", "dns", "", "",
			[]*api.Entry{dns("example.test.shop.svc.cluster.local", "A", "nxdomain", now), dns("unrelated.test", "AAAA", "answer", now.Add(500*time.Millisecond)), dns("example.test", "A", "answer", now.Add(time.Second))}},
		{"SYN only", "ip:10.0.0.2:443", "Unknown", "tcp", "", "node-a", []*api.Entry{syn}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			log := slog.New(slog.NewTextHandler(io.Discard, nil))
			// A loopback fixture supplies the current inventory, including the
			// source's current node. It has no credentials or cluster access.
			kube := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/api/v1/namespaces/shop/pods/frontend":
					fmt.Fprint(w, `{"spec":{"nodeName":"node-a"}}`)
				case "/api/v1/namespaces/shop/services/catalog":
					fmt.Fprint(w, `{"spec":{"type":"ClusterIP"}}`)
				case "/apis/discovery.k8s.io/v1/namespaces/shop/endpointslices":
					if got := r.URL.Query().Get("labelSelector"); got != "kubernetes.io/service-name=catalog" {
						t.Errorf("selector = %q", got)
					}
					fmt.Fprint(w, `{"items":[{"endpoints":[{"addresses":["10.0.0.4"],"conditions":{"ready":false}}]}]}`)
				default:
					http.NotFound(w, r)
				}
			}))
			defer kube.Close()
			s := New(log, Options{APIToken: "read-fixture", WorkerToken: "worker-fixture", AdminToken: "admin-fixture"})
			s.resolver = &resolver{api: kube.URL, client: kube.Client()}
			for _, e := range tc.entries {
				s.store.add(e)
			}
			query := url.Values{
				"source": {"shop/frontend"}, "destination": {tc.destination},
				"since": {now.Add(-time.Second).Format(time.RFC3339)}, "until": {now.Add(3 * time.Second).Format(time.RFC3339)},
			}
			req := httptest.NewRequest(http.MethodGet, "/api/explain-connection?"+query.Encode(), nil)
			rec := httptest.NewRecorder()
			handler := s.handler()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("anonymous status %d", rec.Code)
			}
			req.Header.Set("Authorization", "Bearer read-fixture")
			rec = httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			var got connectionExplanation
			if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &got) != nil {
				t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
			}
			if !strings.HasPrefix(got.Cause, tc.cause) || strings.Contains(rec.Body.String(), "payload fixture") {
				t.Fatalf("unexpected result %+v", got)
			}
			if tc.current != "" && (got.Current == nil || got.Current.Status != tc.current || got.Current.CheckedAt.IsZero()) {
				t.Fatalf("current = %+v", got.Current)
			}
			var kinds []string
			for _, item := range got.Observed {
				kinds = append(kinds, item.Kind)
			}
			if strings.Join(kinds, ",") != tc.observed || !strings.Contains(strings.Join(got.Missing, " "), tc.missing) {
				t.Fatalf("observed kinds %v, missing %v", kinds, got.Missing)
			}
		})
	}
}
