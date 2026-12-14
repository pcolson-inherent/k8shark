package hub

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pablocolson/k8shark/pkg/api"
)

// newTestResolver builds an enabled (non-nil client) resolver with a seeded IP
// map and an empty catch-up registry, for the catch-up tests below. byIP is an
// atomically-swapped snapshot, so it is published through setByIP rather than
// assigned in the literal.
func newTestResolver(byIP map[string]ref) *resolver {
	r := &resolver{
		log:    slog.Default(),
		client: &http.Client{}, // non-nil => enabled()
	}
	r.setByIP(byIP)
	return r
}

// enrich is ingest's two resolver steps, without a store.
func (r *resolver) enrich(e *api.Entry) {
	r.enrichEndpoints(e)
	if r.enabled() {
		r.trackPending(e)
	}
}

// learn publishes a new snapshot with one extra IP -> identity mapping, the way
// a refresh cycle would (the published map is never mutated in place).
func (r *resolver) learn(ip string, rf ref) {
	m := map[string]ref{ip: rf}
	if cur := r.byIP.Load(); cur != nil {
		for k, v := range *cur {
			if k != ip {
				m[k] = v
			}
		}
	}
	r.setByIP(m)
}

// TestResolverEnrich fills endpoint Name/Namespace from the IP map, skips
// unknown IPs, and never overwrites an already-set Name.
func TestResolverEnrich(t *testing.T) {
	r := newTestResolver(map[string]ref{
		"10.0.0.1": {name: "web-abc", namespace: "shop"},
		"10.0.0.2": {name: "pg-0", namespace: "db"},
	})

	e := &api.Entry{
		Source:      api.Endpoint{IP: "10.0.0.1", Port: 5000},
		Destination: api.Endpoint{IP: "10.0.0.2", Port: 5432},
	}
	r.enrich(e)
	if e.Source.Name != "web-abc" || e.Source.Namespace != "shop" {
		t.Errorf("source = %q/%q, want web-abc/shop", e.Source.Name, e.Source.Namespace)
	}
	if e.Destination.Name != "pg-0" || e.Destination.Namespace != "db" {
		t.Errorf("dest = %q/%q, want pg-0/db", e.Destination.Name, e.Destination.Namespace)
	}

	// Unknown IP stays bare; an already-named endpoint is left untouched.
	e2 := &api.Entry{
		Source:      api.Endpoint{IP: "10.9.9.9"},
		Destination: api.Endpoint{IP: "10.0.0.1", Name: "keep"},
	}
	r.enrich(e2)
	if e2.Source.Name != "" {
		t.Errorf("unknown source got name %q, want empty", e2.Source.Name)
	}
	if e2.Destination.Name != "keep" {
		t.Errorf("named dest overwritten to %q, want keep", e2.Destination.Name)
	}
}

// TestResolverDisabledNoop: an off-cluster resolver (nil client) enriches
// nothing, even with a populated map.
func TestResolverDisabledNoop(t *testing.T) {
	r := &resolver{}
	r.setByIP(map[string]ref{"10.0.0.1": {name: "x"}})
	e := &api.Entry{Source: api.Endpoint{IP: "10.0.0.1"}}
	r.enrich(e)
	if e.Source.Name != "" {
		t.Errorf("disabled resolver enriched %q, want no-op", e.Source.Name)
	}
}

// The workload label (stable across pod restarts) is filled alongside the pod
// name, including on endpoints whose Name was already set by the worker.
func TestResolverEnrichWorkload(t *testing.T) {
	r := newTestResolver(map[string]ref{
		"10.0.0.1": {name: "web-7d9f4b-x2x4v", namespace: "shop", workload: "web"},
	})
	e := &api.Entry{Source: api.Endpoint{IP: "10.0.0.1"}, Destination: api.Endpoint{IP: "10.0.0.1", Name: "keep"}}
	r.enrich(e)
	if e.Source.Workload != "web" {
		t.Errorf("source workload = %q, want web", e.Source.Workload)
	}
	// Name already set (worker-supplied) still gains the workload.
	if e.Destination.Name != "keep" || e.Destination.Workload != "web" {
		t.Errorf("dest = %q/%q, want keep/web", e.Destination.Name, e.Destination.Workload)
	}
}

// A failed refresh (e.g. broken RBAC returning 403) is counted via failures(),
// exposed as k8shark_hub_k8s_enrich_failures_total, without blanking the
// previously resolved map.
func TestResolverRefreshFailureCounted(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()

	r := &resolver{
		log:    slog.Default(),
		client: srv.Client(),
		api:    srv.URL,
		token:  "x",
	}
	r.setByIP(map[string]ref{"10.0.0.1": {name: "keep"}})
	r.refresh(context.Background())
	if got := r.failures(); got != 1 {
		t.Fatalf("failures() = %d, want 1", got)
	}
	if rf, _ := r.ipRef("10.0.0.1"); rf.name != "keep" {
		t.Error("a failed refresh must not blank the previous enrichment map")
	}
}

// TestResolverEnrichTracksOnlyUnresolved: enrich registers an entry for
// catch-up only while it still carries a bare endpoint IP; a fully resolved
// entry is not tracked.
func TestResolverEnrichTracksOnlyUnresolved(t *testing.T) {
	r := newTestResolver(map[string]ref{"10.0.0.1": {name: "web", namespace: "shop", workload: "web"}})

	// Both endpoints resolvable at ingest -> nothing to catch up.
	r.enrich(&api.Entry{ID: "a", Source: api.Endpoint{IP: "10.0.0.1"}, Destination: api.Endpoint{IP: "10.0.0.1"}})
	if len(r.pending) != 0 {
		t.Fatalf("resolved entry tracked: pending = %d, want 0", len(r.pending))
	}

	// Bare source IP the resolver doesn't know yet -> tracked for catch-up.
	r.enrich(&api.Entry{ID: "b", Source: api.Endpoint{IP: "10.9.9.9"}})
	if r.pending[0].id != "b" {
		t.Fatal("unresolved entry not tracked for catch-up")
	}
}

// TestResolverCatchUp is the core HUB-6 path: an entry ingested before its pod
// was known keeps a bare IP, then the next refresh's catch-up reports it once
// the resolver learns the mapping, without touching the shared entry.
func TestResolverCatchUp(t *testing.T) {
	r := newTestResolver(map[string]ref{
		"10.0.0.2": {name: "pg-0", namespace: "db", workload: "pg"},
	})
	var reported []string
	r.onResolved = func(id string, seq int64) { reported = append(reported, fmt.Sprintf("%s/%d", id, seq)) }

	// Ingested before the source pod (10.0.0.5) exists: dst resolves, src bare.
	e := &api.Entry{
		ID:          "e1",
		Seq:         7,
		Source:      api.Endpoint{IP: "10.0.0.5", Port: 5000},
		Destination: api.Endpoint{IP: "10.0.0.2", Port: 5432},
	}
	r.enrich(e)
	if e.Source.Name != "" || e.Destination.Name != "pg-0" {
		t.Fatalf("at ingest: src=%q dst=%q, want bare source and pg-0", e.Source.Name, e.Destination.Name)
	}
	if got := len(r.pending); got != 1 || r.pending[0].ips != [2]string{"10.0.0.5", ""} {
		t.Fatalf("pending = %+v, want one record awaiting the source IP", r.pending)
	}

	// The source pod appears; the next refresh's catch-up must report it.
	r.learn("10.0.0.5", ref{name: "cart-xyz", namespace: "shop", workload: "cart"})
	if n := r.retryPending(); n != 1 {
		t.Fatalf("retryPending resolved %d, want 1", n)
	}
	if r.lateResolved() != 1 || len(r.pending) != 0 {
		t.Fatalf("bookkeeping off: pending=%d lateResolved=%d", len(r.pending), r.lateResolved())
	}
	if len(reported) != 1 || reported[0] != "e1/7" {
		t.Fatalf("onResolved calls = %v, want [e1/7]", reported)
	}
	if e.Source.Name != "" {
		t.Errorf("catch-up mutated the shared entry in place (source=%q)", e.Source.Name)
	}
}

// An entry with two bare endpoints stays tracked until both are known.
func TestResolverCatchUpOneSideAtATime(t *testing.T) {
	r := newTestResolver(map[string]ref{})
	fired := 0
	r.onResolved = func(string, int64) { fired++ }
	r.enrich(&api.Entry{ID: "e1", Source: api.Endpoint{IP: "10.0.0.7"}, Destination: api.Endpoint{IP: "10.0.0.8"}})

	r.learn("10.0.0.7", ref{name: "a"})
	r.retryPending()
	if fired != 1 || len(r.pending) != 1 || r.pending[0].ips != [2]string{"", "10.0.0.8"} {
		t.Fatalf("after first side: fired=%d pending=%+v", fired, r.pending)
	}
	r.learn("10.0.0.8", ref{name: "b"})
	r.retryPending()
	if fired != 2 || len(r.pending) != 0 {
		t.Fatalf("after second side: fired=%d pending=%+v", fired, r.pending)
	}
}

// An entry whose IP never becomes known (an external address) is dropped after
// maxPendingAge and never reported as resolved.
func TestResolverCatchUpAgesOut(t *testing.T) {
	r := newTestResolver(map[string]ref{}) // nothing ever resolves
	now := time.Unix(1000, 0)
	r.now = func() time.Time { return now }
	fired := 0
	r.onResolved = func(string, int64) { fired++ }

	r.enrich(&api.Entry{ID: "ext", Source: api.Endpoint{IP: "8.8.8.8"}})
	now = now.Add(maxPendingAge - time.Second)
	r.retryPending()
	if len(r.pending) != 1 {
		t.Fatal("dropped before maxPendingAge")
	}
	now = now.Add(time.Second)
	r.retryPending()
	if len(r.pending) != 0 {
		t.Fatalf("pending = %d, want 0 after maxPendingAge", len(r.pending))
	}
	if fired != 0 || r.lateResolved() != 0 {
		t.Errorf("unresolvable IP reported resolved (fired=%d, lateResolved=%d)", fired, r.lateResolved())
	}
}

// Records of entries that left the ring are dropped, resolvable or not.
func TestResolverCatchUpDropsEvicted(t *testing.T) {
	r := newTestResolver(map[string]ref{})
	r.retained = func(id string, _ int64) bool { return id == "live" }
	var reported []string
	r.onResolved = func(id string, _ int64) { reported = append(reported, id) }
	r.enrich(&api.Entry{ID: "gone", Source: api.Endpoint{IP: "10.0.0.7"}})
	r.enrich(&api.Entry{ID: "live", Source: api.Endpoint{IP: "10.0.0.8"}})
	r.retryPending()
	if len(r.pending) != 1 || r.pending[0].id != "live" {
		t.Fatalf("pending = %+v, want only the retained entry", r.pending)
	}
	r.learn("10.0.0.7", ref{name: "a"})
	r.retryPending()
	if len(reported) != 0 {
		t.Fatalf("reported evicted entries: %v", reported)
	}
}

// The registry is bounded: past maxPendingResolve the oldest record makes way,
// since its entry is the first one the ring will evict.
func TestResolverPendingCap(t *testing.T) {
	r := &resolver{}
	for i := 0; i <= maxPendingResolve; i++ {
		r.trackPending(&api.Entry{ID: fmt.Sprintf("e%d", i), Source: api.Endpoint{IP: "10.1.2.3"}})
	}
	if len(r.pending) != maxPendingResolve {
		t.Fatalf("pending = %d, want %d", len(r.pending), maxPendingResolve)
	}
	if first, last := r.pending[0].id, r.pending[len(r.pending)-1].id; first != "e1" || last != fmt.Sprintf("e%d", maxPendingResolve) {
		t.Errorf("kept %s..%s, want the newest records", first, last)
	}
}

// trackPending must not touch the catch-up registry at all for an entry that
// resolved at ingest — that is the common case, and taking the registry's
// exclusive lock for it serialised every worker-connection goroutine against
// every other.
func TestTrackPendingSkipsRegistryForResolvedEntries(t *testing.T) {
	r := &resolver{}
	r.pmu.Lock() // a resolved entry must return without needing the lock
	r.trackPending(&api.Entry{ID: "resolved", Source: api.Endpoint{IP: "10.0.0.1", Name: "web", Namespace: "shop", Workload: "web"}})
	r.trackPending(&api.Entry{ID: "no-ips"})
	r.pmu.Unlock()
	if len(r.pending) != 0 {
		t.Errorf("a fully-resolved entry entered the catch-up registry (%d entries)", len(r.pending))
	}
	r.trackPending(&api.Entry{ID: "bare", Source: api.Endpoint{IP: "10.9.9.9"}})
	if len(r.pending) != 1 {
		t.Error("unresolved entry not tracked for catch-up")
	}
}

// enrich runs concurrently on every worker connection's read goroutine while
// the refresh goroutine republishes byIP. The snapshot is swapped atomically
// and never mutated in place, so this must be race-free (run under -race) and
// a reader holding the previous snapshot must keep seeing consistent data.
func TestResolverEnrichConcurrentWithRefresh(t *testing.T) {
	r := newTestResolver(map[string]ref{"10.0.0.1": {name: "web-0", namespace: "shop", workload: "web"}})

	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 200; i++ {
			r.setByIP(map[string]ref{
				"10.0.0.1": {name: "web-" + itoa(i), namespace: "shop", workload: "web"},
			})
		}
	}()

	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				e := &api.Entry{
					ID:          fmt.Sprintf("g%d-%d", g, i),
					Source:      api.Endpoint{IP: "10.0.0.1"},
					Destination: api.Endpoint{IP: "10.9.9.9"},
				}
				r.enrich(e)
				// Whatever snapshot was read, the identity must be coherent:
				// never a half-published mix of name and workload.
				if !strings.HasPrefix(e.Source.Name, "web-") || e.Source.Workload != "web" {
					t.Errorf("incoherent enrichment: %q/%q", e.Source.Name, e.Source.Workload)
					return
				}
			}
		}(g)
	}
	wg.Wait()
	<-done
}

// The list calls must ask for the apiserver's cached view (resourceVersion=0)
// instead of forcing a quorum etcd read every cycle, must drop it once they are
// following a continue token (the apiserver rejects the combination with 400),
// and must ask for metadata-only ReplicaSets — the decoder reads nothing but
// ObjectMeta, while a full list ships every RS's embedded pod template. This
// also pins that a PartialObjectMetadataList response still decodes into the
// ReplicaSet -> Deployment owner map.
func TestResolverListRequestShape(t *testing.T) {
	type seenReq struct{ query, accept string }
	var mu sync.Mutex
	seen := map[string][]seenReq{}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		mu.Lock()
		seen[req.URL.Path] = append(seen[req.URL.Path], seenReq{req.URL.RawQuery, req.Header.Get("Accept")})
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch req.URL.Path {
		case "/apis/apps/v1/replicasets":
			// Two pages, in the PartialObjectMetadataList shape the Accept
			// header asks for (items reduced to their metadata).
			if req.URL.Query().Get("continue") == "" {
				_, _ = w.Write([]byte(`{"kind":"PartialObjectMetadataList","apiVersion":"meta.k8s.io/v1",
					"metadata":{"continue":"tok1","resourceVersion":"12"},
					"items":[{"kind":"PartialObjectMetadata","apiVersion":"meta.k8s.io/v1",
						"metadata":{"name":"web-7d9f4b","namespace":"shop",
							"ownerReferences":[{"kind":"Deployment","name":"web"}]}}]}`))
				return
			}
			_, _ = w.Write([]byte(`{"kind":"PartialObjectMetadataList","apiVersion":"meta.k8s.io/v1",
				"metadata":{"resourceVersion":"12"},
				"items":[{"kind":"PartialObjectMetadata","apiVersion":"meta.k8s.io/v1",
					"metadata":{"name":"api-1a2b3c","namespace":"shop",
						"ownerReferences":[{"kind":"Deployment","name":"api"}]}}]}`))
		case "/api/v1/pods":
			_, _ = w.Write([]byte(`{"metadata":{},"items":[
				{"metadata":{"name":"web-7d9f4b-x2x4v","namespace":"shop",
					"ownerReferences":[{"kind":"ReplicaSet","name":"web-7d9f4b"}]},
				 "spec":{},"status":{"podIP":"10.0.0.1"}}]}`))
		case "/api/v1/services":
			_, _ = w.Write([]byte(`{"metadata":{},"items":[
				{"metadata":{"name":"payments","namespace":"shop"},"spec":{"clusterIP":"10.96.0.10"}}]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	r := &resolver{log: slog.Default(), client: srv.Client(), api: srv.URL, token: "x"}
	r.refresh(context.Background())

	if got := r.failures(); got != 0 {
		t.Fatalf("failures() = %d, want 0 (the fake apiserver answered everything)", got)
	}
	// The RS owner map came from the metadata-only pages, across both of them.
	if rf, ok := r.ipRef("10.0.0.1"); !ok || rf.workload != "web" || rf.name != "web-7d9f4b-x2x4v" {
		t.Errorf("pod enrichment = %+v (ok=%v), want workload web from the PartialObjectMetadataList", rf, ok)
	}
	if rf, ok := r.ipRef("10.96.0.10"); !ok || rf.name != "payments" {
		t.Errorf("service enrichment = %+v (ok=%v), want payments", rf, ok)
	}

	mu.Lock()
	defer mu.Unlock()
	for _, path := range []string{"/apis/apps/v1/replicasets", "/api/v1/pods", "/api/v1/services"} {
		reqs := seen[path]
		if len(reqs) == 0 {
			t.Fatalf("%s was never listed", path)
		}
		if !strings.Contains(reqs[0].query, "resourceVersion=0") {
			t.Errorf("%s first page query = %q, want resourceVersion=0 (serve from the watch cache)", path, reqs[0].query)
		}
		for i, rq := range reqs[1:] {
			if !strings.Contains(rq.query, "continue=") {
				t.Errorf("%s page %d = %q, want a continue token", path, i+2, rq.query)
			}
			if strings.Contains(rq.query, "resourceVersion=") {
				t.Errorf("%s page %d = %q: resourceVersion alongside continue is a 400", path, i+2, rq.query)
			}
		}
	}
	if len(seen["/apis/apps/v1/replicasets"]) != 2 {
		t.Errorf("replicasets fetched in %d pages, want 2 (the continue token must be followed)",
			len(seen["/apis/apps/v1/replicasets"]))
	}
	if got := seen["/apis/apps/v1/replicasets"][0].accept; got != metadataOnlyAccept {
		t.Errorf("replicasets Accept = %q, want %q", got, metadataOnlyAccept)
	}
	// Pods and services are decoded for spec/status too, so they must keep
	// asking for the full object.
	for _, path := range []string{"/api/v1/pods", "/api/v1/services"} {
		if got := seen[path][0].accept; got != "application/json" {
			t.Errorf("%s Accept = %q, want application/json (spec/status are read)", path, got)
		}
	}
}

// Workload names follow known Deployment ownership or the direct controller.
func TestWorkloadOf(t *testing.T) {
	owner := func(kind, name string) objMeta {
		m := objMeta{Name: "pod-x", Namespace: "shop"}
		m.OwnerReferences = append(m.OwnerReferences, struct {
			Kind string `json:"kind"`
			Name string `json:"name"`
		}{kind, name})
		return m
	}
	rsOwners := map[string]string{"shop/web-7d9f4b": "web"}

	if got := workloadOf(owner("ReplicaSet", "web-7d9f4b"), rsOwners); got != "web" {
		t.Errorf("RS via map = %q, want web", got)
	}
	for _, name := range []string{"batch-jobs-blue", "batch-jobs-green"} {
		if got := workloadOf(owner("ReplicaSet", name), rsOwners); got != name {
			t.Errorf("standalone ReplicaSet %q resolved to %q", name, got)
		}
	}
	if got := workloadOf(owner("ReplicaSet", "api-5c9d8e"), nil); got != "api-5c9d8e" {
		t.Errorf("ReplicaSet with unavailable inventory = %q, want api-5c9d8e", got)
	}
	if got := workloadOf(owner("StatefulSet", "pg"), nil); got != "pg" {
		t.Errorf("StatefulSet = %q, want pg", got)
	}
	if got := workloadOf(owner("DaemonSet", "fluentd"), nil); got != "fluentd" {
		t.Errorf("DaemonSet = %q, want fluentd", got)
	}
	if got := workloadOf(objMeta{Name: "one-off", Namespace: "shop"}, nil); got != "one-off" {
		t.Errorf("bare pod = %q, want one-off", got)
	}
}

func TestResolverRetainsLastCompleteServiceList(t *testing.T) {
	var cycle atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		stage := cycle.Load()
		switch req.URL.Path {
		case "/apis/apps/v1/replicasets":
			_, _ = io.WriteString(w, `{"items":[]}`)
		case "/api/v1/pods":
			// A Pod temporarily overlaps a Service IP during the first failure.
			if stage == 1 {
				_, _ = io.WriteString(w, `{"items":[{"metadata":{"name":"pod","namespace":"work"},"status":{"podIP":"10.0.0.1"}}]}`)
				return
			}
			_, _ = io.WriteString(w, `{"items":[]}`)
		case "/api/v1/services":
			switch {
			case stage == 1 || req.URL.Query().Get("continue") != "":
				w.WriteHeader(http.StatusServiceUnavailable)
			case stage == 2:
				_, _ = io.WriteString(w, `{"metadata":{"continue":"next"},"items":[{"metadata":{"name":"partial","namespace":"work"},"spec":{"clusterIP":"10.0.0.3"}}]}`)
			case stage == 4:
				_, _ = io.WriteString(w, `{"items":[]}`)
			default:
				name := "original"
				if stage == 3 {
					name = "recovered"
				}
				_, _ = fmt.Fprintf(w, `{"items":[{"metadata":{"name":%q,"namespace":"work"},"spec":{"clusterIPs":["10.0.0.1","10.0.0.2"]}}]}`, name)
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	s := New(discardLogger(), Options{})
	r := s.resolver
	r.client, r.api = srv.Client(), srv.URL
	for i, tc := range []struct {
		name      string
		wantNames [2]string
		failures  int64
	}{
		{"initial", [2]string{"original", "original"}, 0},
		{"first page failure", [2]string{"pod", "original"}, 1},
		{"later page failure", [2]string{"original", "original"}, 2},
		{"recovery", [2]string{"recovered", "recovered"}, 2},
		{"removal", [2]string{}, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cycle.Store(int32(i))
			r.refresh(context.Background())
			for j, want := range tc.wantNames {
				ip := fmt.Sprintf("10.0.0.%d", j+1)
				if got, ok := r.ipRef(ip); got.name != want || ok != (want != "") {
					t.Errorf("lookup %s = %+v, %v; want name %q", ip, got, ok, want)
				}
			}
			if _, ok := r.ipRef("10.0.0.3"); ok {
				t.Error("published a Service from a failed paginated list")
			}
			w := httptest.NewRecorder()
			s.handleMetrics(w, httptest.NewRequest(http.MethodGet, "/metrics", nil))
			if want := fmt.Sprintf("k8shark_hub_k8s_enrich_failures_total %d\n", tc.failures); !strings.Contains(w.Body.String(), want) {
				t.Errorf("metrics missing %q", want)
			}
		})
	}
}
