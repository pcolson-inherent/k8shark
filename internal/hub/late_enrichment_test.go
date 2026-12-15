package hub

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
	"weak"

	"github.com/gorilla/websocket"

	"github.com/pablocolson/k8shark/pkg/api"
)

const latePodIP = "10.0.0.5"

// newLateServer is a hub whose resolver is enabled but doesn't know
// latePodIP yet — the "traffic seen before its pod was listed" case.
func newLateServer(opts Options) *Server {
	s := New(discardLogger(), opts)
	s.resolver.client = &http.Client{} // non-nil => enabled()
	s.resolver.setByIP(map[string]ref{"10.0.0.2": {name: "pg-0", namespace: "db", workload: "pg"}})
	return s
}

func lateEntry(id string) *api.Entry {
	return &api.Entry{
		ID:          id,
		Protocol:    api.ProtocolHTTP,
		Source:      api.Endpoint{IP: latePodIP, Port: 5000},
		Destination: api.Endpoint{IP: "10.0.0.2", Port: 80},
		Status:      "success",
	}
}

func learnLatePod(s *Server) {
	s.resolver.learn(latePodIP, ref{name: "cart-xyz", namespace: "shop", workload: "cart"})
	s.resolver.retryPending()
}

func TestLateEnrichmentReachesTheRing(t *testing.T) {
	s := newLateServer(Options{})
	s.ingest(lateEntry("e1"))
	learnLatePod(s)

	got := s.store.get("e1")
	if got.Source.Name != "cart-xyz" || got.Source.Namespace != "shop" || got.Source.Workload != "cart" {
		t.Fatalf("buffered source = %+v, want the late-resolved cart pod", got.Source)
	}
}

// Both late corrections must survive, whichever completes first.
func TestLateEnrichmentAndAppSecBothApply(t *testing.T) {
	for _, k8sFirst := range []bool{true, false} {
		t.Run(fmt.Sprintf("k8sFirst=%v", k8sFirst), func(t *testing.T) {
			s := newLateServer(Options{})
			original := lateEntry("e1")
			s.ingest(original)
			verdict := func() { s.applyAppSecVerdict(original, &api.AppSecVerdict{Action: "ban"}) }
			if k8sFirst {
				learnLatePod(s)
				verdict()
			} else {
				verdict()
				learnLatePod(s)
			}
			got := s.store.get("e1")
			if got.Source.Name != "cart-xyz" {
				t.Errorf("source name = %q, want cart-xyz", got.Source.Name)
			}
			if got.AppSec == nil || got.AppSec.Action != "ban" {
				t.Errorf("appsec = %+v, want ban", got.AppSec)
			}
		})
	}
}

// The catch-up registry must not keep entries alive after the ring dropped them.
func TestPendingRegistryDoesNotRetainEvictedEntries(t *testing.T) {
	s := newLateServer(Options{BufferSize: 10})
	const n = 200
	refs := make([]weak.Pointer[api.Entry], n)
	for i := range refs {
		e := lateEntry(fmt.Sprintf("e%d", i))
		refs[i] = weak.Make(e)
		s.ingest(e)
	}
	runtime.GC()
	retained := 0
	for _, r := range refs {
		if r.Value() != nil {
			retained++
		}
	}
	if retained > 10 {
		t.Fatalf("%d of %d entries are still reachable with a 10-entry ring", retained, n)
	}
	runtime.KeepAlive(s)
}

// Reports the heap the hub keeps for entries the ring has already evicted:
// 8192 unresolved entries through a 100-entry ring.
func TestPendingRegistryHeap(t *testing.T) {
	for _, tc := range []struct {
		name string
		body int
	}{{"metadata-only", 0}, {"rich", 4096}} {
		t.Run(tc.name, func(t *testing.T) {
			s := newLateServer(Options{BufferSize: 100})
			heap := func() uint64 {
				runtime.GC()
				var m runtime.MemStats
				runtime.ReadMemStats(&m)
				return m.HeapAlloc
			}
			// Fill the ring first so the baseline already includes it.
			ingest := func(from, to int) {
				for i := from; i < to; i++ {
					e := lateEntry(fmt.Sprintf("worker-node-1-%d", i))
					if tc.body > 0 {
						e.Request = api.Payload{Method: "GET", Path: "/cart/items", Headers: map[string]string{
							"user-agent": strings.Repeat("a", 120), "accept": "application/json", "x-request-id": fmt.Sprint(i),
						}}
						e.Response = api.Payload{StatusCode: 200, Body: strings.Repeat("b", tc.body)}
					}
					s.ingest(e)
				}
			}
			ingest(0, 100)
			before := heap()
			ingest(100, 100+maxPendingResolve)
			grown := int64(heap()) - int64(before)
			t.Logf("retained heap after %d evicted unresolved entries: %.2f MiB", maxPendingResolve, float64(grown)/(1<<20))
			if grown > 4<<20 {
				t.Errorf("hub retains %d bytes for evicted entries, want < 4 MiB", grown)
			}
			runtime.KeepAlive(s)
		})
	}
}

// A correction of an entry the ring dropped must not bring it back.
func TestCorrectionAfterEvictionIsDropped(t *testing.T) {
	s := newLateServer(Options{BufferSize: 1})
	original := lateEntry("e1")
	s.ingest(original)
	s.ingest(lateEntry("e2"))
	s.applyAppSecVerdict(original, &api.AppSecVerdict{Action: "ban"})
	s.applyLateEnrichment("e1", original.Seq)
	learnLatePod(s)

	if got := s.store.get("e1"); got != nil {
		t.Fatalf("evicted entry resurrected: %+v", got)
	}
	if got := s.store.get("e2"); got.Source.Name != "cart-xyz" || got.AppSec != nil || s.store.size() != 1 {
		t.Fatalf("surviving entry = %+v, size %d", got, s.store.size())
	}
	if got := s.store.total.Load(); got != 2 {
		t.Fatalf("total = %d, corrections must not count as captures", got)
	}
}

func TestCorrectionDoesNotTouchNewerSameID(t *testing.T) {
	s := newLateServer(Options{})
	older := lateEntry("same")
	s.ingest(older)
	newer := lateEntry("same")
	newer.Source = api.Endpoint{IP: "10.7.7.7"}
	s.ingest(newer)

	learnLatePod(s) // only the older entry was waiting for this IP
	s.applyAppSecVerdict(older, &api.AppSecVerdict{Action: "ban"})
	if got := s.store.get("same"); got != newer {
		t.Fatalf("newer same-ID entry was replaced: %+v", got)
	}
}

// A correction that loses the swap race is reapplied on top of the winner.
func TestStoreUpdateRetriesOnConcurrentCorrection(t *testing.T) {
	st := newStore(4)
	e := lateEntry("e1")
	st.add(e)
	calls := 0
	_, updated, raw, err := st.update("e1", e.Seq, func(latest *api.Entry) bool {
		if calls++; calls == 1 {
			_, _, _, err := st.update("e1", e.Seq, func(other *api.Entry) bool {
				other.AppSec = &api.AppSecVerdict{Action: "ban"}
				return true
			})
			if err != nil {
				t.Fatal(err)
			}
		}
		latest.Source.Name = "cart-xyz"
		return true
	})
	if err != nil || updated == nil || calls != 2 {
		t.Fatalf("updated=%v calls=%d err=%v", updated, calls, err)
	}
	if updated.AppSec == nil || updated.Source.Name != "cart-xyz" || updated.Rev != 2 {
		t.Fatalf("corrections did not compose: %+v", updated)
	}
	if e.Source.Name != "" || e.AppSec != nil || e.Rev != 0 {
		t.Fatalf("published entry mutated in place: %+v", e)
	}
	if got := st.recentRaw(1, nil)[0]; string(got) != string(raw) || st.retainedBytes != int64(len(raw)) {
		t.Fatalf("cached JSON or byte accounting out of step: %d bytes retained, %d cached", st.retainedBytes, len(raw))
	}
}

// Run under -race: both correctors, ingest evicting and readers at once.
func TestConcurrentCorrections(t *testing.T) {
	s := newLateServer(Options{BufferSize: 64})
	const n = 200
	entries := make([]*api.Entry, n)
	for i := range entries {
		entries[i] = lateEntry(fmt.Sprintf("e%d", i))
	}
	var wg sync.WaitGroup
	ingested := make(chan *api.Entry, n)
	wg.Add(3)
	go func() {
		defer wg.Done()
		defer close(ingested)
		for _, e := range entries {
			s.ingest(e)
			ingested <- e
		}
	}()
	go func() {
		defer wg.Done()
		for e := range ingested {
			s.applyAppSecVerdict(e, &api.AppSecVerdict{Action: "ban"})
		}
	}()
	go func() {
		defer wg.Done()
		s.resolver.learn(latePodIP, ref{name: "cart-xyz", namespace: "shop", workload: "cart"})
		for range 50 {
			s.resolver.retryPending()
			s.store.recentRaw(64, nil)
		}
	}()
	wg.Wait()
	s.resolver.retryPending()
	for _, e := range s.store.recent(64, nil) {
		if e.AppSec == nil || e.Source.Name != "cart-xyz" {
			t.Fatalf("%s lost a correction: src=%q appsec=%v", e.ID, e.Source.Name, e.AppSec)
		}
	}
}

func readFrame(t *testing.T, conn *websocket.Conn) api.Envelope {
	t.Helper()
	if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	for {
		var msg api.Envelope
		if err := conn.ReadJSON(&msg); err != nil {
			t.Fatal(err)
		}
		if msg.Type != api.MsgStats {
			return msg
		}
	}
}

// After a correction REST and each live filtered view agree: sent to the views
// that now match, retracted from those that no longer do.
func TestCorrectionRESTAndWebSocketAgree(t *testing.T) {
	s := newLateServer(Options{})
	srv := httptest.NewServer(s.handler())
	defer srv.Close()
	ws := "ws" + strings.TrimPrefix(srv.URL, "http") + "/ws"
	all := dialAppSecFront(t, ws)
	gains := dialAppSecFront(t, ws+"?filter="+url.QueryEscape("src.namespace == shop"))
	loses := dialAppSecFront(t, ws+"?filter="+url.QueryEscape("not src.namespace == shop"))

	s.ingest(lateEntry("e1"))
	if got := readFrame(t, all); len(got.Entries) != 1 || got.Entries[0].Rev != 0 {
		t.Fatalf("original = %+v", got)
	}
	if got := readFrame(t, loses); len(got.Entries) != 1 {
		t.Fatalf("original on the negated filter = %+v", got)
	}
	learnLatePod(s)

	var rest api.Entry
	if err := json.Unmarshal([]byte(appSecAPI(t, s, "/api/entry/e1")), &rest); err != nil {
		t.Fatal(err)
	}
	if rest.Source.Workload != "cart" || rest.Rev != 1 {
		t.Fatalf("REST entry = %+v", rest)
	}
	for name, conn := range map[string]*websocket.Conn{"unfiltered": all, "newly matching": gains} {
		got := readFrame(t, conn)
		if got.Type != api.MsgEntryBatch || len(got.Entries) != 1 || !reflect.DeepEqual(*got.Entries[0], rest) {
			t.Errorf("%s frame = %+v, want the REST entry", name, got)
		}
	}
	got := readFrame(t, loses)
	want := []api.EntryRef{{ID: "e1", Seq: rest.Seq, Rev: 1}}
	if got.Type != api.MsgEntryBatch || len(got.Entries) != 0 ||
		!reflect.DeepEqual(got.Retracted, want) || !reflect.DeepEqual(got.RemovedIDs, []string{"e1"}) {
		t.Errorf("no-longer-matching frame = %+v, want retraction %+v", got, want)
	}
	for filter, matches := range map[string]bool{"src.namespace == shop": true, "not src.namespace == shop": false} {
		body := appSecAPI(t, s, "/api/entries?filter="+url.QueryEscape(filter))
		if strings.Contains(body, `"id":"e1"`) != matches {
			t.Errorf("REST %q = %s", filter, body)
		}
	}
}

func crossingCounts(x *isolation) map[string]uint64 {
	x.mu.Lock()
	defer x.mu.Unlock()
	out := map[string]uint64{}
	for k, n := range x.series {
		out[k.via+" "+k.src+">"+k.dst] += n
	}
	return out
}

func TestLateEnrichmentCountsEachCrossingOnce(t *testing.T) {
	s := newLateServer(Options{Isolation: IsolationOptions{Enabled: true}})
	inv := newIngressInventory()
	inv.ready = true
	inv.add("auth.demo.example", "platform", "auth")
	s.isolation.inv.Store(inv)
	s.resolver.setByIP(map[string]ref{latePodIP: {name: "cart-xyz", namespace: "shop", pod: true}})

	// Source known at ingest (ingress hairpin counted), destination not.
	e := lateEntry("e1")
	e.Request.Host = "auth.demo.example"
	s.ingest(e)
	want := map[string]uint64{"ingress shop>platform": 1}
	if got := crossingCounts(s.isolation); !reflect.DeepEqual(got, want) {
		t.Fatalf("at ingest: %v", got)
	}

	s.resolver.learn("10.0.0.2", ref{name: "pg-0", namespace: "db", pod: true})
	s.resolver.retryPending()
	s.applyLateEnrichment("e1", e.Seq) // nothing left to learn: a no-op
	s.applyAppSecVerdict(e, &api.AppSecVerdict{Action: "ban"})

	want["direct shop>db"] = 1
	if got := crossingCounts(s.isolation); !reflect.DeepEqual(got, want) {
		t.Fatalf("after correction: %v, want %v", got, want)
	}
	got := s.store.get("e1")
	if len(got.Crossings) != 2 || got.Crossings[0].Via != crossingDirect || got.Rev != 2 {
		t.Fatalf("crossings = %+v rev=%d", got.Crossings, got.Rev)
	}
}

func TestLateDNSServerEnrichmentPreservesProtocolLabel(t *testing.T) {
	for _, transport := range []string{"udp", "tcp"} {
		t.Run(transport, func(t *testing.T) {
			s := newLateServer(Options{Isolation: IsolationOptions{Enabled: true}})
			e := &api.Entry{
				ID:          "dns-entry",
				Protocol:    api.ProtocolDNS,
				Source:      api.Endpoint{IP: "10.0.0.2"},
				Destination: api.Endpoint{IP: latePodIP, Port: 53, Name: "dns"},
				Request:     api.Payload{DNS: &api.DNSDetail{Transport: transport}},
			}
			s.ingest(e)
			if len(e.Crossings) != 0 || e.Source.Workload != "pg" {
				t.Fatalf("unexpected ingest identity: source=%+v crossings=%+v", e.Source, e.Crossings)
			}

			s.resolver.learn(latePodIP, ref{name: "kube-dns", namespace: "kube-system", workload: "kube-dns"})
			s.resolver.retryPending()
			s.resolver.retryPending()

			got := s.store.get(e.ID)
			want := api.Endpoint{IP: latePodIP, Port: 53, Name: "dns", Namespace: "kube-system", Workload: "kube-dns"}
			if got.Destination != want || got.Rev != 1 || len(got.Crossings) != 1 || got.Crossings[0].Via != crossingDirect {
				t.Fatalf("corrected destination=%+v rev=%d crossings=%+v", got.Destination, got.Rev, got.Crossings)
			}
			if total, late := s.store.total.Load(), s.resolver.lateResolved(); total != 1 || late != 1 {
				t.Fatalf("captures=%d late=%d, want one of each", total, late)
			}
			if counts := crossingCounts(s.isolation); !reflect.DeepEqual(counts, map[string]uint64{"direct db>kube-system": 1}) {
				t.Fatalf("crossing counts = %v", counts)
			}
		})
	}
}

func TestLateEnrichmentExpiryWithIPReuse(t *testing.T) {
	for _, tc := range []struct {
		name string
		age  time.Duration
		rev  int
	}{
		{"just before", maxPendingAge - time.Nanosecond, 1},
		{"at deadline", maxPendingAge, 0},
		{"after deadline", maxPendingAge + time.Nanosecond, 0},
		{"after long pause", 10 * maxPendingAge, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newLateServer(Options{Isolation: IsolationOptions{Enabled: true}})
			now := time.Unix(1000, 0)
			s.resolver.now = func() time.Time { return now }
			s.ingest(lateEntry("old"))
			now = now.Add(tc.age)
			s.resolver.learn(latePodIP, ref{name: "replacement", namespace: "other", workload: "replacement"})
			s.resolver.retryPending()

			got := s.store.get("old")
			if int(got.Rev) != tc.rev || len(got.Crossings) != tc.rev || s.resolver.lateResolved() != int64(tc.rev) {
				t.Fatalf("source=%+v rev=%d crossings=%+v late=%d, want %d corrections",
					got.Source, got.Rev, got.Crossings, s.resolver.lateResolved(), tc.rev)
			}
			if len(s.resolver.pending) != 0 {
				t.Fatal("completed or expired retry stayed pending")
			}
		})
	}
}
