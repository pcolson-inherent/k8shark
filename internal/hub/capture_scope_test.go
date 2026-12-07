package hub

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/pablocolson/k8shark/internal/capturescope"
	"github.com/pablocolson/k8shark/pkg/api"
)

func TestCaptureScopeValidatesSelectors(t *testing.T) {
	for _, opts := range []Options{
		{CaptureNamespaces: []string{"valid", "bad.namespace"}},
		{CaptureNamespaces: []string{"Uppercase"}},
		{CapturePod: "app*"},
		{CapturePod: "web..example"},
		{CapturePodSelector: "app in ("},
		{CapturePodSelector: " "},
	} {
		if s := New(discardLogger(), opts); s.scopeErr == nil {
			t.Fatalf("malformed targeted selector accepted: namespaces=%v pod=%q selector=%q", opts.CaptureNamespaces, opts.CapturePod, opts.CapturePodSelector)
		}
	}
	if s := New(discardLogger(), Options{CaptureNamespaces: []string{"app"}, CapturePod: "web-0.example"}); s.scopeErr != nil {
		t.Fatalf("valid targeted selector rejected: %v", s.scopeErr)
	}
}

func TestCaptureScopeMatchesPodLabels(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Has("labelSelector") {
			t.Error("inventory must include unselected pods to detect overlapping addresses")
		}
		fmt.Fprint(w, `{"metadata":{"resourceVersion":"1"},"items":[
			{"metadata":{"namespace":"app","name":"api","uid":"selected","labels":{"app":"api","tier":"frontend"}},"status":{"phase":"Running","podIP":"10.1.0.1"}},
			{"metadata":{"namespace":"app","name":"api","uid":"wrong-tier","labels":{"app":"api","tier":"backend"}},"status":{"phase":"Running","podIP":"10.1.0.2"}},
			{"metadata":{"namespace":"other","name":"api","uid":"wrong-ns","labels":{"app":"api","tier":"frontend"}},"status":{"phase":"Running","podIP":"10.1.0.3"}},
			{"metadata":{"namespace":"app","name":"other","uid":"wrong-name","labels":{"app":"api","tier":"frontend"}},"status":{"phase":"Running","podIP":"10.1.0.4"}}
		]}`)
	}))
	defer server.Close()

	s := New(discardLogger(), Options{
		CaptureNamespaces: []string{"app"}, CapturePod: "api", CapturePodSelector: "app in (api,web),tier=frontend",
	})
	if s.scopeErr != nil {
		t.Fatal(s.scopeErr)
	}
	owners, err := s.scope.list(t.Context(), &resolver{api: server.URL, client: server.Client()})
	if err != nil || len(owners) != 1 || owners[netip.MustParseAddr("10.1.0.1")] != "selected" {
		t.Fatalf("unexpected scope: %v, %v", owners, err)
	}
}

func TestCaptureScopeInventory(t *testing.T) {
	pod := func(ns, name, uid, ip, status string, host bool) string {
		return fmt.Sprintf(`{"metadata":{"namespace":%q,"name":%q,"uid":%q},"spec":{"hostNetwork":%t},"status":{"phase":"Running","podIP":%q%s}}`, ns, name, uid, host, ip, status)
	}
	first := pod("app", "target", "uid1", "10.1.0.1", `,"podIPs":[{"ip":"10.1.0.1"},{"ip":"fd00::1"}]`, false)
	shared := pod("app", "target", "shared", "10.1.0.3", "", false)
	collision := pod("other", "other", "collision", "10.1.0.3", "", false)
	host := pod("app", "target", "host", "10.1.0.4", "", true)
	other := pod("other", "target", "other", "10.1.0.5", "", false)
	wrongName := pod("app", "other", "wrong", "10.1.0.6", "", false)
	page1, page2 := first+","+shared+","+host, collision+","+other+","+wrongName
	failSecond := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Has("resourceVersion") {
			t.Error("scope list requested a potentially stale resource version")
		}
		if r.URL.Query().Get("continue") == "next" {
			if failSecond {
				w.WriteHeader(http.StatusGone)
				return
			}
			fmt.Fprintf(w, `{"metadata":{"resourceVersion":"1"},"items":[%s]}`, page2)
			return
		}
		fmt.Fprintf(w, `{"metadata":{"continue":"next","resourceVersion":"1"},"items":[%s]}`, page1)
	}))
	defer server.Close()
	s := New(discardLogger(), Options{CaptureNamespaces: []string{"app"}, CapturePod: "target", WorkerToken: "secret"})
	r := &resolver{api: server.URL, client: server.Client()}
	ip := netip.MustParseAddr("10.1.0.1")
	owners, err := s.scope.list(t.Context(), r)
	if err != nil || len(owners) != 2 || owners[ip] != "uid1" || owners[netip.MustParseAddr("fd00::1")] != "uid1" {
		t.Fatalf("unexpected scope: %v, %v", owners, err)
	}

	check := func(path, token string, want int) {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		res := httptest.NewRecorder()
		s.handler().ServeHTTP(res, req)
		if res.Code != want {
			t.Fatalf("%s returned %d, want %d", path, res.Code, want)
		}
	}
	check(capturescope.Path, "wrong", 401)
	check(capturescope.Path, "secret", 503)
	check("/ws/worker", "secret", 403)
	s.scope.publish(owners, time.Now())
	check(capturescope.Path, "secret", 200)
	generation := s.scope.generation

	// Delete the original pod and reuse its IPv4 address under a new UID.
	page1 = pod("app", "target", "uid2", "10.1.0.1", "", false)
	owners, err = s.scope.list(t.Context(), r)
	if err != nil || len(owners) != 1 || owners[ip] != "uid2" || !s.scope.publish(owners, time.Now()) || generation == s.scope.generation {
		t.Fatalf("IP reuse did not replace scope: %v, %v", owners, err)
	}
	page1, page2 = "", ""
	owners, err = s.scope.list(t.Context(), r)
	if err != nil || len(owners) != 0 || !s.scope.publish(owners, time.Now()) {
		t.Fatalf("empty list did not replace scope: %v, %v", owners, err)
	}
	check(capturescope.Path, "secret", 200)
	failSecond = true
	owners, err = s.scope.list(t.Context(), r)
	if err == nil || owners != nil {
		t.Fatalf("partial list was accepted: %v, %v", owners, err)
	}
	s.scope.publish(owners, time.Now())
	check(capturescope.Path, "secret", 503)
	s.scope.publish(map[netip.Addr]string{ip: "uid"}, time.Now().Add(-capturescope.LeaseDuration))
	check(capturescope.Path, "secret", 503)
}

func TestCaptureScopeRenewsOnlyCurrentInventory(t *testing.T) {
	s := New(discardLogger(), Options{CaptureNamespaces: []string{"app"}})
	ip := netip.MustParseAddr("10.1.0.1")
	s.scope.publish(map[netip.Addr]string{ip: "uid1"}, time.Now())
	old := s.scope.generation
	poll := func(generation string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, capturescope.Path, nil)
		r.Header.Set(capturescope.GenerationHeader, generation)
		s.handler().ServeHTTP(w, r)
		return w
	}
	w := poll(old)
	if w.Code != http.StatusNoContent || w.Body.Len() != 0 ||
		w.Header().Get(capturescope.GenerationHeader) != old || w.Header().Get(capturescope.LeaseMillisHeader) == "" {
		t.Fatalf("same-generation reply: status=%d headers=%v body=%s", w.Code, w.Header(), w.Body)
	}
	s.scope.publish(map[netip.Addr]string{ip: "uid2"}, time.Now())
	w = poll(old)
	var full capturescope.Snapshot
	if err := json.Unmarshal(w.Body.Bytes(), &full); err != nil || w.Code != http.StatusOK ||
		full.Generation == old || len(full.IPs) != 1 || full.IPs[0] != ip {
		t.Fatalf("superseded generation got status=%d snapshot=%+v err=%v", w.Code, full, err)
	}
	s.scope.publish(nil, time.Now())
	if w := poll(full.Generation); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("invalid inventory was silently renewed: status=%d", w.Code)
	}
}

func TestCaptureScopeDisabledByDefault(t *testing.T) {
	s := New(discardLogger(), Options{})
	got := httptest.NewRecorder()
	s.handler().ServeHTTP(got, httptest.NewRequest(http.MethodGet, capturescope.Path, nil))
	if got.Code != 404 {
		t.Fatalf("default scope endpoint returned %d", got.Code)
	}
}

func TestTargetedWorkerFramesKeepCompactRevisionsAndRejectOldGeneration(t *testing.T) {
	s := New(discardLogger(), Options{CaptureNamespaces: []string{"app"}})
	ip := netip.MustParseAddr("10.1.0.1")
	s.scope.publish(map[netip.Addr]string{ip: "uid1"}, time.Now())
	old := s.scope.generation
	ts := httptest.NewServer(s.handler())
	defer ts.Close()
	worker := dialWS(t, wsURL(ts.URL, "/ws/worker"), http.Header{capturescope.WorkerHeader: {"true"}})
	defer worker.Close()
	front := dialWS(t, wsURL(ts.URL, "/ws?view=compact"), nil)
	defer front.Close()
	waitFronts(t, s, 1)

	writeEnvelope(t, worker, api.Envelope{Type: api.MsgHello, Hello: &api.Hello{Node: "node-a"}})
	open := httpEntry("stream")
	open.Node = "node-a"
	open.Response.HTTP = &api.HTTPDetail{BodyState: api.HTTPBodyOpen}
	writeEnvelope(t, worker, api.Envelope{Type: api.MsgEntry, CaptureGeneration: old, Entry: open})
	batch, _ := readBatch(t, front)
	if len(batch.Entries) != 1 || !batch.Entries[0].HTTPResponseOpen() {
		t.Fatalf("want an open compact row, got %+v", batch)
	}
	seq := batch.Entries[0].Seq
	final := *open
	final.Response.HTTP = &api.HTTPDetail{BodyState: api.HTTPBodyComplete}
	writeEnvelope(t, worker, api.Envelope{Type: api.MsgEntryBatch, CaptureGeneration: old, HTTPUpdates: []*api.Entry{&final}})
	batch, _ = readBatch(t, front)
	if len(batch.Entries) != 1 || batch.Entries[0].Seq != seq || batch.Entries[0].Rev != 1 || !batch.Entries[0].Compact {
		t.Fatalf("want one same-sequence compact revision, got %+v", batch)
	}

	s.scope.publish(map[netip.Addr]string{ip: "uid2"}, time.Now())
	writeEnvelope(t, worker, api.Envelope{Type: api.MsgEntry, Entry: httpEntry("missing-generation")})
	writeEnvelope(t, worker, api.Envelope{Type: api.MsgEntry, CaptureGeneration: old, Entry: httpEntry("stale-single")})
	writeEnvelope(t, worker, api.Envelope{Type: api.MsgEntryBatch, CaptureGeneration: old, Entries: []*api.Entry{httpEntry("stale-batch")}})
	writeEnvelope(t, worker, api.Envelope{Type: api.MsgEntry, CaptureGeneration: s.scope.generation, Entry: httpEntry("current")})
	batch, _ = readBatch(t, front)
	if len(batch.Entries) != 1 || batch.Entries[0].ID != "current" {
		t.Fatalf("want only the current generation, got %+v", batch)
	}
	if s.store.get("stream") == nil || s.store.get("current") == nil || s.store.get("missing-generation") != nil ||
		s.store.get("stale-single") != nil || s.store.get("stale-batch") != nil {
		t.Fatal("retained entries did not match admitted generations")
	}
}

func TestCaptureTargetPreviewCountsDistinctEligiblePods(t *testing.T) {
	s := New(discardLogger(), Options{CaptureNamespaces: []string{"orders"}, CapturePodSelector: "app=web"})
	if target := s.scope.preview(); target.PodSelector != "app=web" || target.EligiblePods != nil {
		t.Fatalf("unexpected preview before inventory: %+v", target)
	}
	s.scope.publish(map[netip.Addr]string{
		netip.MustParseAddr("192.0.2.1"):   "pod-uid",
		netip.MustParseAddr("2001:db8::1"): "pod-uid",
	}, time.Now())
	if target := s.scope.preview(); target.EligiblePods == nil || *target.EligiblePods != 1 {
		t.Fatalf("expected one eligible pod: %+v", target)
	}
}
