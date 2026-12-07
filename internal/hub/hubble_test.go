package hub

import (
	"bufio"
	"context"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pablocolson/k8shark/pkg/api"
)

// --- protobuf builders for Hubble messages (field numbers from Cilium's
// api/v1/flow/flow.proto and api/v1/observer/observer.proto) ---------------

func pbStr(b []byte, num int, s string) []byte { return pbAppendBytes(b, num, []byte(s)) }

func testEndpoint(ns, pod, workload string, labels ...string) []byte {
	var e []byte
	e = pbStr(e, 3, ns)
	for _, l := range labels {
		e = pbStr(e, 4, l)
	}
	e = pbStr(e, 5, pod)
	if workload != "" {
		e = pbAppendBytes(e, 6, pbStr(pbStr(nil, 1, workload), 2, "Deployment"))
	}
	return e
}

func testPolicy(kind, ns, name string) []byte {
	return pbStr(pbStr(pbStr(nil, 1, name), 2, ns), 5, kind)
}

// testFlow builds a Flow: verdict, TCP 10.0.0.1:40000 -> 10.0.0.2:8080,
// egress, PolicyVerdict event, plus optional allowed/denied policies.
func testFlow(verdict, eventType, dropReason int, allowed, denied []byte) []byte {
	var f []byte
	f = pbAppendBytes(f, 1, pbAppendVarint(pbAppendVarint(nil, 1, 1_700_000_000), 2, 5))
	f = pbAppendVarint(f, 2, uint64(verdict))
	f = pbAppendBytes(f, 5, pbStr(pbStr(nil, 1, "10.0.0.1"), 2, "10.0.0.2"))
	f = pbAppendBytes(f, 6, pbAppendBytes(nil, 1, pbAppendVarint(pbAppendVarint(nil, 1, 40000), 2, 8080)))
	f = pbAppendBytes(f, 8, testEndpoint("shop", "frontend-7d9", "frontend"))
	f = pbAppendBytes(f, 9, testEndpoint("shop", "api-5c4", "api"))
	f = pbStr(f, 11, "node-a")
	f = pbAppendBytes(f, 19, pbAppendVarint(nil, 1, uint64(eventType)))
	f = pbAppendVarint(f, 22, 2) // EGRESS
	f = pbAppendVarint(f, 23, 2) // l3-l4
	if dropReason != 0 {
		f = pbAppendVarint(f, 25, uint64(dropReason))
	}
	if allowed != nil {
		f = pbAppendBytes(f, 21001, allowed)
	}
	if denied != nil {
		f = pbAppendBytes(f, 21004, denied)
	}
	return f
}

func grpcFrame(msg []byte) []byte {
	b := make([]byte, 5, 5+len(msg))
	binary.BigEndian.PutUint32(b[1:], uint32(len(msg)))
	return append(b, msg...)
}

// fakeRelay is an h2c gRPC server answering GetFlows with the given
// GetFlowsResponse messages, then holding the stream open like follow=true.
func fakeRelay(t *testing.T, responses [][]byte, gotReq chan<- []byte) string {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc(hubbleGetFlowsPath, func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 || r.Header.Get("Content-Type") != "application/grpc" {
			http.Error(w, "want gRPC over HTTP/2", http.StatusBadRequest)
			return
		}
		br := bufio.NewReader(r.Body)
		var hdr [5]byte
		if _, err := io.ReadFull(br, hdr[:]); err == nil {
			msg := make([]byte, binary.BigEndian.Uint32(hdr[1:]))
			_, _ = io.ReadFull(br, msg)
			select {
			case gotReq <- msg:
			default:
			}
		}
		w.Header().Set("Content-Type", "application/grpc")
		w.Header().Set("Trailer", "Grpc-Status")
		for _, m := range responses {
			_, _ = w.Write(grpcFrame(m))
		}
		w.(http.Flusher).Flush()
		<-r.Context().Done()
		w.Header().Set("Grpc-Status", "0")
	})
	srv := &http.Server{Handler: mux, Protocols: new(http.Protocols)}
	srv.Protocols.SetUnencryptedHTTP2(true)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return ln.Addr().String()
}

func TestDecodeFlowToEntry(t *testing.T) {
	resp := pbStr(pbAppendBytes(nil, 1, testFlow(2, ciliumMsgDrop, 133, nil, testPolicy("CiliumNetworkPolicy", "shop", "deny-api"))), 1000, "node-a")
	f, node, ok, err := decodeGetFlowsResponse(resp)
	if err != nil || !ok || node != "node-a" {
		t.Fatalf("decode: ok=%v node=%q err=%v", ok, node, err)
	}
	e := f.entry(node, 1)
	if e.Protocol != api.ProtocolCilium || e.Status != "error" || e.Policy == nil {
		t.Fatalf("entry = %+v", e)
	}
	pv := e.Policy
	if pv.Verdict != "DROPPED" || pv.Direction != "egress" || pv.Event != "drop" || pv.DropReason != "POLICY_DENIED" || pv.L4 != "TCP" {
		t.Errorf("verdict = %+v", pv)
	}
	if len(pv.DeniedBy) != 1 || pv.DeniedBy[0].Key() != "shop/deny-api" || pv.DeniedBy[0].Kind != "CiliumNetworkPolicy" {
		t.Errorf("deniedBy = %+v", pv.DeniedBy)
	}
	if e.Source.Name != "frontend-7d9" || e.Source.Workload != "frontend" || e.Destination.Port != 8080 || e.Destination.IP != "10.0.0.2" {
		t.Errorf("endpoints = %+v -> %+v", e.Source, e.Destination)
	}
	if !e.Timestamp.Equal(time.Unix(1_700_000_000, 5).UTC()) {
		t.Errorf("timestamp = %v", e.Timestamp)
	}
	if e.Response.Summary != "DROPPED: POLICY_DENIED by shop/deny-api" {
		t.Errorf("summary = %q", e.Response.Summary)
	}

	// A reserved identity (no pod) is named from its labels.
	var w []byte
	w = pbAppendBytes(w, 9, pbStr(nil, 4, "reserved:world"))
	f, err = decodeFlow(w)
	if err != nil {
		t.Fatal(err)
	}
	if got := f.dst.endpoint().Name; got != "world" {
		t.Errorf("world endpoint name = %q", got)
	}
}

func TestDecodeHubbleRejectsInvalidOrOversizedRecords(t *testing.T) {
	var names, labels, policies []byte
	for range 65 {
		names = pbStr(names, 13, "name.example")
		labels = pbStr(labels, 4, "k8s:app=sample")
		policies = pbAppendBytes(policies, 21001, testPolicy("NetworkPolicy", "shop", "allow"))
	}
	cases := map[string][]byte{
		"truncated nested field": {0x2a, 0x01, 0x0a},
		"wrong wire type":        pbAppendBytes(nil, 2, []byte{1}),
		"wrong nested wire type": pbAppendBytes(nil, 8, pbAppendVarint(nil, 3, 1)),
		"oversized string":       pbStr(nil, 11, strings.Repeat("x", 1025)),
		"too many names":         names,
		"too many labels":        pbAppendBytes(nil, 8, labels),
		"too many policies":      policies,
	}
	for name, flow := range cases {
		t.Run(name, func(t *testing.T) {
			if _, _, ok, err := decodeGetFlowsResponse(pbAppendBytes(nil, 1, flow)); ok || err == nil {
				t.Fatal("invalid Hubble record accepted")
			}
		})
	}
}

func TestHubbleRelayDoesNotFollowRedirects(t *testing.T) {
	var redirected atomic.Bool
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == hubbleGetFlowsPath {
			http.Redirect(w, r, "/other", http.StatusTemporaryRedirect)
			return
		}
		redirected.Store(true)
	}))
	ts.EnableHTTP2 = true
	ts.StartTLS()
	defer ts.Close()
	h, err := newHubbleClient(discardLogger(), HubbleOptions{Relay: strings.TrimPrefix(ts.URL, "https://"), TLS: true})
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ts.Certificate())
	h.client.Transport.(*http.Transport).TLSClientConfig.RootCAs = pool
	if err := h.stream(t.Context()); err == nil || !strings.Contains(err.Error(), "307") || redirected.Load() {
		t.Fatalf("expected the relay's redirect response without following it: %v", err)
	}
}

func TestPolicyCounterRetentionByteLimit(t *testing.T) {
	p := newPolicyStats(nil)
	first := api.PolicyRef{Name: "first"}
	p.observe(&api.PolicyVerdict{Verdict: "FORWARDED", AllowedBy: []api.PolicyRef{first}}, time.Now())
	for i := range 1200 {
		r := api.PolicyRef{Name: strings.Repeat("x", 1010) + strconv.Itoa(i)}
		p.observe(&api.PolicyVerdict{Verdict: "FORWARDED", AllowedBy: []api.PolicyRef{r}}, time.Now())
	}
	p.observe(&api.PolicyVerdict{Verdict: "FORWARDED", AllowedBy: []api.PolicyRef{first}}, time.Now())
	rows, _ := p.rows(t.Context(), t.Context())
	if len(rows) <= 1 || len(rows) >= 530 || rows[0].Name != "first" || rows[0].Allowed != 2 {
		t.Fatalf("got %d rows; byte-limited retention must still update existing counters", len(rows))
	}
}

func FuzzDecodeGetFlowsResponse(f *testing.F) {
	f.Add(pbAppendBytes(nil, 1, testFlow(1, ciliumMsgPolicyVerdict, 0, testPolicy("NetworkPolicy", "shop", "allow"), nil)))
	f.Add(pbAppendBytes(nil, 2, nil))
	f.Add([]byte{0x0a, 0x02, 0x2a, 0x01})
	f.Fuzz(func(t *testing.T, data []byte) {
		flow, node, ok, err := decodeGetFlowsResponse(data)
		if ok {
			if err != nil {
				t.Fatal(err)
			}
			if _, err := json.Marshal(flow.entry(node, 1)); err != nil {
				t.Fatalf("accepted flow cannot be encoded: %v", err)
			}
		}
	})
}

// End to end: the hub streams from a (fake) hubble-relay while a viewer is
// present, ingests the verdicts as filterable entries, counts them per
// policy, and exposes them on /api/policies.
func TestHubbleStreamEndToEnd(t *testing.T) {
	allow := testPolicy("CiliumNetworkPolicy", "shop", "allow-frontend")
	responses := [][]byte{
		pbAppendBytes(nil, 1, testFlow(1, ciliumMsgPolicyVerdict, 0, allow, nil)),
		pbAppendBytes(nil, 1, testFlow(1, ciliumMsgPolicyVerdict, 0, allow, nil)),
		pbAppendBytes(nil, 1, testFlow(2, ciliumMsgDrop, 133, nil, nil)), // default deny
		pbAppendBytes(nil, 2, []byte{}),                                  // node_status: ignored
	}
	gotReq := make(chan []byte, 1)
	addr := fakeRelay(t, responses, gotReq)

	s := New(discardLogger(), Options{Hubble: HubbleOptions{Relay: addr}})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.hubble.run(ctx)

	deadline := time.Now().Add(5 * time.Second)
	for s.hubble.flows.Load() < 3 {
		if time.Now().After(deadline) {
			t.Fatalf("no flows ingested; hubble status %+v", s.hubble.status())
		}
		time.Sleep(20 * time.Millisecond)
	}

	// The request asked to follow PolicyVerdict + Drop events.
	select {
	case req := <-gotReq:
		if string(req) != string(getFlowsRequest()) {
			t.Errorf("GetFlowsRequest = %x", req)
		}
	default:
		t.Error("relay saw no request message")
	}

	ts := httptest.NewServer(s.handler())
	defer ts.Close()
	res, err := http.Get(ts.URL + "/api/entries?filter=" + strings.ReplaceAll("policy.verdict == DROPPED", " ", "%20"))
	if err != nil {
		t.Fatal(err)
	}
	var entries []api.Entry
	_ = json.NewDecoder(res.Body).Decode(&entries)
	res.Body.Close()
	if len(entries) != 1 || entries[0].Policy.DropReason != "POLICY_DENIED" {
		t.Errorf("filtered entries = %+v", entries)
	}

	res, err = http.Get(ts.URL + "/api/policies")
	if err != nil {
		t.Fatal(err)
	}
	var body struct {
		Hubble   hubbleStatus `json:"hubble"`
		Policies []PolicyRow  `json:"policies"`
	}
	_ = json.NewDecoder(res.Body).Decode(&body)
	res.Body.Close()
	if !body.Hubble.Connected || body.Hubble.Flows != 3 {
		t.Errorf("hubble status = %+v", body.Hubble)
	}
	got := map[string]PolicyRow{}
	for _, p := range body.Policies {
		got[p.Key] = p
	}
	if p := got["shop/allow-frontend"]; p.Allowed != 2 || p.Kind != "CiliumNetworkPolicy" {
		t.Errorf("allow-frontend row = %+v", p)
	}
	if p := got[defaultDenyKey]; p.Denied != 1 || p.Kind != "implicit" {
		t.Errorf("default deny row = %+v", p)
	}
}

// The stream must not run while nobody is watching.
func TestHubbleIdleWithoutViewer(t *testing.T) {
	gotReq := make(chan []byte, 1)
	addr := fakeRelay(t, nil, gotReq)
	s := New(discardLogger(), Options{Hubble: HubbleOptions{Relay: addr}})
	s.lastViewer.Store(time.Now().Add(-time.Hour).UnixNano())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.hubble.run(ctx)
	select {
	case <-gotReq:
		t.Fatal("connected to hubble-relay with no viewer")
	case <-time.After(300 * time.Millisecond):
	}
	if st := s.hubble.status(); st.Streaming || st.Connected {
		t.Errorf("status = %+v, want idle", st)
	}
}

func TestHubbleAlwaysOnCountsCrossingsWithoutViewer(t *testing.T) {
	flow := testFlow(1, ciliumMsgPolicyVerdict, 0, nil, nil)
	flow = pbAppendBytes(flow, 9, testEndpoint("platform", "api-5c4", "api"))
	frame := pbAppendBytes(nil, 1, flow)
	addr := fakeRelay(t, [][]byte{frame}, make(chan []byte, 1))
	s := New(discardLogger(), Options{Hubble: HubbleOptions{Relay: addr, AlwaysOn: true}, Isolation: IsolationOptions{Enabled: true}})
	s.lastViewer.Store(time.Now().Add(-time.Hour).UnixNano())
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go s.hubble.run(ctx)
	k := crossingKey{src: "shop", dst: "platform", via: crossingDirect}
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	for {
		s.isolation.mu.Lock()
		n := s.isolation.series[k]
		s.isolation.mu.Unlock()
		if n > 0 && !s.viewerActive() {
			return
		}
		select {
		case <-ticker.C:
		case <-timer.C:
			t.Fatalf("no crossing counted without a viewer; Hubble status: %+v", s.hubble.status())
		}
	}
}

func TestPolicyFilterFields(t *testing.T) {
	e := &api.Entry{Protocol: api.ProtocolCilium, Policy: &api.PolicyVerdict{
		Verdict: "FORWARDED", Direction: "ingress", MatchType: "l3-l4",
		AllowedBy: []api.PolicyRef{{Namespace: "shop", Name: "allow-frontend"}},
	}}
	for expr, want := range map[string]bool{
		`policy.verdict == FORWARDED`:                               true,
		`policy.name == "shop/allow-frontend"`:                      true,
		`policy.direction == ingress`:                               true,
		`policy.matchType == "l3-l4"`:                               true,
		`protocol == cilium and policy.dropReason == POLICY_DENIED`: false,
	} {
		pred, err := CompileFilter(expr)
		if err != nil {
			t.Fatalf("%s: %v", expr, err)
		}
		if got := pred(e); got != want {
			t.Errorf("%s = %v, want %v", expr, got, want)
		}
	}
}
