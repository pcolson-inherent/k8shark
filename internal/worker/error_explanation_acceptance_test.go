package worker

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/pablocolson/k8shark/internal/hub"
	"github.com/pablocolson/k8shark/pkg/api"
)

// Synthetic incident "checkout-502" (TEST-NET-1 addresses, no bodies, no
// credentials). The hub-side half of the same incident lives in
// internal/hub/error_explanation_acceptance_test.go with the same identities.
const (
	incidentTrace   = "4bf92f3577b34da6a3ce929d0e0e4736"
	incidentNode    = "node-a"
	incidentClient  = "192.0.2.10"
	incidentProxy   = "192.0.2.20"
	incidentBackend = "192.0.2.30"
	incidentOther   = "192.0.2.40" // shares the trace but is not the proxy
	incidentOrders  = "192.0.2.50" // HTTP 500 service, no network evidence
)

func incidentFlows(client string, clientPort int, server string, serverPort int) (reqNet, reqTr, respNet, respTr gopacket.Flow) {
	c, s := layers.NewIPEndpoint(net.ParseIP(client).To4()), layers.NewIPEndpoint(net.ParseIP(server).To4())
	cp, sp := layers.NewTCPPortEndpoint(layers.TCPPort(clientPort)), layers.NewTCPPortEndpoint(layers.TCPPort(serverPort))
	reqNet, _ = gopacket.FlowFromEndpoints(c, s)
	reqTr, _ = gopacket.FlowFromEndpoints(cp, sp)
	respNet, _ = gopacket.FlowFromEndpoints(s, c)
	respTr, _ = gopacket.FlowFromEndpoints(sp, cp)
	return
}

// TestAcceptanceErrorExplanationWorkerToHub drives the inline explanation
// end to end without a cluster: real HTTP bytes and TCP segment metadata go
// through the worker pipeline, the worker sink streams the entries over the
// hub's /ws/worker WebSocket, and GET /api/entry/{id}/explanation is read
// from the running hub.
//
//  1. An observed HTTP 500 with no linked downstream leg: no network cause.
//  2. A proxy 502 whose downstream leg (same trace, from the proxy IP) was
//     left unpaired after the backend's RST, which the leg carries in its own
//     L4 snapshot: one candidate reset. A reset on another source sharing the
//     trace is excluded.
func TestAcceptanceErrorExplanationWorkerToHub(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	hubDone := make(chan error, 1)
	go func() {
		hubDone <- hub.New(discardLogger(), hub.Options{APIToken: "read-fixture", WorkerToken: "worker-fixture"}).Run(ctx, addr)
	}()
	defer func() {
		cancel()
		if err := <-hubDone; err != nil {
			t.Errorf("hub: %v", err)
		}
	}()
	base := "http://" + addr
	client := &http.Client{Timeout: time.Second}
	get := func(t *testing.T, path string, out any) int {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, base+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer read-fixture")
		res, err := client.Do(req)
		if err != nil {
			t.Fatalf("get %s: %v", path, err)
		}
		defer res.Body.Close()
		if out != nil && res.StatusCode == http.StatusOK {
			if err := json.NewDecoder(res.Body).Decode(out); err != nil {
				t.Fatalf("decode %s: %v", path, err)
			}
		}
		return res.StatusCode
	}
	waitUntil := func(what string, ok func() bool) {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); !ok(); time.Sleep(20 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for %s", what)
			}
		}
	}
	waitUntil("hub to listen", func() bool {
		conn, err := net.DialTimeout("tcp", addr, time.Second)
		if err != nil {
			return false
		}
		conn.Close()
		return true
	})

	s := newSink("ws://"+addr+"/ws/worker", "worker-fixture", incidentNode, discardLogger())
	sinkDone := make(chan struct{})
	go func() { s.run(ctx); close(sinkDone) }()
	defer func() {
		cancel()
		<-sinkDone
	}()
	p := newPipeline(s, incidentNode, "192.0.2.1", discardLogger())
	traceparent := "traceparent: 00-" + incidentTrace + "-00f067aa0ba902b7-01\r\n"

	// (1) orders: HTTP 500, no correlation header, nothing downstream.
	rNet, rTr, sNet, sTr := incidentFlows(incidentClient, 41500, incidentOrders, 8080)
	p.consumeHTTP(rNet, rTr, strings.NewReader("GET /orders HTTP/1.1\r\nHost: orders\r\n\r\n"))
	p.consumeHTTP(sNet, sTr, strings.NewReader("HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n"))

	// (2) client -> proxy: the 502 the user selects.
	rNet, rTr, sNet, sTr = incidentFlows(incidentClient, 41000, incidentProxy, 8080)
	p.consumeHTTP(rNet, rTr, strings.NewReader("GET /checkout HTTP/1.1\r\nHost: checkout\r\n"+traceparent+"\r\n"))
	p.consumeHTTP(sNet, sTr, strings.NewReader("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"))

	// A downstream request answered only by a server RST, then retired by gc
	// while its connection state (and thus its L4 snapshot) is still tracked.
	resetLeg := func(client string, port int) {
		reqNet, reqTr, respNet, respTr := incidentFlows(client, port, incidentBackend, 9090)
		now := time.Now()
		p.trackTCP(reqNet, reqTr, mkTCP(1000, true, false, false, 64240, 0), 60, now, l4meta{})
		p.trackTCP(respNet, respTr, mkTCP(5000, true, true, false, 64240, 0), 60, now, l4meta{})
		p.consumeHTTP(reqNet, reqTr, strings.NewReader("GET /checkout HTTP/1.1\r\nHost: payments\r\n"+traceparent+"\r\n"))
		p.trackTCP(reqNet, reqTr, mkTCP(1001, false, true, false, 64240, 80), 134, now, l4meta{})
		p.trackTCP(respNet, respTr, &layers.TCP{Seq: 5001, ACK: true, RST: true}, 54, now, l4meta{})
		// Live capture stamps the request with its first wire byte; a plain
		// reader has no wire timing, so record it here before simulating the
		// 30s wait, or the entry would be dated by the simulated expiry.
		key := connKey(reqNet, reqTr)
		p.mu.Lock()
		pr := p.conns[key].reqs[0]
		pr.wireStart, pr.ts = now, now.Add(-unansweredTimeout-time.Second)
		p.mu.Unlock()
	}
	resetLeg(incidentOther, 43000) // unrelated: same trace, not from the proxy
	p.gc()

	find := func(t *testing.T, filter string) []api.Entry {
		t.Helper()
		var entries []api.Entry
		if code := get(t, "/api/entries?filter="+url.QueryEscape(filter), &entries); code != http.StatusOK {
			t.Fatalf("list entries for %q: HTTP %d", filter, code)
		}
		return entries
	}
	waitUntil("first three HTTP entries at the hub", func() bool { return len(find(t, `protocol == http`)) == 3 })
	explain := func(t *testing.T, id string) (int, map[string]any) {
		t.Helper()
		var got map[string]any
		code := get(t, "/api/entry/"+url.PathEscape(id)+"/explanation", &got)
		return code, got
	}
	one := func(t *testing.T, filter string) api.Entry {
		t.Helper()
		got := find(t, filter)
		if len(got) != 1 {
			t.Fatalf("%s matched %d entries: %+v", filter, len(got), got)
		}
		return got[0]
	}

	t.Run("http 500 without network cause", func(t *testing.T) {
		e := one(t, `response.status == 500`)
		code, got := explain(t, e.ID)
		if code != http.StatusOK || got["statusCode"] != float64(500) || got["backendReset"] != nil {
			t.Fatalf("explanation %d %v", code, got)
		}
	})

	unrelated := one(t, `src.ip == "`+incidentOther+`"`)
	if unrelated.Pairing != api.PairingUnpairedRequest || unrelated.L4 == nil ||
		!strings.Contains(unrelated.L4.ServerTCPFlags, "RST") || unrelated.TraceID != incidentTrace {
		t.Fatalf("unrelated leg did not carry its server RST: %+v", unrelated)
	}
	anchor := one(t, `response.status == 502`)
	if anchor.TraceID != incidentTrace || anchor.Destination.IP != incidentProxy || anchor.Node != incidentNode {
		t.Fatalf("502 anchor identity %+v", anchor)
	}

	t.Run("proxy 502 excludes a reset from another source", func(t *testing.T) {
		code, got := explain(t, anchor.ID)
		if code != http.StatusOK || got["statusCode"] != float64(502) || got["backendReset"] != nil {
			t.Fatalf("explanation %d %v", code, got)
		}
	})

	resetLeg(incidentProxy, 42000)
	p.gc()
	proxyFilter := `src.ip == "` + incidentProxy + `"`
	waitUntil("linked downstream leg at the hub", func() bool { return len(find(t, proxyFilter)) == 1 })
	leg := one(t, proxyFilter)
	if leg.Pairing != api.PairingUnpairedRequest || leg.L4 == nil || !strings.Contains(leg.L4.ServerTCPFlags, "RST") {
		t.Fatalf("linked leg lost its own L4 snapshot: %+v", leg)
	}
	if got := find(t, `protocol == tcp`); len(got) != 0 {
		t.Fatalf("worker emitted a generic TCP flow for an L7 connection: %+v", got)
	}

	t.Run("proxy 502 with linked downstream server reset", func(t *testing.T) {
		code, got := explain(t, anchor.ID)
		reset, _ := got["backendReset"].(string)
		at, err := time.Parse(time.RFC3339Nano, reset)
		if code != http.StatusOK || err != nil || !at.Equal(leg.Timestamp) {
			t.Fatalf("explanation %d %v, want backendReset %s", code, got, leg.Timestamp)
		}
		raw, err := json.Marshal(got)
		if err != nil {
			t.Fatal(err)
		}
		for _, private := range []string{incidentTrace, "192.0.2.", "/checkout"} {
			if strings.Contains(string(raw), private) {
				t.Fatalf("explanation leaked %q: %s", private, raw)
			}
		}
		if got["cause"] != nil {
			t.Fatalf("reset evidence was reported as a cause: %s", raw)
		}
	})
}
