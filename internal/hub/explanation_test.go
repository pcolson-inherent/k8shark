package hub

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/pablocolson/k8shark/pkg/api"
)

func TestEntryExplanation(t *testing.T) {
	s := New(slog.Default(), Options{APIToken: "read-token"})
	h := s.handler()
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	proxy := api.Endpoint{IP: "10.0.0.1", Port: 443}
	caller := api.Endpoint{IP: proxy.IP, Port: 34567}
	backend := api.Endpoint{IP: "10.0.0.2", Port: 8080}
	s.store.add(&api.Entry{ID: "500", Protocol: api.ProtocolHTTP, Timestamp: at,
		Response: api.Payload{StatusCode: 500, Body: "private-body"}})
	s.store.add(&api.Entry{ID: "502", Protocol: api.ProtocolHTTP, StatusCode: 502,
		Timestamp: at, TraceID: "private-trace", Destination: proxy})
	// A separate TCP entry on the downstream tuple is never live evidence: the
	// worker does not emit generic flows for L7-dissected connections.
	s.store.add(&api.Entry{ID: "tcp", Protocol: api.ProtocolTCP, Timestamp: at,
		Node: "n1", Source: caller, Destination: backend,
		L4: &api.L4Info{ServerTCPFlags: "ACK,RST", DurationMs: 2000}})
	// Legs that must not correlate: another trace, another source, a client-only reset.
	s.store.add(&api.Entry{ID: "other-trace", Protocol: api.ProtocolHTTP, Timestamp: at,
		TraceID: "private-other", Node: "n1", Source: caller, Destination: backend,
		Pairing: api.PairingUnpairedRequest, L4: &api.L4Info{ServerTCPFlags: "ACK,RST"}})
	s.store.add(&api.Entry{ID: "other-source", Protocol: api.ProtocolHTTP, Timestamp: at,
		TraceID: "private-trace", Node: "n1", Source: api.Endpoint{IP: "10.0.0.9", Port: 34567}, Destination: backend,
		Pairing: api.PairingUnpairedRequest, L4: &api.L4Info{ServerTCPFlags: "ACK,RST"}})
	s.store.add(&api.Entry{ID: "client-reset", Protocol: api.ProtocolHTTP, Timestamp: at,
		TraceID: "private-trace", Node: "n1", Source: caller, Destination: backend,
		Pairing: api.PairingUnpairedRequest, L4: &api.L4Info{ClientTCPFlags: "ACK,RST", ServerTCPFlags: "SYN,ACK"}})
	// The live shape: the downstream request left unpaired when the backend
	// reset the connection, carrying the server RST in its own L4 snapshot.
	leg := api.Entry{ID: "pending", Protocol: api.ProtocolHTTP, Timestamp: at.Add(time.Second),
		TraceID: "private-trace", Node: "n1", Source: caller, Destination: backend,
		Pairing: api.PairingUnpairedRequest, L4: &api.L4Info{ServerTCPFlags: "SYN,ACK,RST"}}
	late := leg
	late.ID = "late"
	late.Timestamp = at.Add(explanationWindow + time.Second)
	s.store.add(&late)

	get := func(id string, auth bool, status int) errorExplanation {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/entry/"+id+"/explanation", nil)
		if auth {
			req.Header.Set("Authorization", "Bearer read-token")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != status {
			t.Fatalf("status = %d, want %d: %s", rec.Code, status, rec.Body.String())
		}
		var result errorExplanation
		if status == http.StatusOK {
			raw := rec.Body.String()
			if strings.Contains(raw, "private-") || strings.Contains(raw, "10.0.0.") {
				t.Fatalf("unexpected evidence payload: %s", raw)
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
		}
		return result
	}
	get("500", false, http.StatusUnauthorized)
	get("expired", true, http.StatusNotFound)
	if got := get("500", true, http.StatusOK); got.StatusCode != 500 || got.BackendReset != nil {
		t.Fatalf("HTTP 500 explanation = %+v", got)
	}
	if got := get("502", true, http.StatusOK); got.BackendReset != nil {
		t.Fatal("unrelated reset was included")
	}
	leg.ID = "linked"
	s.store.add(&leg)
	if got := get("502", true, http.StatusOK); got.StatusCode != 502 || got.BackendReset == nil ||
		!got.BackendReset.Equal(leg.Timestamp) {
		t.Fatalf("linked HTTP 502 explanation = %+v", got)
	}
	get("linked", true, http.StatusBadRequest)
}
