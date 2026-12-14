package hub

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gorilla/websocket"
	"github.com/pablocolson/k8shark/pkg/api"
)

func TestRegisteredWorkerStats(t *testing.T) {
	for _, closeReplacementFirst := range []bool{false, true} {
		t.Run(fmt.Sprintf("replacement-first=%t", closeReplacementFirst), func(t *testing.T) {
			s := New(discardLogger(), Options{})
			ts := httptest.NewServer(s.handler())
			defer ts.Close()
			connect := func() *websocket.Conn {
				c := dialWS(t, wsURL(ts.URL, "/ws/worker"), nil)
				t.Cleanup(func() { _ = c.Close() })
				return c
			}
			check := func(want int) {
				t.Helper()
				rec := httptest.NewRecorder()
				s.handleStats(rec, httptest.NewRequest(http.MethodGet, "/api/stats", nil))
				var stats api.Stats
				if err := json.Unmarshal(rec.Body.Bytes(), &stats); err != nil || stats.Workers != want {
					t.Fatalf("REST stats = %+v, err %v; want %d workers", stats, err, want)
				}
				var env api.Envelope
				if err := json.Unmarshal(s.statsBytes(), &env); err != nil || env.Stats == nil || env.Stats.Workers != want {
					t.Fatalf("dashboard stats = %+v, err %v; want %d workers", env.Stats, err, want)
				}
				rec = httptest.NewRecorder()
				s.handleMetrics(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
				if !strings.Contains(rec.Body.String(), fmt.Sprintf("\nk8shark_hub_workers %d\n", want)) {
					t.Fatalf("metrics missing worker count %d: %s", want, rec.Body.String())
				}
			}
			register := func(c *websocket.Conn, node, version string) {
				writeEnvelope(t, c, api.Envelope{Type: api.MsgHello, Hello: &api.Hello{Node: node, Version: version}})
				waitFor(t, func() bool {
					for _, row := range s.workerSnapshot() {
						if row.Node == node && row.Connected && row.Version == version {
							return true
						}
					}
					return false
				}, "worker registration")
			}
			old := connect()
			waitFor(t, func() bool { return atomic.LoadInt32(&s.workerCount) == 1 }, "pending socket")
			check(0)
			register(old, "node-a", "old")
			check(1)
			current := connect()
			register(current, "node-a", "current")
			check(1)
			other := connect()
			register(other, "node-b", "other")
			check(2)
			first, second := old, current
			if closeReplacementFirst {
				first, second = current, old
			}
			_ = first.Close()
			waitFor(t, func() bool { return atomic.LoadInt32(&s.workerCount) == 2 }, "first handler to return")
			if closeReplacementFirst {
				check(1)
			} else {
				check(2)
			}
			_ = second.Close()
			waitFor(t, func() bool { return atomic.LoadInt32(&s.workerCount) == 1 }, "second handler to return")
			check(1)
			_ = other.Close()
			waitFor(t, func() bool { return atomic.LoadInt32(&s.workerCount) == 0 }, "last handler to return")
			check(0)
		})
	}
}
