package hub

import (
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/pablocolson/k8shark/pkg/api"
)

func TestWorkerReplacementClearsReportedCaptureState(t *testing.T) {
	for _, tc := range []struct {
		name  string
		stats api.WorkerStats
	}{
		{name: "tls", stats: api.WorkerStats{CaptureTLS: true, RingPackets: 42}},
		{name: "paused", stats: api.WorkerStats{CapturePaused: true, RingPackets: 42}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := New(discardLogger(), Options{})
			ts := httptest.NewServer(s.handler())
			defer ts.Close()
			old := dialWS(t, wsURL(ts.URL, "/ws/worker"), nil)
			defer old.Close()
			writeEnvelope(t, old, api.Envelope{Type: api.MsgHello, Hello: &api.Hello{Node: "node-a", Version: "old"}})
			writeEnvelope(t, old, api.Envelope{Type: api.MsgWorkerStats, WorkerStats: &tc.stats})
			waitFor(t, func() bool {
				rows := s.workerSnapshot()
				return len(rows) == 1 && rows[0].RingPackets == 42
			}, "old worker report")

			current := dialWS(t, wsURL(ts.URL, "/ws/worker"), nil)
			defer current.Close()
			writeEnvelope(t, current, api.Envelope{Type: api.MsgHello, Hello: &api.Hello{Node: "node-a", Version: "current"}})
			waitFor(t, func() bool {
				rows := s.workerSnapshot()
				return len(rows) == 1 && rows[0].Version == "current"
			}, "replacement hello")
			row := s.workerSnapshot()[0]
			if !row.Connected || row.CaptureLive || row.CaptureTLS || row.CapturePaused || row.RingPackets != 42 {
				t.Fatalf("replacement inherited capture state or lost counters: %+v", row)
			}

			// A second hello closes the old connection after its preceding report
			// has been processed, providing an ordering barrier for the assertion.
			writeEnvelope(t, old, api.Envelope{Type: api.MsgWorkerStats, WorkerStats: &api.WorkerStats{CaptureLive: true, CaptureTLS: true, CapturePaused: true, RingPackets: 99}})
			writeEnvelope(t, old, api.Envelope{Type: api.MsgHello, Hello: &api.Hello{Node: "node-a"}})
			_ = old.SetReadDeadline(time.Now().Add(3 * time.Second))
			if _, _, err := old.ReadMessage(); !websocket.IsCloseError(err, websocket.ClosePolicyViolation) {
				t.Fatalf("waiting for obsolete connection to close: %v", err)
			}
			row = s.workerSnapshot()[0]
			if !row.Connected || row.CaptureLive || row.CaptureTLS || row.CapturePaused || row.RingPackets != 42 {
				t.Fatalf("obsolete connection changed replacement state: %+v", row)
			}

			writeEnvelope(t, current, api.Envelope{Type: api.MsgWorkerStats, WorkerStats: &api.WorkerStats{CaptureLive: true, CaptureTLS: true, CapturePaused: true, RingPackets: 7}})
			waitFor(t, func() bool {
				rows := s.workerSnapshot()
				return len(rows) == 1 && rows[0].CaptureLive && rows[0].CaptureTLS && rows[0].CapturePaused && rows[0].RingPackets == 7
			}, "replacement worker report")
		})
	}
}
