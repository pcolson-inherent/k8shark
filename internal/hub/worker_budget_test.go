package hub

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/pablocolson/k8shark/pkg/api"
)

// A worker's budget report reaches /api/workers and, per node, /metrics.
func TestE2EWorkerBudgetStats(t *testing.T) {
	s := New(discardLogger(), Options{})
	ts := httptest.NewServer(s.handler())
	defer ts.Close()

	conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(ts.URL, "http")+"/ws/worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for _, env := range []api.Envelope{
		{Type: api.MsgHello, Hello: &api.Hello{Node: "node-a"}},
		{Type: api.MsgWorkerStats, WorkerStats: &api.WorkerStats{
			Node: "node-a", PendingBytesHighWater: 11, PendingBudgetDrops: 22,
			QueueBytesHighWater: 33, QueueBudgetDrops: 44,
		}},
	} {
		if err := conn.WriteJSON(env); err != nil {
			t.Fatal(err)
		}
	}

	want := []string{
		`k8shark_worker_pending_bytes_high_water{node="node-a"} 11`,
		`k8shark_worker_pending_budget_drops_total{node="node-a"} 22`,
		`k8shark_worker_queue_bytes_high_water{node="node-a"} 33`,
		`k8shark_worker_queue_budget_drops_total{node="node-a"} 44`,
		"# TYPE k8shark_worker_pending_bytes_high_water gauge",
		"# TYPE k8shark_worker_queue_budget_drops_total counter",
	}
	var body string
	deadline := time.Now().Add(2 * time.Second)
	for {
		rec := httptest.NewRecorder()
		s.handler().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
		body = rec.Body.String()
		if strings.Contains(body, want[0]) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("stats never reached /metrics:\n%s", body)
		}
		time.Sleep(5 * time.Millisecond)
	}
	for _, line := range want {
		if !strings.Contains(body, line) {
			t.Errorf("/metrics is missing %q", line)
		}
	}
	if got := s.workerSnapshot(); len(got) != 1 || got[0].QueueBudgetDrops != 44 || got[0].PendingBytesHighWater != 11 {
		t.Errorf("/api/workers snapshot = %+v", got)
	}
}
