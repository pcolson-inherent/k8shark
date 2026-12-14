package mcp

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/pablocolson/k8shark/pkg/api"
)

func TestServiceGraphInboundSelfCallAmbiguityAgainstHub(t *testing.T) {
	base := startRealHub(t)
	one := api.Endpoint{Namespace: "one", Workload: "api"}
	two := api.Endpoint{Namespace: "two", Workload: "api"}
	now := time.Now()
	feedWorker(t, base, []*api.Entry{
		{ID: "self", Timestamp: now, Protocol: api.ProtocolHTTP, Source: one, Destination: one},
		{ID: "cross", Timestamp: now, Protocol: api.ProtocolHTTP, Source: one, Destination: two},
	})
	s := New(base, "", false, discardLogger())
	m, isErr := callToolResult(t, s, "get_service_graph", map[string]any{"focus": "api", "direction": "inbound"})
	text := resultText(t, m)
	if isErr {
		t.Fatalf("tool error: %s", text)
	}
	var out struct {
		Ambiguous bool `json:"ambiguous"`

		Candidates []struct {
			Label string `json:"label"`
			Count int64  `json:"count"`
		} `json:"candidates"`
		Edges []json.RawMessage `json:"edges"`
	}
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatalf("decode: %v: %s", err, text)
	}
	if !out.Ambiguous || len(out.Edges) != 0 || len(out.Candidates) != 2 || out.Candidates[0].Label != "one/api" || out.Candidates[0].Count != 1 || out.Candidates[1].Label != "two/api" || out.Candidates[1].Count != 1 {
		t.Fatalf("unexpected result: %s", text)
	}
}
