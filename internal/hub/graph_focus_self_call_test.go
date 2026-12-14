package hub

import (
	"reflect"
	"testing"

	"github.com/pablocolson/k8shark/pkg/api"
)

func TestGraphFocusCandidatesWithSelfCall(t *testing.T) {
	one := api.Endpoint{Namespace: "one", Workload: "api"}
	two := api.Endpoint{Namespace: "two", Workload: "api"}
	entries := []*api.Entry{{Source: one, Destination: one}, {Source: one, Destination: two}}
	for _, tc := range []struct {
		name, focus, direction string
		wantEdges              int
		wantCandidates         []FocusCandidate
	}{
		{"inbound", "api", "inbound", 2, []FocusCandidate{{Label: "one/api", Count: 1}, {Label: "two/api", Count: 1}}},
		{"both", "api", "both", 2, []FocusCandidate{{Label: "one/api", Count: 2}, {Label: "two/api", Count: 1}}},
		{"outbound", "api", "outbound", 2, nil},
		{"qualified inbound", "one/api", "inbound", 1, nil},
		{"qualified outbound", "one/api", "outbound", 2, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			edges, candidates := buildGraph(entries, graphOptions{focus: tc.focus, direction: tc.direction})
			if len(edges) != tc.wantEdges || !reflect.DeepEqual(candidates, tc.wantCandidates) {
				t.Errorf("edges=%+v candidates=%+v, want %d edges and %+v", edges, candidates, tc.wantEdges, tc.wantCandidates)
			}
		})
	}
}
