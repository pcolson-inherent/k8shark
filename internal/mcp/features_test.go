package mcp

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestGetNamespaceFlows(t *testing.T) {
	enabled := `{"edges":[{"src":"a","dst":"b","expected":false},{"src":"a","dst":"c","expected":false},{"src":"b","dst":"c","expected":true}],` +
		`"namespaces":["a","b","c"],"coverage":{"enabled":true,"totalEdges":3},"inventory":{"ready":true}}`
	for _, tc := range []struct {
		name, body, wantQuery string
		args                  map[string]any
		wantEnabled           bool
		wantEdges             int
		wantTruncated         bool
	}{
		{name: "disabled", body: `{"edges":[],"namespaces":[],"coverage":{"enabled":false}}`, args: map[string]any{}},
		{name: "limited", body: enabled, wantEnabled: true, wantEdges: 2, wantTruncated: true,
			args:      map[string]any{"limit": 2, "unexpected_only": true, "since": "5m", "filter": "protocol == http"},
			wantQuery: "filter=protocol+%3D%3D+http&since=5m&unexpectedOnly=true"},
		{name: "all", body: enabled, wantEnabled: true, wantEdges: 3, args: map[string]any{"unexpected_only": false}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, ts := fakeHub(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/api/namespaces/flows" || r.URL.RawQuery != tc.wantQuery {
					t.Errorf("hub request %s", r.URL)
				}
				_, _ = io.WriteString(w, tc.body)
			}, "")
			defer ts.Close()
			m, isErr := callToolResult(t, s, "get_namespace_flows", tc.args)
			var got struct {
				Enabled   bool              `json:"enabled"`
				Edges     []json.RawMessage `json:"edges"`
				Truncated bool              `json:"truncated"`
				Reason    string            `json:"reason"`
				Coverage  map[string]any    `json:"coverage"`
			}
			text := resultText(t, m)
			if err := json.Unmarshal([]byte(text), &got); err != nil || isErr {
				t.Fatalf("isErr=%v %v %s", isErr, err, text)
			}
			if got.Enabled != tc.wantEnabled || len(got.Edges) != tc.wantEdges || got.Truncated != tc.wantTruncated {
				t.Errorf("got %s", text)
			}
			if !tc.wantEnabled && !strings.Contains(got.Reason, "disabled") {
				t.Errorf("disabled without reason: %s", text)
			}
			if tc.wantEnabled && got.Coverage["totalEdges"] != float64(3) {
				t.Errorf("coverage not relayed: %s", text)
			}
		})
	}
}

// TestGetNamespaceFlowsTotalEdges covers the hub's pre-cap totalEdges: the hub
// counts every matching edge before applying its own 500-edge cap, so
// truncation and the omitted count must come from coverage.totalEdges, not
// from the shortened array (issue #180). Older hubs without the field must
// keep the array-based behavior.
func TestGetNamespaceFlowsTotalEdges(t *testing.T) {
	edgesJSON := func(n int) string {
		var b strings.Builder
		b.WriteByte('[')
		for i := range n {
			if i > 0 {
				b.WriteByte(',')
			}
			fmt.Fprintf(&b, `{"src":"ns-a","dst":"ns-b","expected":false,"count":%d}`, n-i)
		}
		return b.String() + "]"
	}
	for _, tc := range []struct {
		name        string
		totalEdges  int // coverage.totalEdges; negative omits the field (older hub)
		sent        int // edges the hub actually returned (≤ 500)
		limit       int
		wantEdges   int
		wantTotal   int
		wantTrunc   bool
		wantOmitted int // "N more omitted" in the note; 0 = no note
		wantNarrow  bool
	}{
		{name: "below hub cap", totalEdges: 3, sent: 3, limit: 2, wantEdges: 2, wantTotal: 3, wantTrunc: true, wantOmitted: 1},
		{name: "at hub cap", totalEdges: 500, sent: 500, limit: 2, wantEdges: 2, wantTotal: 500, wantTrunc: true, wantOmitted: 498},
		{name: "above hub cap", totalEdges: 650, sent: 500, limit: 2, wantEdges: 2, wantTotal: 650, wantTrunc: true, wantOmitted: 648, wantNarrow: true},
		// The issue's regression: at limit 500 the old projection reported
		// truncated=false even though the hub had already omitted 150 edges.
		{name: "max limit above hub cap", totalEdges: 650, sent: 500, limit: 500, wantEdges: 500, wantTotal: 650, wantTrunc: true, wantOmitted: 150, wantNarrow: true},
		{name: "older hub without totalEdges", totalEdges: -1, sent: 3, limit: 2, wantEdges: 2, wantTotal: 3, wantTrunc: true, wantOmitted: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cov := `{"enabled":true`
			if tc.totalEdges >= 0 {
				cov += fmt.Sprintf(`,"totalEdges":%d`, tc.totalEdges)
			}
			body := `{"edges":` + edgesJSON(tc.sent) + `,"namespaces":["ns-a"],"coverage":` + cov + `,"inventory":{"ready":true}}`
			s, ts := fakeHub(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/api/namespaces/flows" {
					t.Errorf("hub request %s", r.URL)
				}
				_, _ = io.WriteString(w, body)
			}, "")
			defer ts.Close()
			m, isErr := callToolResult(t, s, "get_namespace_flows", map[string]any{"limit": tc.limit})
			var got struct {
				Edges      []json.RawMessage `json:"edges"`
				TotalEdges int               `json:"totalEdges"`
				Truncated  bool              `json:"truncated"`
				Note       string            `json:"note"`
			}
			text := resultText(t, m)
			if err := json.Unmarshal([]byte(text), &got); err != nil || isErr {
				t.Fatalf("isErr=%v %v %s", isErr, err, text)
			}
			if len(got.Edges) != tc.wantEdges || got.TotalEdges != tc.wantTotal || got.Truncated != tc.wantTrunc {
				t.Errorf("edges=%d totalEdges=%d truncated=%t, want %d/%d/%t: %s",
					len(got.Edges), got.TotalEdges, got.Truncated, tc.wantEdges, tc.wantTotal, tc.wantTrunc, text)
			}
			if tc.wantOmitted > 0 {
				want := fmt.Sprintf("%d more omitted", tc.wantOmitted)
				if !strings.Contains(got.Note, want) {
					t.Errorf("note %q missing %q", got.Note, want)
				}
				if tc.wantNarrow && !strings.Contains(got.Note, "narrow the filter") {
					t.Errorf("note %q does not recommend narrowing the filter", got.Note)
				}
			} else if got.Note != "" {
				t.Errorf("unexpected note %q", got.Note)
			}
		})
	}
}

func TestGetAppSecStatus(t *testing.T) {
	for _, tc := range []struct{ body, want string }{
		{`{"enabled":false,"mirrored":0,"dropped":0}`, "disabled on the hub"},
		{`{"enabled":true,"endpoint":"http://crowdsec:7422/","mirrored":4,"verdicts":{"ban":1}}`, `"ban": 1`},
	} {
		s, ts := fakeHub(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/api/appsec" {
				t.Errorf("path %s", r.URL.Path)
			}
			_, _ = io.WriteString(w, tc.body)
		}, "")
		m, isErr := callToolResult(t, s, "get_appsec_status", nil)
		ts.Close()
		if text := resultText(t, m); isErr || !strings.Contains(text, tc.want) {
			t.Errorf("isErr=%v text=%s, want %q", isErr, text, tc.want)
		}
	}
}
