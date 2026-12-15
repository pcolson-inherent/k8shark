package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
)

func TestHubURLBearerTransport(t *testing.T) {
	for _, tt := range []struct {
		url           string
		authenticated bool
		wantErr       bool
	}{
		{"http://localhost:8898", true, false},
		{"http://[::1]:8898", true, false},
		{"https://hub.example.org/proxy", true, false},
		{"http://hub.example.org", false, false},
		{"http://hub.example.org", true, true},
		{"https://user:fixture@hub.example.org", false, true},
		{"https://hub.example.org?token=fixture", false, true},
	} {
		if err := ValidateHubURL(tt.url, tt.authenticated); (err != nil) != tt.wantErr {
			t.Errorf("URL %s, auth %t: err=%v, want error %t", tt.url, tt.authenticated, err, tt.wantErr)
		}
	}
}

func TestHubClientDoesNotFollowRedirect(t *testing.T) {
	hits := make(chan struct{}, 1)
	hub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/other" {
			hits <- struct{}{}
			return
		}
		http.Redirect(w, r, "/other", http.StatusTemporaryRedirect)
	}))
	defer hub.Close()
	s := New(hub.URL, "fixture", false, discardLogger())
	_, status, err := s.get(t.Context(), "/api/stats")
	if err != nil || status != http.StatusTemporaryRedirect || len(hits) != 0 {
		t.Fatalf("status=%d redirected=%t error=%v", status, len(hits) > 0, err)
	}
}

func TestPcapRejectsNonPositiveLimits(t *testing.T) {
	hits := make(chan struct{}, 2)
	hub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits <- struct{}{}
		http.Error(w, "must not reach hub", http.StatusBadRequest)
	}))
	defer hub.Close()
	s := New(hub.URL, "", true, discardLogger())
	for _, args := range []string{`{"limit":0}`, `{"limit":-1}`} {
		resp := s.dispatch(t.Context(), rpcRequest{Method: "tools/call", ID: json.RawMessage("1"),
			Params: json.RawMessage(`{"name":"export_pcap","arguments":` + args + `}`)})
		body, err := json.Marshal(resp)
		if err != nil || !bytes.Contains(body, []byte("at least 1")) {
			t.Errorf("%s: expected positive-limit error, got %s (%v)", args, body, err)
		}
	}
	if len(hits) != 0 {
		t.Fatal("invalid limits reached the hub")
	}
}

func TestStdioRejectsOversizeLine(t *testing.T) {
	line := `{"jsonrpc":"2.0","id":42,"method":"ping","padding":"` + strings.Repeat("x", 1<<20) + `"}` + "\n"
	s := New("http://hub.invalid", "", false, discardLogger())
	var output bytes.Buffer
	if err := s.serve(t.Context(), strings.NewReader(line), &output); err == nil {
		t.Error("wanted input size error")
	}
	if strings.Contains(output.String(), `"id":42`) {
		t.Error("oversized request was processed")
	}
}

func TestMCPRejectsOversizedHubResponse(t *testing.T) {
	hub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"totalEntries":0,"padding":"`)
		chunk := strings.Repeat("x", 64<<10)
		for range 260 {
			if _, err := io.WriteString(w, chunk); err != nil {
				return
			}
		}
		_, _ = io.WriteString(w, `"}`)
	}))
	defer hub.Close()
	s := New(hub.URL, "", false, discardLogger())
	resp := s.dispatch(t.Context(), rpcRequest{Method: "tools/call", ID: json.RawMessage("1"),
		Params: json.RawMessage(`{"name":"get_stats"}`)})
	body, err := json.Marshal(resp)
	if err != nil || !bytes.Contains(body, []byte("response exceeds")) {
		t.Fatalf("want bounded response error, got %s (%v)", body, err)
	}
}

// MCP-7: initialize returns a non-empty instructions field steering an agent
// toward the cheap aggregate tools before raw entries.
func TestInitializeIncludesInstructions(t *testing.T) {
	s := New("http://hub.invalid", "", false, discardLogger())
	resp := s.dispatch(context.Background(), rpcRequest{Method: "initialize", ID: json.RawMessage("1")})
	if resp.Error != nil {
		t.Fatalf("initialize returned an error: %+v", resp.Error)
	}
	result, ok := resp.Result.(map[string]any)
	if !ok {
		t.Fatalf("result type = %T, want map[string]any", resp.Result)
	}
	instructions, _ := result["instructions"].(string)
	if instructions == "" {
		t.Fatal("initialize result has no instructions")
	}
	if !strings.Contains(instructions, "get_stats") {
		t.Errorf("instructions = %q, want it to mention get_stats", instructions)
	}
}

// MCP-7: every tool is annotated readOnlyHint=true except start_pcap, the one
// tool that changes state.
func TestToolDefsReadOnlyHintExceptStartPcap(t *testing.T) {
	s := New("http://hub.invalid", "", true, discardLogger())
	defs := s.toolDefs()

	seenStartPcap := false
	for _, d := range defs {
		if d.Annotations == nil {
			t.Errorf("tool %q has no annotations", d.Name)
			continue
		}
		if d.Name == "start_pcap" {
			seenStartPcap = true
			if d.Annotations.ReadOnlyHint {
				t.Errorf("start_pcap readOnlyHint = true, want false (it mutates capture state)")
			}
			continue
		}
		if !d.Annotations.ReadOnlyHint {
			t.Errorf("tool %q readOnlyHint = false, want true", d.Name)
		}
	}
	if !seenStartPcap {
		t.Fatal("start_pcap not registered with allowCapture=true")
	}
}

func TestReadToolsRelayHubQueries(t *testing.T) {
	const filter = `protocol == "http" and dst.namespace == "shop"`
	const fields = `{"fields":[{"name":"dst.namespace","type":"string","operators":["==","in"],"values":[` +
		`{"value":"a","count":10},{"value":"b","count":9},{"value":"c","count":8},{"value":"d","count":7},` +
		`{"value":"e","count":6},{"value":"f","count":5},{"value":"g","count":4},{"value":"h","count":3},` +
		`{"value":"i","count":2},{"value":"j","count":1}]},` +
		`{"name":"http.method","type":"enum","operators":["=="],"values":[{"value":"GET","count":1}]},` +
		`{"name":"request.path","type":"freetext","operators":["contains"]}]}`
	for _, tc := range []struct {
		name, tool, path string
		args             map[string]any
		query            url.Values
		hubBody, want    string
	}{
		{
			name: "summary with arguments", tool: "get_traffic_summary", path: "/api/summary",
			args:    map[string]any{"group_by": "namespace", "filter": filter, "since": "15m", "until": "5m", "limit": 4},
			query:   url.Values{"groupBy": {"namespace"}, "filter": {filter}, "since": {"15m"}, "until": {"5m"}, "limit": {"4"}},
			hubBody: `{"groupBy":"namespace","total":1,"totalContributions":2,"groupCountMode":"distinctEndpoints","groups":[{"key":"shop","count":1}]}`,
		},
		{
			name: "summary defaults", tool: "get_traffic_summary", path: "/api/summary",
			query: url.Values{"limit": {"25"}}, hubBody: `{"groupBy":"workload","groups":[]}`,
		},
		{
			name: "timeline with arguments", tool: "get_timeline", path: "/api/timeline",
			args:    map[string]any{"filter": filter, "since": "15m", "until": "1m", "bucket_seconds": 30},
			query:   url.Values{"filter": {filter}, "since": {"15m"}, "until": {"1m"}, "bucket": {"30"}, "endExclusive": {"true"}},
			hubBody: `{"bucketSeconds":30,"buckets":[{"start":"2026-03-10T12:00:00Z","entries":12,"errors":2}]}`,
		},
		{
			name: "timeline defaults", tool: "get_timeline", path: "/api/timeline",
			query: url.Values{"endExclusive": {"true"}}, hubBody: `{"bucketSeconds":60,"buckets":[]}`,
		},
		{
			name: "workers", tool: "get_workers", path: "/api/workers",
			query: url.Values{}, hubBody: `[{"node":"node-a","connected":true,"capturePaused":false}]`,
		},
		{
			name: "fields", tool: "list_filter_fields", path: "/api/fields",
			query: url.Values{}, hubBody: fields,
			want: `[{"name":"dst.namespace","type":"string","operators":["==","in"],"values":["a","b","c","d","e","f","g","h"]},` +
				`{"name":"http.method","type":"enum","operators":["=="],"values":["GET"]},` +
				`{"name":"request.path","type":"freetext","operators":["contains"]}]`,
		},
		{
			name: "namespaces", tool: "list_namespaces", path: "/api/summary",
			query:   url.Values{"groupBy": {"namespace"}, "limit": {"200"}},
			hubBody: `{"groupBy":"namespace","groups":[{"key":"shop","count":1}]}`,
		},
		{
			name: "workloads", tool: "list_workloads", path: "/api/summary",
			query:   url.Values{"groupBy": {"workload"}, "limit": {"200"}},
			hubBody: `{"groupBy":"workload","groups":[{"key":"shop/api","count":1}]}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, ts := fakeHub(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != tc.path || !reflect.DeepEqual(r.URL.Query(), tc.query) {
					t.Errorf("hub request = %s %s, want GET %s query %v", r.Method, r.URL, tc.path, tc.query)
				}
				_, _ = w.Write([]byte(tc.hubBody))
			}, "")
			defer ts.Close()

			m, isErr := callToolResult(t, s, tc.tool, tc.args)
			text := resultText(t, m)
			if isErr {
				t.Fatalf("tool returned an error: %s", text)
			}
			expected := tc.want
			if expected == "" {
				expected = tc.hubBody
			}
			var got, want any
			if err := json.Unmarshal([]byte(expected), &want); err != nil {
				t.Fatalf("invalid expected JSON: %v", err)
			}
			if err := json.Unmarshal([]byte(text), &got); err != nil || !reflect.DeepEqual(got, want) {
				t.Errorf("tool result = %s, decode=%v; want %s", text, err, expected)
			}
		})
	}
}

func TestTrafficSummaryRankingArgs(t *testing.T) {
	hub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if r.URL.Path != "/api/summary" || q.Get("sort") != "p95" ||
			q.Get("order") != "asc" || q.Get("minCount") != "4" || q.Get("since") != "15m" {
			t.Errorf("unexpected request %s", r.URL)
		}
		_, _ = io.WriteString(w, `{"groups":[],"totalGroups":0,"truncated":false}`)
	}))
	defer hub.Close()
	m, isErr := callToolResult(t, New(hub.URL, "", false, discardLogger()), "get_traffic_summary",
		map[string]any{"sort": "p95", "order": "asc", "min_count": 4, "since": "15m"})
	if isErr || !strings.Contains(resultText(t, m), "totalGroups") {
		t.Fatal(m)
	}
}
