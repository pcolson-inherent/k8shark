package mcp

// End to end: a real hub (hub.Run on a loopback port) fed over the worker
// WebSocket, and the MCP server driven through its stdio framing (serve over
// pipes), exercising the investigation tools, prompts and resources with
// structured results negotiated.

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/pablocolson/k8shark/internal/hub"
	"github.com/pablocolson/k8shark/pkg/api"
)

func startRealHub(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = hub.New(discardLogger(), hub.Options{}).Run(ctx, addr)
	}()
	t.Cleanup(func() { cancel(); <-done })
	base := "http://" + addr
	deadline := time.Now().Add(5 * time.Second)
	for {
		if res, err := http.Get(base + "/healthz"); err == nil {
			res.Body.Close()
			return base
		}
		if time.Now().After(deadline) {
			t.Fatal("hub did not start")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func feedWorker(t *testing.T, base string, entries []*api.Entry) {
	t.Helper()
	conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(base, "http")+"/ws/worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for _, env := range []api.Envelope{
		{Type: api.MsgHello, Hello: &api.Hello{Node: "node-a", Version: "test"}},
		{Type: api.MsgEntryBatch, Entries: entries},
	} {
		if err := conn.WriteJSON(env); err != nil {
			t.Fatal(err)
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		var st api.Stats
		res, err := http.Get(base + "/api/stats")
		if err == nil {
			_ = json.NewDecoder(res.Body).Decode(&st)
			res.Body.Close()
			if st.TotalEntries >= int64(len(entries)) {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("hub ingested %d of %d entries", st.TotalEntries, len(entries))
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// mcpSession runs the MCP serve loop over pipes and returns a call function
// that writes one request line and waits for the response with that id.
func mcpSession(t *testing.T, hubURL string) func(method string, params any) map[string]any {
	t.Helper()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = New(hubURL, "", false, discardLogger()).serve(ctx, inR, outW)
		_ = outW.Close()
	}()
	t.Cleanup(func() { _ = inW.Close(); cancel(); <-done })
	sc := bufio.NewScanner(outR)
	sc.Buffer(make([]byte, 0, 1<<20), 4<<20)
	id := 0
	return func(method string, params any) map[string]any {
		t.Helper()
		id++
		line, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params})
		if _, err := inW.Write(append(line, '\n')); err != nil {
			t.Fatal(err)
		}
		if !sc.Scan() {
			t.Fatalf("no response to %s: %v", method, sc.Err())
		}
		var resp map[string]any
		if err := json.Unmarshal(sc.Bytes(), &resp); err != nil {
			t.Fatalf("response to %s is not JSON: %s", method, sc.Bytes())
		}
		if fmt.Sprint(resp["id"]) != fmt.Sprint(id) {
			t.Fatalf("response id %v, want %d", resp["id"], id)
		}
		return resp
	}
}

func TestMCPAgainstRealHub(t *testing.T) {
	base := startRealHub(t)
	now := time.Now().UTC()
	web := api.Endpoint{IP: "10.0.0.1", Port: 40000, Namespace: "shop", Workload: "web"}
	pay := api.Endpoint{IP: "10.0.0.2", Port: 8080, Namespace: "shop", Workload: "payment"}
	pg := api.Endpoint{IP: "10.0.0.3", Port: 5432, Namespace: "data", Workload: "pg"}
	mk := func(id string, ago time.Duration, src, dst api.Endpoint, code int) *api.Entry {
		status := "success"
		if code >= 500 {
			status = "error"
		}
		return &api.Entry{ID: id, Protocol: api.ProtocolHTTP, Timestamp: now.Add(-ago), Source: src, Destination: dst,
			Status: status, StatusCode: code, ElapsedMs: 12,
			Request:  api.Payload{Method: "POST", Host: "payment", Path: "/charge?try=" + id, Summary: "POST /charge"},
			Response: api.Payload{StatusCode: code, Summary: fmt.Sprint(code)}}
	}
	entries := []*api.Entry{
		mk("ok-1", 3*time.Minute, web, pay, 200),
		mk("ok-2", time.Minute, web, pay, 200),
		mk("fail-1", 30*time.Second, web, pay, 503),
		{ID: "pg-1", Protocol: api.ProtocolPostgres, Timestamp: now.Add(-20 * time.Second), Source: pay, Destination: pg, Status: "success"},
	}
	feedWorker(t, base, entries)
	call := mcpSession(t, base)

	init := call("initialize", map[string]any{"protocolVersion": "2025-06-18"})
	caps := init["result"].(map[string]any)["capabilities"].(map[string]any)
	if caps["prompts"] == nil || caps["resources"] == nil {
		t.Fatalf("capabilities = %v", caps)
	}

	tools := call("tools/list", nil)["result"].(map[string]any)["tools"].([]any)
	schemas := map[string]map[string]any{}
	for _, raw := range tools {
		tool := raw.(map[string]any)
		schemas[tool["name"].(string)] = tool["outputSchema"].(map[string]any)
	}

	callTool := func(name string, args map[string]any) map[string]any {
		t.Helper()
		resp := call("tools/call", map[string]any{"name": name, "arguments": args})
		result := resp["result"].(map[string]any)
		if result["isError"] == true {
			t.Fatalf("%s failed: %v", name, result["content"])
		}
		sc, ok := result["structuredContent"].(map[string]any)
		if !ok {
			t.Fatalf("%s: no structuredContent: %v", name, result)
		}
		for _, key := range schemas[name]["required"].([]any) {
			if _, ok := sc[key.(string)]; !ok {
				t.Errorf("%s structured result lacks required %q: %v", name, key, sc)
			}
		}
		return sc
	}

	cs := callTool("get_capture_status", nil)
	if cs["mode"] != "continuous" || cs["workers"].(map[string]any)["connected"] == nil {
		t.Errorf("capture status = %v", cs)
	}

	cmp := callTool("compare_http_examples", map[string]any{"failure_id": "fail-1", "same_caller": true})
	if cmp["success"].(map[string]any)["id"] != "ok-2" {
		t.Errorf("comparison success = %v", cmp["success"])
	}

	pv := callTool("find_policy_verdicts", map[string]any{"entry_id": "fail-1"})
	if pv["coverage"].(map[string]any)["result"] != "coverage_unknown" || len(pv["matches"].([]any)) != 0 {
		t.Errorf("policy verdicts without Hubble = %v", pv["coverage"])
	}

	g := callTool("get_service_graph", map[string]any{"focus": "shop/payment", "direction": "outbound", "include_examples": true})
	edges := g["edges"].([]any)
	if len(edges) != 1 || edges[0].(map[string]any)["dst"] != "data/pg" || edges[0].(map[string]any)["exampleId"] != "pg-1" {
		t.Errorf("outbound graph = %v", edges)
	}

	if nf := callTool("get_namespace_flows", nil); nf["enabled"] != false {
		t.Errorf("namespace flows = %v", nf)
	}
	if as := callTool("get_appsec_status", nil); as["enabled"] != false || as["reason"] == nil {
		t.Errorf("appsec = %v", as)
	}

	prompt := call("prompts/get", map[string]any{"name": "investigate_incident", "arguments": map[string]any{"service": "shop/payment"}})
	if !strings.Contains(mustJSON(prompt["result"]), "get_capture_status") {
		t.Errorf("prompt = %v", prompt)
	}

	read := call("resources/read", map[string]any{"uri": iflQuickRefURI})
	ref := read["result"].(map[string]any)["contents"].([]any)[0].(map[string]any)["text"].(string)
	// Every field of the real catalog is listed, and the examples compile.
	var catalog struct{ Fields []struct{ Name string } }
	res, err := http.Get(base + "/api/fields")
	if err != nil {
		t.Fatal(err)
	}
	_ = json.NewDecoder(res.Body).Decode(&catalog)
	res.Body.Close()
	for _, f := range catalog.Fields {
		if !strings.Contains(f.Name, ".header.") && !strings.Contains(ref, "`"+f.Name+"`") {
			t.Errorf("quick reference omits catalog field %s", f.Name)
		}
	}
	examples := regexp.MustCompile("`([a-z][a-zA-Z.]+ (?:==|!=|>=|<=|>|<) [^`]+)`").FindAllStringSubmatch(ref, -1)
	if len(examples) < 4 {
		t.Fatalf("found %d examples in the quick reference", len(examples))
	}
	for _, ex := range examples {
		if _, err := hub.CompileFilter(ex[1]); err != nil {
			t.Errorf("quick reference example %q does not compile: %v", ex[1], err)
		}
	}

	entry := call("resources/read", map[string]any{"uri": "k8shark://entry/fail-1"})
	if !strings.Contains(mustJSON(entry["result"]), `\"status\": \"retained\"`) {
		t.Errorf("entry resource = %v", entry)
	}
	gone := call("resources/read", map[string]any{"uri": "k8shark://entry/never"})
	if !strings.Contains(mustJSON(gone["result"]), "expired") {
		t.Errorf("expired entry resource = %v", gone)
	}
}

func TestHTTPComparisonTimingOverRESTAndMCP(t *testing.T) {
	base := startRealHub(t)
	now := time.Now().UTC()
	cases := []struct {
		path    string
		unknown [2]bool
		elapsed [2]int64
	}{
		{"/untimed-success", [2]bool{false, true}, [2]int64{50, 0}},
		{"/untimed-failure", [2]bool{true, false}, [2]int64{0, 0}},
		{"/both-untimed", [2]bool{true, true}, [2]int64{0, 0}},
		{"/both-timed", [2]bool{false, false}, [2]int64{50, 0}},
	}
	var entries []*api.Entry
	for _, tc := range cases {
		for side, code := range []int{500, 200} {
			status := "success"
			if side == 0 {
				status = "error"
			}
			entries = append(entries, &api.Entry{
				ID:       fmt.Sprintf("%s-%d", strings.TrimPrefix(tc.path, "/"), side),
				Protocol: api.ProtocolHTTP, Timestamp: now, Status: status, StatusCode: code,
				LatencyUnknown: tc.unknown[side], ElapsedMs: tc.elapsed[side],
				Request:  api.Payload{Method: "GET", Host: "api", Path: tc.path},
				Response: api.Payload{StatusCode: code},
			})
		}
	}
	feedWorker(t, base, entries)
	call := mcpSession(t, base)
	call("initialize", map[string]any{"protocolVersion": "2025-06-18"})
	for _, tc := range cases {
		t.Run(tc.path, func(t *testing.T) {
			check := func(source string, b []byte) {
				t.Helper()
				type example struct {
					ID             string
					ElapsedMs      *int64
					LatencyUnknown bool
				}
				var got struct {
					Failure     example
					Success     *example
					Differences struct {
						ElapsedMs      []int64
						LatencyUnknown []bool
					}
				}
				if err := json.Unmarshal(b, &got); err != nil {
					t.Fatalf("%s comparison decode: %v", source, err)
				}
				if got.Success == nil || got.Success.ID != strings.TrimPrefix(tc.path, "/")+"-1" ||
					len(got.Differences.ElapsedMs) != 2 || len(got.Differences.LatencyUnknown) != 2 {
					t.Fatalf("%s comparison = %s", source, b)
				}
				for i, entry := range []example{got.Failure, *got.Success} {
					if entry.ElapsedMs == nil || *entry.ElapsedMs != tc.elapsed[i] || entry.LatencyUnknown != tc.unknown[i] ||
						got.Differences.ElapsedMs[i] != tc.elapsed[i] || got.Differences.LatencyUnknown[i] != tc.unknown[i] {
						t.Errorf("%s comparison side %d = %s", source, i, b)
					}
				}
			}
			id := strings.TrimPrefix(tc.path, "/") + "-0"
			resp, err := http.Get(base + "/api/entry/" + id + "/comparison")
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			if err != nil || resp.StatusCode != http.StatusOK {
				t.Fatalf("REST comparison: status %d, read error %v, body %s", resp.StatusCode, err, body)
			}
			check("REST", body)
			res := call("tools/call", map[string]any{
				"name": "compare_http_examples", "arguments": map[string]any{"failure_id": id},
			})["result"].(map[string]any)
			check("MCP structuredContent", []byte(mustJSON(res["structuredContent"])))
		})
	}
}
