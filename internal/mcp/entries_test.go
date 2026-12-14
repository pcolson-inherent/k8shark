package mcp

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/pablocolson/k8shark/pkg/api"
)

func decodePage(t *testing.T, result map[string]any, isErr bool) entriesPage {
	t.Helper()
	text := resultText(t, result)
	var page entriesPage
	if err := json.Unmarshal([]byte(text), &page); isErr || err != nil || len(text) > maxToolTextBytes {
		t.Fatalf("entry page: isError=%v, decode=%v, bytes=%d: %.200s", isErr, err, len(text), text)
	}
	return page
}

func entrySeq(t *testing.T, record json.RawMessage) int64 {
	t.Helper()
	var e struct{ Seq int64 }
	if err := json.Unmarshal(record, &e); err != nil {
		t.Fatal(err)
	}
	return e.Seq
}

func TestListEntriesPagesByByteCap(t *testing.T) {
	const entries = 30
	const summarySize = 9_000
	// A 20-entry page of these records would be well over 100 KB.
	hub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if r.URL.Path != "/api/entries" || q.Get("limit") != "21" ||
			q.Get("sort") != "seq" || q.Get("order") != "desc" || q.Get("filter") != "protocol == http" {
			t.Errorf("unexpected query %s", r.URL)
		}
		before := int64(entries + 1)
		if raw := q.Get("before_seq"); raw != "" {
			var err error
			before, err = strconv.ParseInt(raw, 10, 64)
			if err != nil {
				t.Error(err)
			}
		}
		page := make([]api.Entry, 0)
		for seq := before - 1; seq > 0 && len(page) < 21; seq-- {
			page = append(page, api.Entry{
				ID: strconv.FormatInt(seq, 10), Seq: seq, Protocol: api.ProtocolHTTP,
				Request: api.Payload{Summary: strings.Repeat("x", summarySize)},
			})
		}
		_ = json.NewEncoder(w).Encode(page)
	}))
	defer hub.Close()
	s := New(hub.URL, "", false, discardLogger())
	args := map[string]any{"filter": "protocol == http"}
	wantSeq := int64(entries)
	for call := 0; call < entries; call++ {
		result, isErr := callToolResult(t, s, "list_entries", args)
		page := decodePage(t, result, isErr)
		if len(page.Entries) == 0 || (call == 0 && len(page.Entries) >= 20) {
			t.Fatalf("expected a nonempty page, limited by bytes on first call: got %d entries", len(page.Entries))
		}
		for _, record := range page.Entries {
			if seq := entrySeq(t, record); seq != wantSeq {
				t.Fatalf("got seq %d, want %d", seq, wantSeq)
			}
			wantSeq--
		}
		if wantSeq == 0 {
			if page.Truncated || page.NextCursor != "" {
				t.Fatalf("last page has cursor %q, truncated=%t", page.NextCursor, page.Truncated)
			}
			return
		}
		if !page.Truncated || page.NextCursor != strconv.FormatInt(wantSeq+1, 10) {
			t.Fatalf("next cursor = %q, truncated=%t, want %d", page.NextCursor, page.Truncated, wantSeq+1)
		}
		args["cursor"] = page.NextCursor
	}
	t.Fatal("pagination did not finish")
}

func TestListEntriesSlowestAndLegacyCursors(t *testing.T) {
	for _, tc := range []struct {
		name, sort, hubSort, elapsed, cursor string
		before                               int
		limit, fetch                         int
		wantNext                             string
	}{
		{"slowest", "slowest", "elapsedMs", "", "", 0, 1, 2, "50:8"},
		{"slowest cursor", "slowest", "elapsedMs", "70", "70:9", 9, 1, 2, "50:8"},
		{"legacy cursor and maximum", "newest", "seq", "", "", 9, 999, 201, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				q := r.URL.Query()
				before := ""
				if tc.before > 0 {
					before = strconv.Itoa(tc.before)
				}
				if q.Get("sort") != tc.hubSort || q.Get("order") != "desc" || q.Get("before_seq") != before ||
					q.Get("before_elapsed_ms") != tc.elapsed || q.Get("limit") != strconv.Itoa(tc.fetch) {
					t.Errorf("unexpected query %s", r.URL)
				}
				_ = json.NewEncoder(w).Encode([]api.Entry{
					{Seq: 8, ElapsedMs: 50, Request: api.Payload{Summary: strings.Repeat("x", maxToolTextBytes+1)}},
					{Seq: 7, ElapsedMs: 40},
				})
			}))
			defer hub.Close()
			args := map[string]any{"sort": tc.sort, "limit": tc.limit}
			if tc.cursor != "" {
				args["cursor"] = tc.cursor
			} else if tc.before > 0 {
				args["before_seq"] = tc.before
			}
			result, isErr := callToolResult(t, New(hub.URL, "", false, discardLogger()), "list_entries", args)
			page := decodePage(t, result, isErr)
			if page.NextCursor != tc.wantNext || page.Truncated != (tc.wantNext != "") ||
				len(page.Entries) == 0 || entrySeq(t, page.Entries[0]) != 8 {
				t.Fatalf("page cursor %q, truncated=%t; entries=%d", page.NextCursor, page.Truncated, len(page.Entries))
			}
		})
	}
}

func TestGetEntryDetail(t *testing.T) {
	const secret = "payload value"
	s, hub := fakeHub(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/entry/e" {
			t.Errorf("unexpected path %s", r.URL)
		}
		_ = json.NewEncoder(w).Encode(api.Entry{
			ID: "e", ElapsedMs: 20,
			Request: api.Payload{
				Summary: "GET /", Method: "GET", Path: "/",
				Headers: map[string]string{"Cookie": secret}, Body: secret, Raw: &api.RawView{Data: []byte(secret)},
			},
			Response: api.Payload{Summary: "OK", Body: secret},
			L4:       &api.L4Info{RTTMs: 4, HeaderHex: secret},
		})
	}, "")
	defer hub.Close()
	for _, detail := range []string{"", "summary", "full"} {
		args := map[string]any{"id": "e"}
		if detail != "" {
			args["detail"] = detail
		}
		result, isErr := callToolResult(t, s, "get_entry", args)
		txt := resultText(t, result)
		var e api.Entry
		if err := json.Unmarshal([]byte(txt), &e); isErr || err != nil ||
			e.Request.Summary != "GET /" || e.L4 == nil || e.L4.RTTMs != 4 {
			t.Fatal(txt)
		}
		full := detail == "full"
		if (e.Request.Raw != nil) != full || (e.Request.Headers != nil) != full ||
			strings.Contains(txt, secret) != full {
			t.Fatalf("detail=%q produced %s", detail, txt)
		}
	}
}

func TestCompactMCPEntryTiming(t *testing.T) {
	for _, tc := range []struct {
		name    string
		state   api.HTTPBodyState
		pairing string
		reason  string
		rev     int
		elapsed int64
		unknown bool
	}{
		{name: "open SSE", state: api.HTTPBodyOpen, unknown: true},
		{name: "final SSE revision", state: api.HTTPBodyComplete, rev: 1, elapsed: 50},
		{name: "unpaired", pairing: api.PairingUnpairedRequest, reason: "no reply observed", unknown: true},
		{name: "completed zero", state: api.HTTPBodyComplete},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := api.Entry{ID: "entry", Seq: 2, Rev: tc.rev, Protocol: api.ProtocolHTTP,
				ElapsedMs: tc.elapsed, Pairing: tc.pairing, PairingReason: tc.reason}
			if tc.state != "" {
				e.Response = api.Payload{Body: "payload", Headers: map[string]string{"X-Full": "detail"},
					HTTP: &api.HTTPDetail{BodyState: tc.state}}
			}
			s, ts := fakeHub(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/api/entries":
					_ = json.NewEncoder(w).Encode([]api.Entry{e, {ID: "older", Seq: 1}})
				case "/api/entry/entry":
					_ = json.NewEncoder(w).Encode(e)
				default:
					t.Errorf("unexpected path %s", r.URL.Path)
					http.NotFound(w, r)
				}
			}, "")
			defer ts.Close()

			result, isErr := callToolResult(t, s, "list_entries", map[string]any{"limit": 1})
			page := decodePage(t, result, isErr)
			if !page.Truncated || page.NextCursor != "2" || len(page.Entries) != 1 {
				t.Fatalf("page = %+v", page)
			}
			var row struct {
				ElapsedMs         *int64
				LatencyUnknown    bool
				Pairing           string
				PairingReason     string
				ResponseBodyState api.HTTPBodyState
			}
			if err := json.Unmarshal(page.Entries[0], &row); err != nil {
				t.Fatal(err)
			}
			if row.ElapsedMs == nil || *row.ElapsedMs != tc.elapsed || row.LatencyUnknown != tc.unknown ||
				row.Pairing != tc.pairing || row.PairingReason != tc.reason || row.ResponseBodyState != tc.state ||
				strings.Contains(string(page.Entries[0]), "payload") {
				t.Errorf("list record = %s", page.Entries[0])
			}

			result, isErr = callToolResult(t, s, "get_entry", map[string]any{"id": e.ID})
			var summary api.Entry
			if err := json.Unmarshal([]byte(resultText(t, result)), &summary); isErr || err != nil {
				t.Fatalf("get_entry: isError=%v, decode=%v", isErr, err)
			}
			var state api.HTTPBodyState
			if summary.Response.HTTP != nil {
				state = summary.Response.HTTP.BodyState
			}
			if summary.Seq != e.Seq || summary.Rev != tc.rev || summary.ElapsedMs != tc.elapsed ||
				summary.LatencyUnknown != tc.unknown || summary.Pairing != tc.pairing || summary.PairingReason != tc.reason ||
				state != tc.state || summary.Response.Body != "" || len(summary.Response.Headers) != 0 {
				t.Errorf("get_entry summary = %s", resultText(t, result))
			}
		})
	}
}
