package mcp

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"testing"
)

// Model the hub's inclusive legacy timeline and half-open entry list using the
// boundary fixture, so this also exercises the option MCP forwards to the hub.
func TestTimelineAdjacentWindows(t *testing.T) {
	events := []int{120, 239, 240}
	s, hub := fakeHub(func(w http.ResponseWriter, r *http.Request) {
		since, _ := strconv.Atoi(r.URL.Query().Get("since"))
		until, _ := strconv.Atoi(r.URL.Query().Get("until"))
		if r.URL.Path == "/api/entries" {
			var entries []map[string]any
			for _, ts := range events {
				if ts >= since && ts < until {
					entries = append(entries, map[string]any{"id": fmt.Sprint(ts)})
				}
			}
			_ = json.NewEncoder(w).Encode(entries)
			return
		}
		if r.URL.Path != "/api/timeline" {
			t.Errorf("unexpected path %s", r.URL.Path)
			return
		}
		end := until
		if r.URL.Query().Get("endExclusive") == "true" {
			end--
		}
		buckets := make([]map[string]int, (end-since)/60+1)
		for i := range buckets {
			buckets[i] = map[string]int{"entries": 0}
		}
		for _, ts := range events {
			if ts >= since && ts <= end {
				buckets[(ts-since)/60]["entries"]++
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"bucketSeconds": 60, "buckets": buckets})
	}, "")
	defer hub.Close()

	counts := make([]int, 2)
	for i, window := range [][2]string{{"120", "240"}, {"240", "360"}} {
		args := map[string]any{"since": window[0], "until": window[1], "bucket_seconds": 60}
		result, isErr := callToolResult(t, s, "get_timeline", args)
		if isErr {
			t.Fatalf("timeline: %s", resultText(t, result))
		}
		var timeline struct {
			Buckets []struct {
				Entries int `json:"entries"`
			} `json:"buckets"`
		}
		if err := json.Unmarshal([]byte(resultText(t, result)), &timeline); err != nil {
			t.Fatal(err)
		}
		if len(timeline.Buckets) != 2 {
			t.Fatalf("window %v: got %d buckets, want 2", window, len(timeline.Buckets))
		}
		for _, bucket := range timeline.Buckets {
			counts[i] += bucket.Entries
		}
	}
	if counts[0] != 2 || counts[1] != 1 {
		t.Fatalf("adjacent window counts = %v, want [2 1]", counts)
	}
	result, isErr := callToolResult(t, s, "list_entries", map[string]any{"since": "120", "until": "240"})
	if isErr {
		t.Fatalf("list entries: %s", resultText(t, result))
	}
	var listed struct {
		Entries []json.RawMessage `json:"entries"`
	}
	if err := json.Unmarshal([]byte(resultText(t, result)), &listed); err != nil || len(listed.Entries) != 2 {
		t.Fatalf("list entries: %s (decode: %v), want 2 entries", resultText(t, result), err)
	}
}
