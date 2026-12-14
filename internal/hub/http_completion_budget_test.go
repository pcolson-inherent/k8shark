package hub

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"encoding/json"
	"strings"
	"testing"

	"github.com/pablocolson/k8shark/pkg/api"
)

func TestHTTPCompletionByteBudget(t *testing.T) {
	for _, tc := range []struct {
		name      string
		budget    int64
		bodySize  int
		retained  bool
		truncated bool
	}{
		{"ordinary", 2048, 20, true, false},
		{"oversized", 2048, 4096, true, true},
		{"no room for terminal", 1, 4096, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := New(discardLogger(), Options{})
			// Set the small budget after the open entry so the final case exercises
			// invalidation even when the provisional snapshot originally fit.
			full := registerFront(t, s, "", false)
			compact := registerFront(t, s, "", true)
			open := httpEntry("stream")
			open.StatusCode = 200
			open.Response.HTTP = &api.HTTPDetail{BodyState: api.HTTPBodyOpen}
			s.ingest(open)
			s.flushBroadcast()
			<-full.send
			<-compact.send
			s.store.mu.Lock()
			s.store.byteBudget = tc.budget
			s.store.mu.Unlock()
			final := *open
			final.Response.Body = strings.Repeat("x", tc.bodySize)
			final.Response.HTTP = &api.HTTPDetail{BodyState: api.HTTPBodyComplete}
			s.completeHTTPStream(&final)
			s.completeHTTPStream(&final)
			s.flushBroadcast()
			got := s.store.get(open.ID)
			if (got != nil) != tc.retained {
				t.Fatalf("retained = %v", got != nil)
			}
			if got != nil && (got.Seq != open.Seq || got.Rev != 1 || got.HTTPResponseOpen() || got.Response.Truncated != tc.truncated) {
				t.Fatalf("terminal entry: %+v", got)
			}
			if s.store.retainedBytes > tc.budget {
				t.Fatalf("retained %d > budget %d", s.store.retainedBytes, tc.budget)
			}
			if s.store.total.Load() != 1 {
				t.Fatal("completion counted as a capture")
			}
			for _, c := range []*frontClient{full, compact} {
				var batch api.Envelope
				if err := json.Unmarshal(<-c.send, &batch); err != nil {
					t.Fatal(err)
				}
				if tc.retained {
					if len(batch.Entries) != 1 || batch.Entries[0].Rev != 1 || batch.Entries[0].HTTPResponseOpen() {
						t.Fatalf("terminal batch: %+v", batch)
					}
				} else if len(batch.Entries) != 0 || len(batch.Retracted) != 1 || batch.Retracted[0].Seq != open.Seq || batch.Retracted[0].Rev != 1 {
					t.Fatalf("retraction: %+v", batch)
				}
			}
		})
	}
}

func TestHTTPCompletionPreservesHistoryAndExports(t *testing.T) {
	for _, removed := range []bool{false, true} {
		t.Run(fmt.Sprintf("removed=%v", removed), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "capture.jsonl")
			s := New(discardLogger(), Options{BufferSize: 4, BufferBytes: 4096, ExportFile: path})
			full := registerFront(t, s, "", false)
			compact := registerFront(t, s, "", true)
			// Fill and wrap the ring before inserting the provisional row.
			for _, id := range []string{"discard", "older", "open", "newer"} {
				e := httpEntry(id)
				if id == "open" {
					e.StatusCode = 200
					e.Response.HTTP = &api.HTTPDetail{BodyState: api.HTTPBodyOpen}
				}
				s.ingest(e)
			}
			s.ingest(httpEntry("newest"))
			open := s.store.get("open")
			older := s.store.get("older")
			if open == nil || older == nil {
				t.Fatal("setup entries missing")
			}
			if s.store.rowJSON(older) == nil {
				t.Fatal("missing cached row")
			}
			s.flushBroadcast()
			<-full.send
			<-compact.send
			final := *open
			final.Response.HTTP = &api.HTTPDetail{BodyState: api.HTTPBodyComplete}
			final.Response.Body = strings.Repeat("b", 8192)
			if removed {
				final.Response.Headers = map[string]string{"large": strings.Repeat("h", broadcastPendingBytes+1)}
			}
			s.completeHTTPStream(&final)
			s.completeHTTPStream(&final)
			s.flushBroadcast()
			if (s.store.get("open") == nil) != removed {
				t.Fatal("unexpected retention")
			}
			for _, id := range []string{"older", "newer", "newest"} {
				if s.store.get(id) == nil {
					t.Fatalf("lost %s", id)
				}
			}
			if s.store.cachedRow(older) == nil {
				t.Fatal("lost cached row")
			}
			entries := s.store.snapshotEntries(4)
			want := []string{"newest", "newer"}
			if !removed {
				want = append(want, "open")
			}
			want = append(want, "older")
			if len(entries) != len(want) {
				t.Fatalf("entries: %v", entries)
			}
			for i, id := range want {
				if entries[i].ID != id {
					t.Fatalf("order at %d: %s", i, entries[i].ID)
				}
			}
			for _, c := range []*frontClient{full, compact} {
				var batch api.Envelope
				if err := json.Unmarshal(<-c.send, &batch); err != nil {
					t.Fatal(err)
				}
				if removed {
					if len(batch.Retracted) != 1 || batch.Retracted[0].ID != "open" {
						t.Fatalf("retraction: %+v", batch)
					}
				} else if len(batch.Entries) != 1 || !batch.Entries[0].Response.Truncated {
						t.Fatalf("terminal: %+v", batch)
					}
			}
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			s.exporter.run(ctx)
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			count := 0
			for _, line := range bytes.Split(bytes.TrimSpace(data), []byte("\n")) {
				var e api.Entry
				if err := json.Unmarshal(line, &e); err != nil {
					t.Fatal(err)
				}
				if e.ID == "open" && e.Rev == 1 {
					count++
					if e.Response.Body != final.Response.Body || (removed && e.Response.Headers["large"] != final.Response.Headers["large"]) {
						t.Fatal("export lost contents")
					}
				}
			}
			if count != 1 {
				t.Fatalf("exported %d completions", count)
			}
		})
	}
}
