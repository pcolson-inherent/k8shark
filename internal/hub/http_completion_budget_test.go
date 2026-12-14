package hub

import (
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
