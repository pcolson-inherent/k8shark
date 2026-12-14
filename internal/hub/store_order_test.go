package hub

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pablocolson/k8shark/pkg/api"
)

// Publish three entries in ring order 1, 3, 2 without relying on scheduling.
func publishInvertedHistory(s *store) {
	now := time.Now()
	add := func(id string) {
		s.add(&api.Entry{ID: id, Protocol: api.ProtocolHTTP, Timestamp: now})
	}
	add("entry-1")
	blocked, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	calls := 0
	s.now = func() time.Time {
		calls++
		if calls == 1 {
			close(blocked)
			<-release
		}
		return now
	}
	go func() {
		add("entry-2")
		close(done)
	}()
	<-blocked
	add("entry-3")
	close(release)
	<-done
	s.now = func() time.Time { return now }
}

func checkOrderedHistory(t *testing.T, entries []api.Entry, want []int64) {
	t.Helper()
	var got []int64
	for _, e := range entries {
		got = append(got, e.Seq)
		if e.ID != fmt.Sprintf("entry-%d", e.Seq) {
			t.Errorf("entry ID %q does not match seq %d", e.ID, e.Seq)
		}
	}
	if !slices.Equal(got, want) {
		t.Fatalf("sequences = %v, want %v", got, want)
	}
}

func TestInvertedHistoryRESTAndReplay(t *testing.T) {
	s := &Server{store: newStore(8)}
	publishInvertedHistory(s.store)

	for _, filter := range []string{"", `protocol == "http"`} {
		t.Run("filter="+filter, func(t *testing.T) {
			if filter != "" {
				s.store.add(&api.Entry{ID: "entry-4", Protocol: api.ProtocolDNS})
			}
			checkPage := func(query string, want ...int64) {
				t.Helper()
				rec := httptest.NewRecorder()
				req := httptest.NewRequest(http.MethodGet, "/api/entries?"+query+"&filter="+url.QueryEscape(filter), nil)
				s.handleEntries(rec, req)
				var entries []api.Entry
				if err := json.Unmarshal(rec.Body.Bytes(), &entries); rec.Code != http.StatusOK || err != nil {
					t.Fatalf("history status %d, body %s, decode error %v", rec.Code, rec.Body.String(), err)
				}
				checkOrderedHistory(t, entries, want)
			}
			checkPage("limit=1", 3)
			checkPage("limit=2&before_seq=3", 2, 1)
			checkPage("limit=1&before_seq=3", 2)
			checkPage("limit=2&before=entry-3", 2, 1)
			checkPage("limit=2&before_seq=1")

			pred, err := compileFrontFilter(filter)
			if err != nil {
				t.Fatal(err)
			}
			for _, compact := range []bool{false, true} {
				c := &frontClient{compact: compact, send: make(chan []byte, 2)}
				s.replayHistory(c, pred)
				if len(c.send) != 1 {
					t.Fatalf("compact=%t: got %d replay frames, want 1", compact, len(c.send))
				}
				var frame api.Envelope
				if err := json.Unmarshal(<-c.send, &frame); err != nil || frame.Type != api.MsgEntryBatch {
					t.Fatalf("compact=%t: replay type %q, decode error %v", compact, frame.Type, err)
				}
				var entries []api.Entry
				for _, e := range frame.Entries {
					if e.Compact != compact {
						t.Fatalf("entry %q compact = %t, want %t", e.ID, e.Compact, compact)
					}
					entries = append(entries, *e)
				}
				checkOrderedHistory(t, entries, []int64{1, 2, 3})
			}
		})
	}
}

func TestInvertedHistoryWithEviction(t *testing.T) {
	for _, eviction := range []string{"count", "bytes"} {
		t.Run(eviction, func(t *testing.T) {
			const budget = 4096
			s := newStore(3, budget)
			publishInvertedHistory(s)
			check := func(want ...int64) {
				t.Helper()
				entries, raws := s.snapshotRaw(s.capacity)
				var decoded []api.Entry
				for i, raw := range raws {
					var e api.Entry
					if err := json.Unmarshal(raw, &e); err != nil || e.ID != entries[i].ID || e.Seq != entries[i].Seq {
						t.Fatalf("cached JSON at index %d mismatches entry: %s (%v)", i, raw, err)
					}
					decoded = append(decoded, e)
				}
				checkOrderedHistory(t, decoded, want)
			}
			s.add(&api.Entry{ID: "entry-4", Request: api.Payload{Body: strings.Repeat("x", budget)}})
			if s.get("entry-4") != nil {
				t.Fatal("oversized entry was retained")
			}
			check(3, 2, 1)
			s.add(&api.Entry{ID: "entry-5"})
			check(5, 3, 2)
			if s.get("entry-1") != nil {
				t.Fatal("ring wrap failed to evict the oldest publication")
			}
			e := &api.Entry{ID: "entry-6"}
			if eviction == "bytes" {
				e.Seq = 6
				e.Request.Body = "x"
				raw, err := json.Marshal(e)
				if err != nil {
					t.Fatal(err)
				}
				e.Request.Body = strings.Repeat("x", budget-len(raw)+1)
			}
			s.add(e)
			if eviction == "bytes" {
				check(6)
			} else {
				check(6, 5, 2)
			}
			if s.orderedSuffix != 0 || s.get("entry-3") != nil {
				t.Fatal("eviction failed to remove the inversion")
			}
		})
	}
}
