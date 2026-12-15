package hub

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pablocolson/k8shark/pkg/api"
)

func TestHTTPStreamExportPreservesLateEnrichment(t *testing.T) {
	s := newLateServer(Options{ExportFile: "unused.jsonl", Isolation: IsolationOptions{Enabled: true}})
	open := lateEntry("stream")
	open.Response.HTTP = &api.HTTPDetail{BodyState: api.HTTPBodyOpen}
	s.ingest(open)
	learnLatePod(s)

	enriched := s.store.get(open.ID)
	if enriched == nil || enriched.Rev != 1 || enriched.Source.Name != "cart-xyz" ||
		enriched.Destination.Name != "pg-0" || len(enriched.Crossings) != 1 ||
		enriched.Crossings[0].Via != crossingDirect {
		t.Fatalf("expected a late-enriched open row, got %+v", enriched)
	}

	final := *open
	final.Response.HTTP = &api.HTTPDetail{BodyState: api.HTTPBodyComplete}
	final.Response.Body = "final event"
	start := make(chan struct{})
	var finals sync.WaitGroup
	for range 2 {
		finals.Go(func() {
			<-start
			s.completeHTTPStream(&final)
		})
	}
	close(start)
	finals.Wait()

	if got := len(s.exporter.ch); got != 1 {
		t.Fatalf("queued %d exports, want 1", got)
	}
	rows, raw := s.store.snapshotRaw(1)
	if len(rows) != 1 || rows[0].ID != open.ID || rows[0].Rev != 2 ||
		rows[0].Response.Body != final.Response.Body || !rows[0].HTTPStreamRevision ||
		rows[0].Source != enriched.Source || rows[0].Destination != enriched.Destination ||
		len(rows[0].Crossings) != 1 || rows[0].Crossings[0].Via != crossingDirect {
		t.Fatalf("wrong final history row: %+v", s.store.get(open.ID))
	}
	if exported := <-s.exporter.ch; !bytes.Equal(exported, raw[0]) {
		t.Fatalf("export differs from final history\nexport: %s\nhistory: %s", exported, raw[0])
	}
}

func TestHTTPStreamExportAfterHistoryEviction(t *testing.T) {
	for _, tc := range []struct {
		name      string
		ringSize  int
		ringBytes int64
		evicted   bool
	}{
		{name: "retained", ringSize: 8},
		{name: "count eviction", ringSize: 1, evicted: true},
		{name: "byte eviction", ringSize: 8, ringBytes: 2048, evicted: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := New(discardLogger(), Options{BufferSize: tc.ringSize, BufferBytes: tc.ringBytes, ExportFile: "unused.jsonl"})
			open := httpEntry("stream")
			open.Node = "node-a"
			open.Response.HTTP = &api.HTTPDetail{BodyState: api.HTTPBodyOpen}
			open.Request.Body = strings.Repeat("x", 1000)
			s.ingest(open)
			if s.store.get(open.ID) == nil || len(s.exporter.ch) != 0 {
				t.Fatal("expected a retained open row and no export")
			}
			filler := httpEntry("filler")
			filler.Request.Body = open.Request.Body
			s.ingest(filler)
			if got := s.store.get(open.ID) == nil; got != tc.evicted {
				t.Fatalf("stream evicted = %v, want %v", got, tc.evicted)
			}
			<-s.exporter.ch // ordinary capture

			final := *open
			final.ElapsedMs = 1234
			final.Response.Body = "final event"
			final.Response.HTTP = &api.HTTPDetail{BodyState: api.HTTPBodyComplete}
			final.Request.Path = "/ignore-final-request-fields"

			for _, mutate := range []func(*api.Entry){
				func(e *api.Entry) { e.ID = "unsolicited" },
				func(e *api.Entry) { e.Node = "another-node" },
				func(e *api.Entry) { e.Timestamp = e.Timestamp.Add(time.Second) },
				func(e *api.Entry) { e.StatusCode++ },
			} {
				mismatch := final
				mutate(&mismatch)
				s.completeHTTPStream(&mismatch)
			}
			if len(s.exporter.ch) != 0 {
				t.Fatal("unsolicited completion was exported")
			}

			s.completeHTTPStream(&final)
			s.completeHTTPStream(&final)
			if len(s.exporter.ch) != 1 || s.exporter.drops() != 0 {
				t.Fatalf("queued %d exports, dropped %d", len(s.exporter.ch), s.exporter.drops())
			}
			var exported api.Entry
			if err := json.Unmarshal(<-s.exporter.ch, &exported); err != nil {
				t.Fatal(err)
			}
			if exported.ID != open.ID || exported.Seq != open.Seq || exported.Rev != 1 ||
				!exported.HTTPStreamRevision || exported.Request.Path != open.Request.Path ||
				exported.Response.Body != final.Response.Body || exported.ElapsedMs != final.ElapsedMs {
				t.Fatalf("wrong exported entry: %+v", exported)
			}
			row := s.store.get(open.ID)
			if tc.evicted && row != nil || !tc.evicted && (row == nil || row.Rev != 1 || row.HTTPResponseOpen()) {
				t.Fatalf("wrong history row: %+v", row)
			}
			if s.store.total.Load() != 2 {
				t.Fatal("completion counted as a new capture")
			}
		})
	}
}

func TestHTTPStreamExportRespectsCaptureGeneration(t *testing.T) {
	s := New(discardLogger(), Options{ExportFile: "unused.jsonl"})
	s.scope = &captureScope{generation: "first", expires: time.Now().Add(time.Hour)}
	open := httpEntry("stream")
	open.Response.HTTP = &api.HTTPDetail{BodyState: api.HTTPBodyOpen}
	s.ingestScoped(open, "first")
	final := *open
	final.Response.HTTP = &api.HTTPDetail{BodyState: api.HTTPBodyComplete}

	s.scope.generation = "second"
	s.completeHTTPStream(&final) // stale generation
	final.HubCaptureGeneration = "second"
	s.completeHTTPStream(&final) // current generation, but different from the open
	if len(s.exporter.ch) != 0 || !s.store.get(open.ID).HTTPResponseOpen() {
		t.Fatal("completion crossed capture generations")
	}

	current := httpEntry("current")
	current.Response.HTTP = open.Response.HTTP
	s.ingestScoped(current, "second")
	currentFinal := *current
	currentFinal.Response.HTTP = final.Response.HTTP
	s.completeHTTPStream(&currentFinal)
	if len(s.exporter.ch) != 1 || s.store.get(current.ID).HTTPResponseOpen() {
		t.Fatal("matching capture generation failed to complete")
	}
}

func TestPendingHTTPExportCapacity(t *testing.T) {
	for _, tc := range []struct {
		name     string
		capacity int
		count    int
	}{
		{name: "count", capacity: 1, count: maxPendingHTTPExports},
		{name: "bytes", capacity: pendingHTTPExportBytes / 2, count: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var pending pendingHTTPExports
			raw := make([]byte, 1, tc.capacity)
			for i := 0; i < tc.count; i++ {
				e := api.Entry{ID: strconv.Itoa(i)}
				pending.add(&e, raw)
				if pending.dropped.Load() != 0 {
					t.Fatalf("premature capacity loss at %d", i)
				}
			}
			last := api.Entry{ID: "last"}
			pending.add(&last, raw)
			if dropped := pending.dropped.Load(); dropped != 1 {
				t.Fatalf("capacity losses = %d, want 1", dropped)
			}
			if pending.take(httpExportIdentity(&api.Entry{ID: "0"})).raw != nil {
				t.Fatal("oldest snapshot still tracked")
			}
			key := httpExportIdentity(&last)
			if pending.take(key).raw == nil || pending.take(key).raw != nil {
				t.Fatal("newest snapshot should be consumable once")
			}
		})
	}
}
