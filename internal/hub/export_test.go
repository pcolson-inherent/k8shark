package hub

// EXT-4: the export sink taps the ingest fan-out and ships entries to a
// rotating JSONL file and/or a batched webhook, strictly non-blocking. These
// tests cover both backends end to end, rotation, and the drop-on-backpressure
// policy that keeps export from ever slowing capture.

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pablocolson/k8shark/pkg/api"
)

// rawEntry returns the cached-JSON form of an entry, as the store would hand
// the exporter.
func rawEntry(id string) []byte {
	b, _ := json.Marshal(&api.Entry{ID: id, Protocol: api.ProtocolHTTP, Status: "success"})
	return b
}

// runExporter starts e.run on a fresh context and returns a stop func that
// seals admission and waits until the final flush completes.
func runExporter(e *exporter) func() {
	go e.run(context.Background())
	return func() {
		e.seal()
		<-e.done
	}
}

func TestExportJSONLFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "entries.jsonl")
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	e := newExporter(discardLogger(), ExportOptions{File: path})
	if e == nil {
		t.Fatal("newExporter returned nil for a configured file backend")
	}
	stop := runExporter(e)

	const n = 20
	for i := 0; i < n; i++ {
		e.export(rawEntry("e" + strconv.Itoa(i)))
	}
	stop() // drains + closes the file before we read it
	if info, err := os.Stat(path); err != nil || info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("export file must be private: info=%v err=%v", info, err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read export file: %v", err)
	}
	var lines int
	for _, line := range splitLines(data) {
		var got api.Entry
		if err := json.Unmarshal(line, &got); err != nil {
			t.Fatalf("line %d is not valid entry JSON: %v (%q)", lines, err, line)
		}
		if got.ID == "" {
			t.Errorf("line %d decoded to an entry with no id", lines)
		}
		lines++
	}
	if lines != n {
		t.Fatalf("wrote %d JSONL lines, want %d", lines, n)
	}
}

func TestExportFileRotates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "entries.jsonl")
	// A tiny cap forces a rotation after the first couple of records.
	e := newExporter(discardLogger(), ExportOptions{File: path, FileMaxBytes: 40})
	stop := runExporter(e)
	for i := 0; i < 20; i++ {
		e.export(rawEntry("entry-" + strconv.Itoa(i)))
	}
	stop()

	if _, err := os.Stat(path + ".1"); err != nil {
		t.Fatalf("expected a rotated file %s.1: %v", path, err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("expected a live file %s after rotation: %v", path, err)
	}
}

func TestExportFileMetrics(t *testing.T) {
	dir := t.TempDir()
	blocked := filepath.Join(dir, "blocked.jsonl")
	for i := 1; i <= exportFileRotations; i++ {
		slot := blocked + "." + strconv.Itoa(i)
		if err := os.Mkdir(slot, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(slot, "keep"), []byte("block rotation"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, tt := range []struct {
		name string
		path string
		want string
	}{
		{name: "unconfigured"},
		{name: "writable", path: filepath.Join(dir, "entries.jsonl"), want: "0"},
		{name: "open failure", path: filepath.Join(dir, "missing", "entries.jsonl"), want: "1"},
		{name: "rotation failure", path: blocked, want: "1"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := New(discardLogger(), Options{ExportFile: tt.path, ExportFileMaxBytes: 1})
			if s.exporter != nil {
				stop := runExporter(s.exporter)
				s.exporter.export(rawEntry("entry"))
				stop()
			}

			rec := httptest.NewRecorder()
			s.handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
			const name = "k8shark_hub_export_file_disabled"
			body := rec.Body.String()
			if rec.Code != http.StatusOK ||
				(tt.want == "" && strings.Contains(body, name)) ||
				(tt.want != "" && !strings.Contains(body, "\n"+name+" "+tt.want+"\n")) {
				t.Fatalf("GET /metrics status %d, want %s=%q (empty means absent):\n%s", rec.Code, name, tt.want, body)
			}
		})
	}
}

func TestExportWebhook(t *testing.T) {
	got := make(chan []byte, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ct := r.Header.Get("Content-Type"); ct != "application/json" {
			t.Errorf("webhook Content-Type = %q, want application/json", ct)
		}
		buf, _ := io.ReadAll(r.Body)
		got <- buf
	}))
	defer srv.Close()

	e := newExporter(discardLogger(), ExportOptions{
		File:    filepath.Join(t.TempDir(), "missing", "entries.jsonl"),
		Webhook: srv.URL, WebhookInterval: 20 * time.Millisecond,
	})
	stop := runExporter(e)
	defer stop()
	for i := 0; i < 3; i++ {
		e.export(rawEntry("w" + strconv.Itoa(i)))
	}

	select {
	case body := <-got:
		var arr []api.Entry
		if err := json.Unmarshal(body, &arr); err != nil {
			t.Fatalf("webhook body is not a JSON array of entries: %v (%q)", err, body)
		}
		if len(arr) != 3 {
			t.Fatalf("webhook received %d entries, want 3", len(arr))
		}
		if arr[0].ID != "w0" || arr[2].ID != "w2" {
			t.Errorf("webhook entries out of order: %v", []string{arr[0].ID, arr[2].ID})
		}
	case <-time.After(3 * time.Second):
		t.Fatal("webhook never received a batch")
	}
}

func TestExportWebhookRejectsInsecureURL(t *testing.T) {
	for _, tc := range []struct {
		url  string
		safe bool
	}{
		{"https://export.example/entries", true},
		{"http://127.0.0.1:8000/entries", true},
		{"http://[::1]:8000/entries", true},
		{"http://export.example/entries", false},
		{"https://fixture@export.example/entries", false},
	} {
		if err := validateExportWebhook(tc.url); (err == nil) != tc.safe {
			t.Errorf("%s: %v (safe=%v)", tc.url, err, tc.safe)
		}
	}
}

func TestExportWebhookDoesNotFollowRedirect(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			t.Error("redirect followed")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
	}))
	defer srv.Close()

	e := newExporter(discardLogger(), ExportOptions{Webhook: srv.URL})
	e.export(rawEntry("fixture"))
	runExporter(e)()
	if e.drops() != 1 {
		t.Fatalf("drops=%d, want the rejected batch counted", e.drops())
	}
}

func TestExportDropsOnBackpressure(t *testing.T) {
	// Never start run(), so nothing drains the buffer: past its capacity every
	// further export() must drop and count, never block.
	e := newExporter(discardLogger(), ExportOptions{File: "/dev/null"})
	for i := 0; i < exportBufferSize+50; i++ {
		e.export(rawEntry("d" + strconv.Itoa(i)))
	}
	if d := e.drops(); d < 50 {
		t.Fatalf("drops = %d, want at least 50 after overflowing the %d-entry buffer", d, exportBufferSize)
	}
}

func TestNewExporterNilWhenUnconfigured(t *testing.T) {
	if e := newExporter(discardLogger(), ExportOptions{}); e != nil {
		t.Fatal("newExporter should return nil when no backend is set")
	}
	// The nil exporter's methods must be safe no-ops.
	var nilE *exporter
	nilE.export(rawEntry("x"))
	if nilE.drops() != 0 {
		t.Fatal("nil exporter drops() should be 0")
	}
}

// splitLines splits on '\n', dropping a trailing empty element.
func splitLines(b []byte) [][]byte {
	var out [][]byte
	start := 0
	for i, c := range b {
		if c == '\n' {
			out = append(out, b[start:i])
			start = i + 1
		}
	}
	if start < len(b) {
		out = append(out, b[start:])
	}
	return out
}

type webhookTransportFunc func(*http.Request) (*http.Response, error)

func (f webhookTransportFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestExportByteBudgetIncludesBlockedWebhookBatch(t *testing.T) {
	for _, tc := range []struct {
		name      string
		status    int
		abort     bool
		wantDrops uint64
	}{
		{name: "delivered", status: http.StatusNoContent, wantDrops: 2},
		{name: "delivery failed", status: http.StatusServiceUnavailable, wantDrops: 2 + exportWebhookMaxBatch},
		{name: "shutdown deadline", abort: true, wantDrops: 3 + exportWebhookMaxBatch},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := []byte("{}")
			entryBytes := int64(cap(raw) + len(raw) + 2)
			budget := entryBytes * (exportWebhookMaxBatch + 1)
			e := newExporter(discardLogger(), ExportOptions{
				Webhook: "https://export.example/entries", WebhookInterval: time.Hour, BufferBytes: budget,
			})
			started := make(chan int, 1)
			release := make(chan struct{})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var posts int
			e.client.Transport = webhookTransportFunc(func(req *http.Request) (*http.Response, error) {
				posts++
				body, err := io.ReadAll(req.Body)
				_ = req.Body.Close()
				if err != nil {
					return nil, err
				}
				status := http.StatusNoContent
				if posts == 1 {
					started <- len(body)
					select {
					case <-release:
						status = tc.status
					case <-req.Context().Done():
						return nil, req.Context().Err()
					}
				}
				return &http.Response{StatusCode: status, Body: http.NoBody}, nil
			})

			e.export(make([]byte, budget+1))
			for i := 0; i < exportWebhookMaxBatch; i++ {
				e.export(raw)
			}
			go e.run(ctx)
			defer e.seal()
			select {
			case size := <-started:
				if want := exportWebhookMaxBatch*(len(raw)+1) + 1; size != want {
					t.Fatalf("webhook body size = %d, want %d", size, want)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("webhook batch did not start")
			}

			e.export(raw) // One entry fits behind the blocked batch.
			e.export(raw) // This one exceeds the byte limit before the queue is full.
			e.mu.Lock()
			reserved, queued := e.reserved, len(e.ch)
			e.mu.Unlock()
			if reserved != budget || queued != 1 || e.drops() != 2 {
				t.Fatalf("while blocked: reserved=%d want=%d queued=%d drops=%d", reserved, budget, queued, e.drops())
			}

			if tc.abort {
				// Model an expired shutdown deadline with the POST still blocked.
				shutdownCtx, expire := context.WithCancel(context.Background())
				expire()
				(&Server{log: discardLogger(), exporter: e}).stopExporter(shutdownCtx, cancel)
				if got := e.drops(); got != tc.wantDrops {
					t.Fatalf("drops at shutdown return = %d, want %d", got, tc.wantDrops)
				}
			} else {
				e.seal()
				close(release)
			}

			select {
			case <-e.done:
			case <-time.After(3 * time.Second):
				t.Fatal("exporter did not finish")
			}
			if e.reserved != 0 || e.outstanding != 0 || e.drops() != tc.wantDrops {
				t.Fatalf("after drain: reserved=%d outstanding=%d drops=%d want drops=%d",
					e.reserved, e.outstanding, e.drops(), tc.wantDrops)
			}
		})
	}
}
