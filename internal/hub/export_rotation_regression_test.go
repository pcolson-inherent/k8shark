package hub

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestExportRotationPreservesArchivesOnFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "entries.jsonl")
	if err := os.WriteFile(path+".1", []byte("previous archive\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for i := 2; i <= exportFileRotations; i++ {
		dir := path + "." + strconv.Itoa(i)
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "keep"), []byte("archive"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var log bytes.Buffer
	webhook := make(chan []byte, 2)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read webhook body: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		webhook <- body
	}))
	defer srv.Close()
	s := New(slog.New(slog.NewTextHandler(&log, nil)), Options{
		ExportFile: path, ExportFileMaxBytes: 1, ExportWebhook: srv.URL, ExportWebhookInterval: time.Hour,
	})
	e := s.exporter
	first, second := []byte(`{"id":"first"}`), []byte(`{"id":"second"}`)
	e.export(first)
	e.export(second)
	wantReserved := int64(cap(first) + cap(second) + len(first) + len(second) + 4)
	if e.reserved != wantReserved || e.outstanding != 2 {
		t.Fatalf("before drain: reserved=%d want=%d outstanding=%d want=2", e.reserved, wantReserved, e.outstanding)
	}
	stop := runExporter(e)
	stop()
	if e.reserved != 0 || e.outstanding != 0 || e.drops() != 0 {
		t.Errorf("after drain: reserved=%d outstanding=%d drops=%d, want all zero", e.reserved, e.outstanding, e.drops())
	}
	for name, want := range map[string]string{path: "{\"id\":\"first\"}\n", path + ".1": "previous archive\n"} {
		got, err := os.ReadFile(name)
		if err != nil || string(got) != want {
			t.Errorf("%s = %q, err %v; want %q", name, got, err, want)
		}
	}
	if !strings.Contains(log.String(), "file export disabled") || !strings.Contains(log.String(), "operation=rotate") {
		t.Errorf("missing rotation error log: %s", log.String())
	}
	rec := httptest.NewRecorder()
	s.handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if !strings.Contains(rec.Body.String(), "\nk8shark_hub_export_file_disabled 1\n") {
		t.Error("file-disabled metric not set")
	}
	select {
	case got := <-webhook:
		if string(got) != `[{"id":"first"},{"id":"second"}]` {
			t.Errorf("webhook body = %q", got)
		}
	default:
		t.Error("webhook did not receive a batch")
	}
}

func TestExportRotationWithSparseArchives(t *testing.T) {
	path := filepath.Join(t.TempDir(), "entries.jsonl")
	for name, content := range map[string]string{path: "active", path + ".1": "first", path + ".3": "third"} {
		if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	e := newExporter(discardLogger(), ExportOptions{File: path})
	if err := e.openFile(); err != nil {
		t.Fatal(err)
	}
	e.rotate()
	defer e.closeFile()
	if e.fileDisabled.Load() || e.file == nil {
		t.Fatal("sparse rotation disabled file export")
	}
	for name, want := range map[string]string{path: "", path + ".1": "active", path + ".2": "first", path + ".4": "third"} {
		got, err := os.ReadFile(name)
		if err != nil || string(got) != want {
			t.Errorf("%s = %q, err %v; want %q", name, got, err, want)
		}
	}
}
