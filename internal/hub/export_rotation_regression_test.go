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
	var webhook bytes.Buffer
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(&webhook, r.Body)
	}))
	defer srv.Close()
	s := New(slog.New(slog.NewTextHandler(&log, nil)), Options{ExportFile: path, ExportFileMaxBytes: 1, ExportWebhook: srv.URL})
	e := s.exporter
	if err := e.openFile(); err != nil {
		t.Fatal(err)
	}
	e.consume([]byte(`{"id":"first"}`))
	e.consume([]byte(`{"id":"second"}`))
	e.flushWebhook()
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
	if got := webhook.String(); got != `[{"id":"first"},{"id":"second"}]` {
		t.Errorf("webhook body = %q", got)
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
