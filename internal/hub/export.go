package hub

// EXT-4: optional export sink. The hub's ring buffer is otherwise a dead end —
// besides the front WebSocket, nothing forwards the entry stream to a SIEM, a
// data lake or a log pipeline. This taps the same ingest fan-out (see
// handleWorker's MsgEntry case) and ships a copy out to one or both of:
//
//   - a rotating JSONL file (one api.Entry JSON per line), and
//   - a webhook (batched HTTP POST of a JSON array of entries).
//
// This is integration/fan-out, not local storage (distinct from the planned
// HUB-1 persistence). OTLP logs export is deferred to a later pass.
//
// Both backends are opt-in and strictly non-blocking: the export path must
// never slow or block ingestion. A single buffered channel absorbs bursts and
// a lone background goroutine drains it; on overflow the newest entry is
// dropped and counted (k8shark_hub_export_dropped_total), mirroring the worker
// sink's emit discipline (internal/worker/sink.go).

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// exportBufferSize bounds the in-memory hand-off between ingest and the
	// drain goroutine. Large enough to ride out a slow-webhook blip; past it,
	// export drops rather than blocking capture.
	exportBufferSize = 4096
	// defaultExportBufferBytes covers cached JSON and the encoded webhook body.
	defaultExportBufferBytes int64 = 32 << 20
	// defaultExportFileMaxBytes is the JSONL rotation threshold when unset.
	defaultExportFileMaxBytes int64 = 100 << 20 // 100 MiB
	// exportFileRotations bounds retained rotated files: <path>.1 … <path>.N.
	// The oldest is deleted on each rotation, so disk use stays bounded.
	exportFileRotations = 5
	// exportFilePerm is the mode for a freshly created JSONL file.
	exportFilePerm os.FileMode = 0o600
	// defaultWebhookInterval flushes a partial batch this often when unset.
	defaultWebhookInterval = 2 * time.Second
	// exportWebhookMaxBatch flushes early once this many entries accumulate,
	// whichever comes first with the interval.
	exportWebhookMaxBatch = 500
	// exportWebhookTimeout bounds a single POST (the in-flight limit is one
	// POST at a time, so a stuck sink can't wedge the drain past this).
	exportWebhookTimeout = 10 * time.Second
	// exportShutdownTimeout bounds how long Run waits for a final flush so a
	// wedged sink can't hold shutdown open.
	exportShutdownTimeout = 5 * time.Second
)

// newline terminates each JSONL record (raw entry JSON carries none).
var newline = []byte{'\n'}

// ExportOptions configures the export sink. Both backends are independent:
// either, both, or neither may be set. When neither is set newExporter returns
// nil and the hub pays nothing.
type ExportOptions struct {
	// File, when set, appends one api.Entry JSON per line to this path,
	// rotating to <path>.1 … once it grows past FileMaxBytes.
	File string
	// FileMaxBytes overrides the rotation threshold (0 = default).
	FileMaxBytes int64
	// BufferBytes bounds retained payload bytes (0 = default).
	BufferBytes int64
	// Webhook, when set, POSTs batches of entries (a JSON array) to this URL.
	Webhook string
	// WebhookInterval overrides the partial-batch flush interval (0 = default).
	WebhookInterval time.Duration
}

// exporter fans captured entries out to the configured backends. Construct with
// newExporter, start the drain goroutine once with run, feed it entries with
// export (nil-safe), and read its drop counter with drops.
type exporter struct {
	log *slog.Logger

	// ch carries each entry's cached JSON (the store's immutable bytes) to the
	// drain goroutine. Buffered so export never blocks ingestion.
	ch      chan []byte
	dropped atomic.Uint64 // entries lost to backpressure, shutdown or failed delivery
	done    chan struct{} // closed when run returns (shutdown flush barrier)

	// mu serializes admission, reservations and closing the handoff. No sink
	// work runs under it. A reservation follows each entry until delivery.
	mu          sync.Mutex
	bufferBytes int64
	reserved    int64
	outstanding int
	sealed      bool
	aborted     bool

	// file backend; only fileDisabled can change while metrics read it.
	filePath     string
	fileMaxBytes int64
	file         *os.File
	fileSize     int64
	fileDisabled atomic.Bool

	// webhook backend (touched only by the drain goroutine).
	webhookURL      string
	webhookInterval time.Duration
	client          *http.Client
	batch           [][]byte
}

func validateExportWebhook(rawURL string) error {
	if rawURL == "" {
		return nil
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return errors.New("export webhook must be an absolute URL without user info or fragment")
	}
	if u.Scheme == "https" {
		return nil
	}
	if u.Scheme == "http" {
		ip, err := netip.ParseAddr(u.Hostname())
		if err == nil && ip.IsLoopback() {
			return nil
		}
	}
	return errors.New("export webhook requires HTTPS except on a literal loopback address")
}

// newExporter builds an exporter, or returns nil when no backend is configured
// (export and drops are nil-safe).
func newExporter(log *slog.Logger, opts ExportOptions) *exporter {
	if opts.File == "" && opts.Webhook == "" {
		return nil
	}
	e := &exporter{
		log:         log,
		ch:          make(chan []byte, exportBufferSize),
		done:        make(chan struct{}),
		bufferBytes: opts.BufferBytes,
	}
	if e.bufferBytes <= 0 {
		e.bufferBytes = defaultExportBufferBytes
	}
	if opts.File != "" {
		e.filePath = opts.File
		e.fileMaxBytes = opts.FileMaxBytes
		if e.fileMaxBytes <= 0 {
			e.fileMaxBytes = defaultExportFileMaxBytes
		}
	}
	if opts.Webhook != "" {
		e.webhookURL = opts.Webhook
		e.webhookInterval = opts.WebhookInterval
		if e.webhookInterval <= 0 {
			e.webhookInterval = defaultWebhookInterval
		}
		e.client = &http.Client{
			Timeout:       exportWebhookTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	return e
}

// entryBytes charges the cached allocation and, for webhook export, its
// share of the JSON array. Two framing bytes per entry cover even a batch of one.
func (e *exporter) entryBytes(raw []byte) int64 {
	size := int64(cap(raw))
	if e.webhookURL != "" {
		size += int64(len(raw)) + 2
	}
	return size
}

// export never waits for space or delivery. Oversized entries and entries
// arriving after the handoff is sealed follow the same drop-newest policy.
func (e *exporter) export(raw []byte) {
	if e == nil || raw == nil {
		return
	}
	size := e.entryBytes(raw)
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.sealed && size <= e.bufferBytes-e.reserved {
		select {
		case e.ch <- raw:
			e.reserved += size
			e.outstanding++
			return
		default:
		}
	}
	e.dropped.Add(1)
}

func (e *exporter) seal() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.sealed {
		e.sealed = true
		close(e.ch)
	}
}

// abort accounts for all unfinished deliveries before shutdown returns, even
// if a file operation is still blocked in the kernel.
func (e *exporter) abort() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.aborted {
		return
	}
	e.aborted = true
	e.dropped.Add(uint64(e.outstanding))
	// The handoff is already sealed. Release queued payloads even if the
	// drain goroutine is still inside a file operation.
	for raw := range e.ch {
		e.reserved -= e.entryBytes(raw)
		e.outstanding--
	}
}

func (e *exporter) finish(n int, size int64, failed bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.reserved -= size
	e.outstanding -= n
	if failed && !e.aborted {
		e.dropped.Add(uint64(n))
	}
}

// drops reports how many entries the sink has dropped. Nil-safe.
func (e *exporter) drops() uint64 {
	if e == nil {
		return 0
	}
	return e.dropped.Load()
}

// run drains the handoff until seal closes it. ctx is the separate I/O
// cancellation signal for when the shutdown deadline expires.
func (e *exporter) run(ctx context.Context) {
	defer close(e.done)

	if e.filePath != "" {
		if err := e.openFile(); err != nil {
			e.disableFile("open", err)
		}
	}
	defer e.closeFile()

	var tick <-chan time.Time
	if e.webhookURL != "" {
		t := time.NewTicker(e.webhookInterval)
		defer t.Stop()
		tick = t.C
	}

	for {
		select {
		case raw, ok := <-e.ch:
			if !ok {
				e.flushWebhook(ctx)
				return
			}
			e.consume(ctx, raw)
		case <-tick:
			e.flushWebhook(ctx)
		}
	}
}

func (e *exporter) consume(ctx context.Context, raw []byte) {
	if ctx.Err() != nil {
		e.finish(1, e.entryBytes(raw), true)
		return
	}
	e.writeFile(raw)
	if e.webhookURL == "" {
		e.finish(1, e.entryBytes(raw), e.file == nil)
		return
	}
	e.batch = append(e.batch, raw)
	if len(e.batch) >= exportWebhookMaxBatch {
		e.flushWebhook(ctx)
	}
}

// --- JSONL file backend ----------------------------------------------------

func (e *exporter) openFile() error {
	f, err := os.OpenFile(e.filePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, exportFilePerm)
	if err != nil {
		return err
	}
	info, err := f.Stat()
	if err == nil && !info.Mode().IsRegular() {
		err = errors.New("export path must be a regular file")
	}
	if err == nil && info.Mode().Perm()&^exportFilePerm != 0 {
		err = f.Chmod(exportFilePerm)
	}
	if err != nil {
		_ = f.Close()
		return err
	}
	e.file = f
	e.fileSize = info.Size()
	return nil
}

// writeFile appends one JSONL record, rotating once the file grows past the
// size cap. A write error disables the file backend rather than wedging the
// drain (the webhook, if any, keeps working).
func (e *exporter) writeFile(raw []byte) {
	if e.file == nil {
		return
	}
	n, err := e.file.Write(raw)
	if err == nil {
		var m int
		m, err = e.file.Write(newline)
		n += m
	}
	if err != nil {
		e.disableFile("write", err)
		return
	}
	e.fileSize += int64(n)
	if e.fileSize >= e.fileMaxBytes {
		e.rotate()
	}
}

// rotate shifts <path>.(N-1) → <path>.N (dropping the oldest), moves the live
// file to <path>.1, and reopens a fresh live file. Best-effort: any failure
// disables the file backend instead of blocking the drain goroutine.
func (e *exporter) rotate() {
	e.closeFile()
	if err := os.Remove(fmt.Sprintf("%s.%d", e.filePath, exportFileRotations)); err != nil && !errors.Is(err, os.ErrNotExist) {
		e.disableFile("rotate", err)
		return
	}
	for i := exportFileRotations - 1; i >= 1; i-- {
		if err := os.Rename(fmt.Sprintf("%s.%d", e.filePath, i), fmt.Sprintf("%s.%d", e.filePath, i+1)); err != nil && !errors.Is(err, os.ErrNotExist) {
			e.disableFile("rotate", err)
			return
		}
	}
	if err := os.Rename(e.filePath, e.filePath+".1"); err != nil {
		e.disableFile("rotate", err)
		return
	}
	if err := e.openFile(); err != nil {
		e.disableFile("reopen after rotate", err)
	}
}

func (e *exporter) disableFile(operation string, err error) {
	e.fileDisabled.Store(true)
	e.log.Error("file export disabled", "operation", operation, "path", e.filePath, "err", err)
	e.closeFile()
}

func (e *exporter) closeFile() {
	if e.file != nil {
		_ = e.file.Close()
		e.file = nil
	}
}

// --- webhook backend -------------------------------------------------------

// flushWebhook POSTs the accumulated batch as a JSON array and clears it. The
// batch is dropped (counted) if the request can't be built, the POST fails or
// times out, or the sink answers non-2xx — the export path must never wedge on
// an unreachable endpoint.
func (e *exporter) flushWebhook(ctx context.Context) {
	if e.webhookURL == "" || len(e.batch) == 0 {
		return
	}
	n := len(e.batch)
	var size int64
	for _, raw := range e.batch {
		size += e.entryBytes(raw)
	}
	delivered := false
	defer func() {
		clear(e.batch)
		e.batch = e.batch[:0]
		e.finish(n, size, !delivered)
	}()
	if ctx.Err() != nil {
		return
	}

	body := assembleEntryArray(e.batch)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.webhookURL, bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := e.client.Do(req)
	if err != nil {
		var requestErr *url.Error
		if errors.As(err, &requestErr) {
			err = requestErr.Err // do not log the configured URL
		}
		e.log.Warn("export webhook POST failed; dropping batch", "entries", n, "err", err)
		return
	}
	_, _ = io.CopyN(io.Discard, resp.Body, 4096)
	_ = resp.Body.Close()
	delivered = resp.StatusCode >= 200 && resp.StatusCode < 300
	if !delivered {
		e.log.Warn("export webhook non-2xx; dropping batch", "status", resp.StatusCode, "entries", n)
	}
}

// assembleEntryArray splices cached per-entry JSON into a single JSON array,
// mirroring assembleBatch (server.go) but without the WebSocket envelope — the
// webhook body is a bare array of api.Entry objects.
func assembleEntryArray(raws [][]byte) []byte {
	size := 2 + max(0, len(raws)-1) // brackets and commas
	for _, r := range raws {
		size += len(r)
	}
	b := make([]byte, 0, size)
	b = append(b, '[')
	for i, r := range raws {
		if i > 0 {
			b = append(b, ',')
		}
		b = append(b, r...)
	}
	return append(b, ']')
}
