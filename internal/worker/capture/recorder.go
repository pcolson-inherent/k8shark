package capture

import (
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
	"sync"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

// Recorder errors. Every failure mode is an explicit returned error — the
// recorder never silently drops, truncates, pads or reorders anything.
var (
	// ErrEmptyScope means the admission did not name any traffic. Recorders
	// are only ever opened for an explicit, non-empty capture scope.
	ErrEmptyScope = errors.New("capture admission requires a non-empty scope")
	// ErrUnsupportedLinkType means the declared link type cannot be vouched
	// for; only Ethernet is currently supported (see RecorderConfig).
	ErrUnsupportedLinkType = errors.New("unsupported pcap link type")
	// ErrInvalidConfig means a RecorderConfig field was zero or out of range.
	// No default is substituted — a misconfigured capture fails at open.
	ErrInvalidConfig = errors.New("invalid recorder configuration")
	// ErrClosed means the recorder has been closed and accepts no more writes.
	ErrClosed = errors.New("recorder is closed")
	// ErrDurationExceeded means a write arrived at or after the MaxDuration
	// deadline measured from open.
	ErrDurationExceeded = errors.New("recording duration exceeded")
	// ErrBudgetExceeded means a write would push total emitted bytes (global
	// header and record headers included) past MaxBytes. It is refused
	// before it happens, so the output never crosses the bound.
	ErrBudgetExceeded = errors.New("recording byte budget exceeded")
	// ErrSnaplenExceeded means a frame's captured bytes are larger than the
	// configured snaplen. Oversized frames are rejected, never truncated.
	ErrSnaplenExceeded = errors.New("captured frame exceeds snaplen")
	// ErrInvalidPacket means the supplied frame or its metadata violates the
	// packet contract (zero or pre-epoch timestamp, empty frame, capture
	// length not matching the supplied bytes, wire length below capture
	// length, ...). The recorder refuses rather than inventing metadata.
	ErrInvalidPacket = errors.New("invalid captured packet")
)

// Scope names the traffic a capture admission covers. The vocabulary is
// deliberately bare and provisional: the real scope model (selectors,
// workloads, endpoint filters, ...) belongs to the capture-scope gate that
// will mint admissions at the integration seam. The recorder never
// interprets the contents — it only requires the scope to be non-empty, so a
// recorder can never come into existence for "all traffic" by accident.
type Scope struct {
	// Namespaces lists the namespaces the capture is admitted for. At least
	// one entry is required and no entry may be blank.
	Namespaces []string
}

func (s Scope) valid() bool {
	if len(s.Namespaces) == 0 {
		return false
	}
	for _, ns := range s.Namespaces {
		if strings.TrimSpace(ns) == "" {
			return false
		}
	}
	return true
}

// Admission is the explicit permission a Recorder must be opened with. It is
// minted by the capture-scope gate (not part of this foundation): the worker
// will hand recorders admissions for the scopes an operator explicitly
// enabled. An admission proves a scope was declared — it is NOT proof the
// scope was evaluated against the traffic; that enforcement belongs to the
// gate, upstream of any retention or recording.
type Admission struct {
	// Scope is the traffic this admission covers; it must be non-empty.
	Scope Scope
}

// RecorderConfig configures a Recorder. Every field is required; NewRecorder
// rejects zero or out-of-range values instead of substituting defaults, so a
// misconfigured capture fails loudly at open time rather than recording
// something nobody asked for.
type RecorderConfig struct {
	// LinkType is declared in the pcap global header and is the only link
	// type this recorder accepts. Only layers.LinkTypeEthernet is supported:
	// the worker's AF_PACKET source decodes every frame as Ethernet, so that
	// is the only link type this foundation can vouch for. Other link types
	// are rejected, not guessed at.
	LinkType layers.LinkType

	// Snaplen is the per-packet cap in bytes and the snapshot length declared
	// in the global header. Frames whose captured bytes exceed it are
	// rejected, never truncated: deciding how much of a frame to keep is the
	// capturing side's job, and silent truncation would change what the
	// capture means.
	Snaplen int

	// MaxBytes bounds the total bytes the recorder may emit, including the
	// 24-byte global header and every 16-byte record header. The bound is
	// exact: a write that would cross it is refused before it happens.
	MaxBytes int64

	// MaxDuration bounds the recording window, measured from open. Writes
	// arriving at or after the deadline are refused with ErrDurationExceeded;
	// the recorder runs no timers of its own, so the check is lazy on write.
	MaxDuration time.Duration
}

// Sizes of the classic pcap structures the byte budget has to account for.
const (
	pcapGlobalHeaderSize = 24 // bytes
	pcapRecordHeaderSize = 16 // bytes
)

// Recorder turns explicitly supplied captured frames into a standards-
// compliant classic .pcap stream (magic 0xa1b2c3d4, v2.4): the original
// capture timestamps, the real capture-vs-wire lengths, one declared link
// type, and the caller's bytes verbatim. It never synthesizes, pads,
// truncates, reorders or restamps anything — input that violates the packet
// contract is rejected with an error, not repaired.
//
// STATUS — fixture-only foundation, NOT WIRED. This is the writer half of the
// P1 real-PCAP feature and is deliberately unreachable from production: no
// CLI command, hub route or MCP tool references it, and the worker hot path
// (worker.go's capture loop) does not call it. Nothing may start feeding it
// until the capture-scope gate is integrated at the seam described below.
//
// What remains before an operator can safely use it — the integration seam:
//
//  1. Scope enforcement BEFORE retention. NewRecorder requires an Admission
//     carrying a non-empty Scope, but the recorder never evaluates the scope:
//     deciding which packets it admits is the capture-scope gate's job, and
//     that gate must run before any frame is written here — and before raw
//     frame bytes are retained anywhere else. An admission is a declaration,
//     not enforcement.
//  2. Explicit opt-in. Real frames carry full L2-L7 payloads. Recording must
//     be an operator decision per capture session — never a silent fallback,
//     never a side effect of another feature (compare the demo-feed rule).
//  3. Size and duration bounds. MaxBytes/MaxDuration/Snaplen bound one
//     recorder; the integration must additionally bound how many recorders a
//     session may open, what storage they may write to, and how a budget
//     hit is surfaced (the recorder fails writes loudly; the caller decides
//     what the operator sees).
//  4. Payload privacy. Unlike the hub's retained views — redacted credential
//     headers, scrubbed raw samples, metadata capture profiles — a real PCAP
//     keeps everything within scope byte-for-byte, including credentials in
//     cleartext protocols and any plaintext adjacent to encrypted flows.
//     Export paths must state this plainly and storage must be treated as
//     sensitive.
//
// The caller owns the underlying writer: the Recorder writes to it, never
// closes it, and retains none of the packet data (no goroutines, timers,
// channels or buffers of its own — only counters, so there is no background
// heap growth). Frames are written synchronously; after a failed write the
// output may contain a partial record and the caller should treat the stream
// as corrupt.
type Recorder struct {
	mu      sync.Mutex
	cw      *countingWriter
	pw      *pcapgo.Writer
	cfg     RecorderConfig
	started time.Time
	now     func() time.Time // injectable for tests; set at construction
	packets uint64
	closed  bool
}

// NewRecorder opens a recorder on w under the given admission and config.
// The 24-byte global header is written immediately, so a writer that cannot
// even accept the header fails here rather than at the first packet. The
// caller owns w and must close it when done; Close does not touch it.
func NewRecorder(w io.Writer, adm Admission, cfg RecorderConfig) (*Recorder, error) {
	if !adm.Scope.valid() {
		return nil, fmt.Errorf("%w: an admission must name at least one non-blank namespace", ErrEmptyScope)
	}
	if cfg.LinkType != layers.LinkTypeEthernet {
		return nil, fmt.Errorf("%w: %d (only Ethernet is supported)", ErrUnsupportedLinkType, cfg.LinkType)
	}
	if cfg.Snaplen <= 0 || cfg.Snaplen > math.MaxUint32 {
		return nil, fmt.Errorf("%w: snaplen %d outside 1..%d", ErrInvalidConfig, cfg.Snaplen, math.MaxUint32)
	}
	if cfg.MaxBytes < pcapGlobalHeaderSize {
		return nil, fmt.Errorf("%w: max bytes %d cannot hold the %d-byte pcap header", ErrInvalidConfig, cfg.MaxBytes, pcapGlobalHeaderSize)
	}
	if cfg.MaxDuration <= 0 {
		return nil, fmt.Errorf("%w: max duration %s must be positive", ErrInvalidConfig, cfg.MaxDuration)
	}
	cw := &countingWriter{w: w}
	pw := pcapgo.NewWriter(cw)
	if err := pw.WriteFileHeader(uint32(cfg.Snaplen), cfg.LinkType); err != nil {
		return nil, fmt.Errorf("writing pcap header: %w", err)
	}
	r := &Recorder{cw: cw, pw: pw, cfg: cfg, now: time.Now}
	r.started = r.currentTime()
	return r, nil
}

// Write appends one captured frame exactly as supplied.
//
// The packet contract (every violation is an error; nothing is repaired):
//
//   - ci.Timestamp must be the original capture time: non-zero, with Unix
//     seconds in the pcap uint32 range and valid nanoseconds. A zero timestamp
//     is refused rather than stamped with time.Now() — pcapgo would silently
//     invent one, and an invented capture time is invented metadata.
//   - data is the frame's captured bytes; ci.CaptureLength must equal
//     len(data), and ci.Length (the on-wire length) must be >=
//     CaptureLength. A frame the capturing side truncated keeps its real
//     wire length in ci.Length; the recorder never adjusts either number.
//   - len(data) must not exceed the configured snaplen (ErrSnaplenExceeded).
//   - ci.InterfaceIndex and ci.AncillaryData have no representation in
//     classic pcap and are ignored; the recorder never invents values for
//     them.
//
// Timestamps are written at the classic microsecond resolution: sub-
// microsecond components are truncated, never replaced. A write is refused
// before it happens if it would exceed MaxBytes or arrive at/after
// MaxDuration from open. Errors from the underlying writer are returned,
// never swallowed.
func (r *Recorder) Write(ci gopacket.CaptureInfo, data []byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return ErrClosed
	}
	if elapsed := r.currentTime().Sub(r.started); elapsed >= r.cfg.MaxDuration {
		return fmt.Errorf("%w: %s elapsed of the %s window", ErrDurationExceeded, elapsed.Round(time.Millisecond), r.cfg.MaxDuration)
	}
	if err := validateCapturedPacket(ci, data, r.cfg.Snaplen); err != nil {
		return err
	}
	record := int64(pcapRecordHeaderSize) + int64(len(data))
	if r.cw.n+record > r.cfg.MaxBytes {
		return fmt.Errorf("%w: %d of %d bytes used, the packet record needs %d more", ErrBudgetExceeded, r.cw.n, r.cfg.MaxBytes, record)
	}
	if err := r.pw.WritePacket(ci, data); err != nil {
		return fmt.Errorf("writing packet: %w", err)
	}
	r.packets++
	return nil
}

// Close finalizes the recorder: later writes fail with ErrClosed. It is
// idempotent and cannot fail — there is nothing to flush (writes go straight
// through to the caller's writer) and nothing to release (no goroutines,
// timers or retained buffers). The caller remains responsible for closing
// the underlying writer and for whatever a failed write left behind.
func (r *Recorder) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closed = true
}

// Stats reports the recorder's accounting: how many frames were written and
// how many bytes have been emitted so far, global header included. Safe to
// call after Close; it never blocks on the underlying writer.
func (r *Recorder) Stats() (packets uint64, bytes int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.packets, r.cw.n
}

func (r *Recorder) currentTime() time.Time {
	if r.now == nil {
		return time.Now()
	}
	return r.now()
}

// validateCapturedPacket enforces the packet contract without touching the
// underlying writer, so a rejected packet leaves the output byte-identical.
func validateCapturedPacket(ci gopacket.CaptureInfo, data []byte, snaplen int) error {
	ts := ci.Timestamp
	if ts.IsZero() {
		return fmt.Errorf("%w: zero timestamp (the recorder never invents one)", ErrInvalidPacket)
	}
	if seconds := ts.Unix(); seconds < 0 {
		return fmt.Errorf("%w: timestamp %s is before the unix epoch", ErrInvalidPacket, ts)
	} else if seconds > math.MaxUint32 {
		return fmt.Errorf("%w: timestamp %s exceeds the pcap seconds field", ErrInvalidPacket, ts)
	}
	if ns := ts.Nanosecond(); ns < 0 || ns >= int(time.Second) {
		return fmt.Errorf("%w: timestamp %s has out-of-range nanoseconds %d", ErrInvalidPacket, ts, ns)
	}
	if len(data) == 0 {
		return fmt.Errorf("%w: empty frame", ErrInvalidPacket)
	}
	if ci.CaptureLength != len(data) {
		return fmt.Errorf("%w: capture length %d != %d bytes supplied", ErrInvalidPacket, ci.CaptureLength, len(data))
	}
	if ci.Length < ci.CaptureLength {
		return fmt.Errorf("%w: wire length %d < capture length %d", ErrInvalidPacket, ci.Length, ci.CaptureLength)
	}
	if ci.Length > math.MaxUint32 {
		return fmt.Errorf("%w: wire length %d exceeds the pcap format", ErrInvalidPacket, ci.Length)
	}
	if len(data) > snaplen {
		return fmt.Errorf("%w: %d captured bytes exceed snaplen %d", ErrSnaplenExceeded, len(data), snaplen)
	}
	return nil
}

// countingWriter tallies every byte handed to the underlying writer so the
// byte budget accounts for the global header and record headers exactly,
// without the recorder retaining any packet data itself.
type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}
