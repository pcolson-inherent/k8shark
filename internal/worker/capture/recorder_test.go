package capture

import (
	"bytes"
	"errors"
	"io"
	"math"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

// Fixture-only tests for the real-PCAP recorder. Every frame here is
// synthetic — built byte-by-byte below, never captured — and compliance is
// verified by reading the emitted stream back with pcapgo (an independent
// pcap implementation), not by re-running the recorder's own writer.

func recorderAdmission() Admission {
	return Admission{Scope: Scope{Namespaces: []string{"payments"}}}
}

func recorderConfig(snaplen int) RecorderConfig {
	return RecorderConfig{
		LinkType:    layers.LinkTypeEthernet,
		Snaplen:     snaplen,
		MaxBytes:    1 << 20,
		MaxDuration: time.Minute,
	}
}

// recorderFrame builds a deterministic synthetic Ethernet frame of n bytes
// filled with fill after a minimal Ethernet header. Protocol validity is
// irrelevant: the recorder stores bytes verbatim.
func recorderFrame(n int, fill byte) []byte {
	b := make([]byte, n)
	copy(b, []byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x01})     // dst MAC
	copy(b[6:], []byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x02}) // src MAC
	b[12], b[13] = 0x08, 0x00                               // EtherType IPv4
	for i := 14; i < n; i++ {
		b[i] = fill
	}
	return b
}

func recorderCI(ts time.Time, capLen, wireLen int) gopacket.CaptureInfo {
	return gopacket.CaptureInfo{Timestamp: ts, CaptureLength: capLen, Length: wireLen}
}

// errFailingWriter fails every Write with a distinctive error.
type errFailingWriter struct{ err error }

func (w errFailingWriter) Write(p []byte) (int, error) { return 0, w.err }

func TestRecorderRoundTripPreservesEverything(t *testing.T) {
	var buf bytes.Buffer
	r, err := NewRecorder(&buf, recorderAdmission(), recorderConfig(128))
	if err != nil {
		t.Fatalf("NewRecorder: %v", err)
	}

	base := time.Date(2026, 3, 14, 15, 9, 26, 123456000, time.UTC)
	frameA := recorderFrame(64, 0xAA)
	// A frame the capturing side truncated: fewer captured bytes than went on
	// the wire. The real wire length must survive into the record header.
	frameB := recorderFrame(40, 0xBB)
	// Sub-microsecond components are truncated to the classic µs resolution,
	// never replaced or rounded: 1600ns truncates to 1µs (rounding would give
	// 2µs).
	frameC := recorderFrame(90, 0xCC)

	cases := []struct {
		ci   gopacket.CaptureInfo
		raw  []byte
		want gopacket.CaptureInfo // what the reader must hand back
	}{
		{recorderCI(base, 64, 64), frameA, recorderCI(base, 64, 64)},
		{recorderCI(base.Add(time.Second), 40, 1514), frameB, recorderCI(base.Add(time.Second), 40, 1514)},
		{recorderCI(time.Unix(math.MaxUint32, 1600), 90, 90), frameC, recorderCI(time.Unix(math.MaxUint32, 1000), 90, 90)},
	}
	for _, c := range cases {
		if err := r.Write(c.ci, c.raw); err != nil {
			t.Fatalf("Write: %v", err)
		}
	}
	r.Close()
	if pkts, n := r.Stats(); pkts != 3 || n != int64(buf.Len()) {
		t.Fatalf("Stats = (%d, %d), want (3, %d)", pkts, n, buf.Len())
	}

	pr, err := pcapgo.NewReader(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatalf("reading back emitted pcap: %v", err)
	}
	if lt := pr.LinkType(); lt != layers.LinkTypeEthernet {
		t.Errorf("link type = %v, want Ethernet", lt)
	}
	if snap := pr.Snaplen(); snap != 128 {
		t.Errorf("snaplen = %d, want 128", snap)
	}
	for i, c := range cases {
		gotData, gotCI, err := pr.ReadPacketData()
		if err != nil {
			t.Fatalf("packet %d: ReadPacketData: %v", i, err)
		}
		if !gotCI.Timestamp.Equal(c.want.Timestamp) {
			t.Errorf("packet %d: timestamp = %v, want %v", i, gotCI.Timestamp, c.want.Timestamp)
		}
		if gotCI.CaptureLength != c.want.CaptureLength {
			t.Errorf("packet %d: capture length = %d, want %d", i, gotCI.CaptureLength, c.want.CaptureLength)
		}
		if gotCI.Length != c.want.Length {
			t.Errorf("packet %d: wire length = %d, want %d", i, gotCI.Length, c.want.Length)
		}
		if !bytes.Equal(gotData, c.raw) {
			t.Errorf("packet %d: frame bytes differ from what was supplied", i)
		}
	}
	if _, _, err := pr.ReadPacketData(); err == nil {
		t.Error("reader returned a 4th packet; recorder emitted more than it wrote")
	}
}

func TestRecorderRejectsEmptyScope(t *testing.T) {
	cases := map[string]Admission{
		"no namespaces":        {},
		"empty slice":          {Scope: Scope{Namespaces: []string{}}},
		"blank namespace":      {Scope: Scope{Namespaces: []string{""}}},
		"whitespace namespace": {Scope: Scope{Namespaces: []string{"  \t "}}},
		"one blank of two":     {Scope: Scope{Namespaces: []string{"payments", " "}}},
	}
	for name, adm := range cases {
		var buf bytes.Buffer
		if _, err := NewRecorder(&buf, adm, recorderConfig(64)); !errors.Is(err, ErrEmptyScope) {
			t.Errorf("%s: error = %v, want ErrEmptyScope", name, err)
		}
		if buf.Len() != 0 {
			t.Errorf("%s: refused admission still emitted %d bytes", name, buf.Len())
		}
	}
}

func TestRecorderRejectsUnsupportedLinkType(t *testing.T) {
	for _, lt := range []layers.LinkType{
		layers.LinkTypeNull,
		layers.LinkTypeRaw,
		layers.LinkTypeLinuxSLL,
		layers.LinkTypeIPv4,
		layers.LinkTypeEthernet + 1,
	} {
		cfg := recorderConfig(64)
		cfg.LinkType = lt
		var buf bytes.Buffer
		if _, err := NewRecorder(&buf, recorderAdmission(), cfg); !errors.Is(err, ErrUnsupportedLinkType) {
			t.Errorf("link type %d: error = %v, want ErrUnsupportedLinkType", lt, err)
		}
	}
}

func TestRecorderRejectsInvalidConfig(t *testing.T) {
	mutate := func(f func(*RecorderConfig)) RecorderConfig {
		cfg := recorderConfig(64)
		f(&cfg)
		return cfg
	}
	cases := map[string]RecorderConfig{
		"zero snaplen":           mutate(func(c *RecorderConfig) { c.Snaplen = 0 }),
		"negative snaplen":       mutate(func(c *RecorderConfig) { c.Snaplen = -1 }),
		"snaplen above pcap max": mutate(func(c *RecorderConfig) { c.Snaplen = math.MaxUint32 + 1 }),
		"max bytes below header": mutate(func(c *RecorderConfig) { c.MaxBytes = pcapGlobalHeaderSize - 1 }),
		"zero duration":          mutate(func(c *RecorderConfig) { c.MaxDuration = 0 }),
		"negative duration":      mutate(func(c *RecorderConfig) { c.MaxDuration = -time.Second }),
	}
	for name, cfg := range cases {
		var buf bytes.Buffer
		if _, err := NewRecorder(&buf, recorderAdmission(), cfg); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("%s: error = %v, want ErrInvalidConfig", name, err)
		}
		if buf.Len() != 0 {
			t.Errorf("%s: refused config still emitted %d bytes", name, buf.Len())
		}
	}
}

func TestRecorderWritesGlobalHeaderAtOpen(t *testing.T) {
	var buf bytes.Buffer
	r, err := NewRecorder(&buf, recorderAdmission(), recorderConfig(128))
	if err != nil {
		t.Fatalf("NewRecorder: %v", err)
	}
	defer r.Close()
	if buf.Len() != pcapGlobalHeaderSize {
		t.Fatalf("bytes after open = %d, want the %d-byte global header", buf.Len(), pcapGlobalHeaderSize)
	}
	// The header must be a valid classic pcap header an independent reader
	// accepts — not just 24 bytes of the right length.
	pr, err := pcapgo.NewReader(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatalf("global header is not a valid pcap header: %v", err)
	}
	if lt := pr.LinkType(); lt != layers.LinkTypeEthernet {
		t.Errorf("header link type = %v, want Ethernet", lt)
	}
	if _, _, err := pr.ReadPacketData(); !errors.Is(err, io.EOF) {
		t.Errorf("empty stream: ReadPacketData = %v, want io.EOF", err)
	}
}

func TestRecorderRejectsInvalidPackets(t *testing.T) {
	base := time.Date(2026, 3, 14, 15, 9, 26, 0, time.UTC)
	frame := recorderFrame(64, 0xAA)

	cases := []struct {
		name    string
		snaplen int
		ci      gopacket.CaptureInfo
		data    []byte
		want    error
	}{
		{
			name: "zero timestamp", snaplen: 128,
			ci: recorderCI(time.Time{}, 64, 64), data: frame, want: ErrInvalidPacket,
		},
		{
			name: "pre-epoch timestamp", snaplen: 128,
			ci: recorderCI(time.Unix(-1, 5e8), 64, 64), data: frame, want: ErrInvalidPacket,
		},
		{
			name: "timestamp beyond pcap format", snaplen: 128,
			ci: recorderCI(time.Unix(math.MaxUint32+1, 0), 64, 64), data: frame, want: ErrInvalidPacket,
		},
		{
			name: "empty frame", snaplen: 128,
			ci: recorderCI(base, 0, 0), data: nil, want: ErrInvalidPacket,
		},
		{
			name: "capture length below supplied bytes", snaplen: 128,
			ci: recorderCI(base, 40, 64), data: frame, want: ErrInvalidPacket,
		},
		{
			name: "capture length above supplied bytes", snaplen: 128,
			ci: recorderCI(base, 90, 90), data: frame, want: ErrInvalidPacket,
		},
		{
			name: "wire length below capture length", snaplen: 128,
			ci: recorderCI(base, 64, 40), data: frame, want: ErrInvalidPacket,
		},
		{
			name: "wire length beyond pcap format", snaplen: 128,
			ci: recorderCI(base, 64, math.MaxUint32+1), data: frame, want: ErrInvalidPacket,
		},
		{
			name: "frame exceeds snaplen", snaplen: 32,
			ci: recorderCI(base, 64, 64), data: frame, want: ErrSnaplenExceeded,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			r, err := NewRecorder(&buf, recorderAdmission(), recorderConfig(tc.snaplen))
			if err != nil {
				t.Fatalf("NewRecorder: %v", err)
			}
			defer r.Close()

			before := buf.Len()
			err = r.Write(tc.ci, tc.data)
			if !errors.Is(err, tc.want) {
				t.Fatalf("Write error = %v, want %v", err, tc.want)
			}
			if buf.Len() != before {
				t.Errorf("rejected packet changed the output (%d -> %d bytes)", before, buf.Len())
			}
			if pkts, _ := r.Stats(); pkts != 0 {
				t.Errorf("rejected packet counted: packets = %d, want 0", pkts)
			}
		})
	}
}

func TestRecorderIgnoresUnrepresentableCaptureInfoFields(t *testing.T) {
	var buf bytes.Buffer
	r, err := NewRecorder(&buf, recorderAdmission(), recorderConfig(128))
	if err != nil {
		t.Fatalf("NewRecorder: %v", err)
	}
	defer r.Close()

	base := time.Date(2026, 3, 14, 15, 9, 26, 0, time.UTC)
	ci := recorderCI(base, 64, 64)
	ci.InterfaceIndex = 7
	ci.AncillaryData = []interface{}{"vlan:100"}
	if err := r.Write(ci, recorderFrame(64, 0xAA)); err != nil {
		t.Fatalf("Write: %v", err)
	}
	r.Close()

	pr, err := pcapgo.NewReader(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	_, gotCI, err := pr.ReadPacketData()
	if err != nil {
		t.Fatalf("ReadPacketData: %v", err)
	}
	if gotCI.InterfaceIndex != 0 {
		t.Errorf("interface index = %d, want 0 (classic pcap has no such field)", gotCI.InterfaceIndex)
	}
	if gotCI.AncillaryData != nil {
		t.Errorf("ancillary data = %v, want nil (classic pcap has no such field)", gotCI.AncillaryData)
	}
}

func TestRecorderRefusesAfterClose(t *testing.T) {
	var buf bytes.Buffer
	r, err := NewRecorder(&buf, recorderAdmission(), recorderConfig(128))
	if err != nil {
		t.Fatalf("NewRecorder: %v", err)
	}
	base := time.Date(2026, 3, 14, 15, 9, 26, 0, time.UTC)
	if err := r.Write(recorderCI(base, 64, 64), recorderFrame(64, 0xAA)); err != nil {
		t.Fatalf("Write before Close: %v", err)
	}
	r.Close()
	r.Close() // idempotent

	if err := r.Write(recorderCI(base.Add(time.Second), 64, 64), recorderFrame(64, 0xBB)); !errors.Is(err, ErrClosed) {
		t.Errorf("Write after Close = %v, want ErrClosed", err)
	}
	if pkts, n := r.Stats(); pkts != 1 || n != int64(buf.Len()) {
		t.Errorf("Stats after Close = (%d, %d), want (1, %d)", pkts, n, buf.Len())
	}
}

func TestRecorderByteBudgetIsExact(t *testing.T) {
	frame := recorderFrame(40, 0xAA)
	record := pcapRecordHeaderSize + int64(len(frame)) // 16 + 40

	t.Run("first record fits exactly", func(t *testing.T) {
		var buf bytes.Buffer
		cfg := recorderConfig(64)
		cfg.MaxBytes = pcapGlobalHeaderSize + record
		r, err := NewRecorder(&buf, recorderAdmission(), cfg)
		if err != nil {
			t.Fatalf("NewRecorder: %v", err)
		}
		defer r.Close()

		base := time.Date(2026, 3, 14, 15, 9, 26, 0, time.UTC)
		if err := r.Write(recorderCI(base, 40, 40), frame); err != nil {
			t.Fatalf("first Write: %v", err)
		}
		before := buf.Len()
		if err := r.Write(recorderCI(base.Add(time.Second), 40, 40), frame); !errors.Is(err, ErrBudgetExceeded) {
			t.Fatalf("second Write = %v, want ErrBudgetExceeded", err)
		}
		if buf.Len() != before {
			t.Errorf("refused write changed output (%d -> %d bytes)", before, buf.Len())
		}
		if pkts, n := r.Stats(); pkts != 1 || n != cfg.MaxBytes {
			t.Errorf("Stats = (%d, %d), want (1, %d)", pkts, n, cfg.MaxBytes)
		}
	})

	t.Run("one byte short refuses the first record", func(t *testing.T) {
		var buf bytes.Buffer
		cfg := recorderConfig(64)
		cfg.MaxBytes = pcapGlobalHeaderSize + record - 1
		r, err := NewRecorder(&buf, recorderAdmission(), cfg)
		if err != nil {
			t.Fatalf("NewRecorder: %v", err)
		}
		defer r.Close()

		base := time.Date(2026, 3, 14, 15, 9, 26, 0, time.UTC)
		if err := r.Write(recorderCI(base, 40, 40), frame); !errors.Is(err, ErrBudgetExceeded) {
			t.Fatalf("Write = %v, want ErrBudgetExceeded", err)
		}
		if buf.Len() != pcapGlobalHeaderSize {
			t.Errorf("output = %d bytes, want just the global header", buf.Len())
		}
	})

	t.Run("header-only budget refuses everything", func(t *testing.T) {
		var buf bytes.Buffer
		cfg := recorderConfig(64)
		cfg.MaxBytes = pcapGlobalHeaderSize
		r, err := NewRecorder(&buf, recorderAdmission(), cfg)
		if err != nil {
			t.Fatalf("NewRecorder: %v", err)
		}
		defer r.Close()

		base := time.Date(2026, 3, 14, 15, 9, 26, 0, time.UTC)
		if err := r.Write(recorderCI(base, 40, 40), frame); !errors.Is(err, ErrBudgetExceeded) {
			t.Fatalf("Write = %v, want ErrBudgetExceeded", err)
		}
	})
}

func TestRecorderDurationIsLazyOnWrite(t *testing.T) {
	var buf bytes.Buffer
	r, err := NewRecorder(&buf, recorderAdmission(), recorderConfig(128))
	if err != nil {
		t.Fatalf("NewRecorder: %v", err)
	}
	defer r.Close()

	base := time.Date(2026, 3, 14, 15, 9, 26, 0, time.UTC)
	clock := base
	r.now = func() time.Time { return clock }
	r.started = base
	// The window is 1 minute; the last allowed write lands 1ns before the
	// deadline, the first refused one exactly on it.
	r.cfg.MaxDuration = 10 * time.Second

	frame := recorderFrame(40, 0xAA)
	clock = base.Add(r.cfg.MaxDuration - 1)
	if err := r.Write(recorderCI(clock, 40, 40), frame); err != nil {
		t.Fatalf("write just inside the window: %v", err)
	}

	before := buf.Len()
	clock = base.Add(r.cfg.MaxDuration) // at the deadline
	if err := r.Write(recorderCI(clock, 40, 40), frame); !errors.Is(err, ErrDurationExceeded) {
		t.Fatalf("write at the deadline = %v, want ErrDurationExceeded", err)
	}
	if buf.Len() != before {
		t.Errorf("refused write changed output (%d -> %d bytes)", before, buf.Len())
	}

	clock = base.Add(2 * r.cfg.MaxDuration) // well past the deadline
	if err := r.Write(recorderCI(clock, 40, 40), frame); !errors.Is(err, ErrDurationExceeded) {
		t.Fatalf("write past the deadline = %v, want ErrDurationExceeded", err)
	}
}

func TestRecorderStatsAccountForHeaders(t *testing.T) {
	var buf bytes.Buffer
	r, err := NewRecorder(&buf, recorderAdmission(), recorderConfig(256))
	if err != nil {
		t.Fatalf("NewRecorder: %v", err)
	}
	defer r.Close()

	base := time.Date(2026, 3, 14, 15, 9, 26, 0, time.UTC)
	sizes := []int{20, 40, 90, 200}
	wantBytes := int64(pcapGlobalHeaderSize)
	for i, n := range sizes {
		frame := recorderFrame(n, byte(i))
		if err := r.Write(recorderCI(base.Add(time.Duration(i)*time.Second), n, n), frame); err != nil {
			t.Fatalf("Write(%d): %v", n, err)
		}
		wantBytes += pcapRecordHeaderSize + int64(n)
	}
	if pkts, n := r.Stats(); pkts != uint64(len(sizes)) || n != wantBytes {
		t.Errorf("Stats = (%d, %d), want (%d, %d)", pkts, n, len(sizes), wantBytes)
	}
	if int64(buf.Len()) != wantBytes {
		t.Errorf("underlying writer received %d bytes, want %d", buf.Len(), wantBytes)
	}
}

func TestRecorderSurfacesWriterErrors(t *testing.T) {
	boom := errors.New("disk on fire")

	t.Run("global header failure fails open", func(t *testing.T) {
		if _, err := NewRecorder(errFailingWriter{boom}, recorderAdmission(), recorderConfig(64)); err == nil {
			t.Fatal("NewRecorder on a failing writer = nil error, want failure")
		}
	})

	t.Run("packet write failure is returned", func(t *testing.T) {
		// Accept the global header, fail from the first packet on.
		var buf bytes.Buffer
		w := &failAfter{w: &buf, limit: pcapGlobalHeaderSize, err: boom}
		r, err := NewRecorder(w, recorderAdmission(), recorderConfig(64))
		if err != nil {
			t.Fatalf("NewRecorder: %v", err)
		}
		defer r.Close()

		base := time.Date(2026, 3, 14, 15, 9, 26, 0, time.UTC)
		err = r.Write(recorderCI(base, 40, 40), recorderFrame(40, 0xAA))
		if err == nil {
			t.Fatal("Write on a failing writer = nil error, want failure")
		}
		// pcapgo wraps the underlying error with %v, which breaks the
		// errors.Is chain, so the cause surfaces in the message itself.
		if !strings.Contains(err.Error(), boom.Error()) {
			t.Errorf("Write = %v, want it to surface the underlying error %q", err, boom)
		}
		if pkts, _ := r.Stats(); pkts != 0 {
			t.Errorf("failed write counted: packets = %d, want 0", pkts)
		}
	})
}

// failAfter wraps w, failing every Write once w has accepted total bytes.
type failAfter struct {
	w     io.Writer
	limit int
	n     int
	err   error
}

func (f *failAfter) Write(p []byte) (int, error) {
	if f.n+len(p) > f.limit {
		return 0, f.err
	}
	n, err := f.w.Write(p)
	f.n += n
	return n, err
}

func TestRecorderConcurrentWrites(t *testing.T) {
	var buf bytes.Buffer
	r, err := NewRecorder(&buf, recorderAdmission(), recorderConfig(128))
	if err != nil {
		t.Fatalf("NewRecorder: %v", err)
	}
	defer r.Close()

	base := time.Date(2026, 3, 14, 15, 9, 26, 0, time.UTC)
	const writers, each = 4, 10
	var wg sync.WaitGroup
	for g := 0; g < writers; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < each; i++ {
				ts := base.Add(time.Duration(g*each+i) * time.Millisecond)
				if err := r.Write(recorderCI(ts, 40, 40), recorderFrame(40, byte(g))); err != nil {
					t.Errorf("writer %d write %d: %v", g, i, err)
					return
				}
			}
		}(g)
	}
	wg.Wait()
	if pkts, _ := r.Stats(); pkts != writers*each {
		t.Errorf("packets = %d, want %d", pkts, writers*each)
	}
}
