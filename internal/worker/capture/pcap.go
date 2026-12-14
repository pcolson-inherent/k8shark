package capture

import (
	"bufio"
	"compress/gzip"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

// fileSource is a PacketSource backed by a pcap file (offline ingest, EXT-2):
// it replays a tcpdump/ksniff capture through the same route()/dissector path
// live traffic uses. Pure Go via pcapgo — no cgo/libpcap — so unlike live
// AF_PACKET capture it works on every platform (post-mortem analysis of a
// client-supplied pcap, dissector debugging on real bytes, a dev loop without
// a cluster or demo mode). Packets stream on a channel that closes at
// end-of-file; a read failure (truncated or garbled record) is recorded for
// Err() before that close, so captureLoop can tell corruption from a clean
// end instead of treating both as a finished replay.
type fileSource struct {
	f    *os.File
	path string // as opened, for error context
	ch   chan gopacket.Packet
	stop chan struct{}
	read atomic.Uint64 // packets read from the file (surfaced via Stats)

	errMu sync.Mutex
	err   error // terminal read error; recorded before ch closes (nil = clean EOF or Close)
}

// NewFileSource opens a pcap file and streams its packets. The caller drives it
// exactly like a live source (Packets/Stats/Close); after the packet channel
// closes, Err reports why the stream ended. The classic pcap and the
// newer pcapng formats are both accepted, including gzip-compressed files.
func NewFileSource(path string) (PacketSource, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	input := bufio.NewReader(f)
	magic, err := input.Peek(2)
	if err == nil && magic[0] == 0x1f && magic[1] == 0x8b {
		var gz *gzip.Reader
		gz, err = gzip.NewReader(input)
		if err == nil {
			input = bufio.NewReader(gz)
		}
	}
	var reader packetReader
	var linkType layers.LinkType
	var mixed bool
	var ngInput *ngBoundaryReader
	if err == nil {
		magic, err = input.Peek(4)
		if err == nil && string(magic) == "\x0a\x0d\x0d\x0a" {
			var ng *pcapgo.NgReader
			ngInput = &ngBoundaryReader{r: input}
			ng, err = pcapgo.NewNgReader(ngInput, pcapgo.NgReaderOptions{WantMixedLinkType: true})
			reader, mixed = ng, true
		} else if err == nil {
			var classic *pcapgo.Reader
			classic, err = pcapgo.NewReader(input)
			if err == nil {
				reader, linkType = classic, classic.LinkType()
			}
		}
	}
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("%s: not a valid pcap or pcapng file: %w", path, err)
	}
	s := &fileSource{f: f, path: path, ch: make(chan gopacket.Packet, 256), stop: make(chan struct{})}
	go s.run(reader, linkType, mixed, ngInput)
	return s, nil
}

type packetReader interface {
	ReadPacketData() ([]byte, gopacket.CaptureInfo, error)
}

func (s *fileSource) run(r packetReader, linkType layers.LinkType, mixed bool, ngInput *ngBoundaryReader) {
	defer close(s.ch)
	for {
		data, ci, err := r.ReadPacketData()
		if err != nil {
			// A clean EOF at a record boundary ends the replay silently;
			// anything else is recorded for Err() before the channel closes.
			// A caller-initiated Close (shutdown or cancellation) is not a
			// read error, so a failure racing it is not recorded either.
			rerr := classifyReadError(err, ci)
			if ngInput != nil && errors.Is(err, io.EOF) && ngInput.incomplete() {
				rerr = fmt.Errorf("truncated pcapng block: %w", io.ErrUnexpectedEOF)
			}
			if rerr != nil && !s.stopped() {
				s.setErr(fmt.Errorf("%s: %w", s.path, rerr))
			}
			return
		}
		if mixed {
			var ok bool
			if len(ci.AncillaryData) > 0 {
				linkType, ok = ci.AncillaryData[0].(layers.LinkType)
			}
			if !ok {
				s.setErr(fmt.Errorf("%s: pcapng packet has no interface link type", s.path))
				return
			}
		}
		pkt := gopacket.NewPacket(data, linkType, gopacket.Lazy)
		m := pkt.Metadata()
		m.CaptureInfo = ci
		if m.Timestamp.IsZero() {
			m.Timestamp = time.Now()
		}
		s.read.Add(1)
		select {
		case s.ch <- pkt:
		case <-s.stop:
			return
		}
	}
}

// ngBoundaryReader tracks block framing without buffering block contents. pcapgo
// can report EOF after consuming only part of a block header, or before it has
// parsed an enhanced packet header, so CaptureInfo cannot identify those cases.
// Section headers carry their own byte order, which can change between sections.
type ngBoundaryReader struct {
	r         io.Reader
	header    [12]byte
	headerLen int
	remaining uint32
	order     binary.ByteOrder
	invalid   bool
}

func (r *ngBoundaryReader) Read(p []byte) (int, error) {
	n, err := r.r.Read(p)
	for data := p[:n]; len(data) > 0; {
		if r.remaining > 0 {
			count := uint32(len(data))
			if count > r.remaining {
				count = r.remaining
			}
			r.remaining -= count
			data = data[count:]
			continue
		}
		if r.invalid {
			break
		}
		count := copy(r.header[r.headerLen:], data)
		r.headerLen += count
		data = data[count:]
		if r.headerLen < len(r.header) {
			continue
		}
		if string(r.header[:4]) == "\x0a\x0d\x0d\x0a" {
			switch string(r.header[8:12]) {
			case "\x4d\x3c\x2b\x1a":
				r.order = binary.LittleEndian
			case "\x1a\x2b\x3c\x4d":
				r.order = binary.BigEndian
			default:
				r.invalid = true
			}
		}
		if r.order == nil {
			r.invalid = true
		}
		if r.invalid {
			break
		}
		length := r.order.Uint32(r.header[4:8])
		if length < 12 || length%4 != 0 {
			r.invalid = true
			break
		}
		r.remaining = length - 12
		r.headerLen = 0
	}
	return n, err
}

func (r *ngBoundaryReader) incomplete() bool {
	return r.invalid || r.headerLen != 0 || r.remaining != 0
}

// classifyReadError turns a ReadPacketData failure into the file source's
// terminal error: nil for a clean end-of-file at a record boundary, and a
// descriptive error for everything else. pcapgo reports two truncation shapes
// that need care. A payload that ends mid-record is io.ErrUnexpectedEOF. But a
// record whose payload never started — zero bytes after a valid record header —
// comes back as plain io.EOF, the same value a clean EOF produces:
// ReadPacketData only returns a non-zero CaptureInfo when the record header
// was parsed, so the header's captured length is what tells the two apart.
func classifyReadError(err error, ci gopacket.CaptureInfo) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, io.EOF):
		if ci.CaptureLength == 0 {
			return nil // clean EOF: no record header was pending
		}
		return fmt.Errorf("truncated packet record: header declares %d captured bytes but the file ended before the payload", ci.CaptureLength)
	case errors.Is(err, io.ErrUnexpectedEOF):
		if ci.CaptureLength == 0 {
			return fmt.Errorf("truncated packet header: file ended mid-header: %w", err)
		}
		return fmt.Errorf("truncated packet record: header declares %d captured bytes but the file ended mid-payload: %w", ci.CaptureLength, err)
	default:
		return err
	}
}

func (s *fileSource) Packets() <-chan gopacket.Packet { return s.ch }

// Err implements ErrorSource: the read error that ended the stream, or nil if
// the file ended cleanly or the source was closed by the caller. The reader
// records the error before closing the packet channel, so it is safe to call
// once Packets()'s channel has closed.
func (s *fileSource) Err() error {
	s.errMu.Lock()
	defer s.errMu.Unlock()
	return s.err
}

func (s *fileSource) setErr(err error) {
	s.errMu.Lock()
	defer s.errMu.Unlock()
	s.err = err
}

// stopped reports whether Close has been called: a read failure after that is
// the shutdown itself, not corruption.
func (s *fileSource) stopped() bool {
	select {
	case <-s.stop:
		return true
	default:
		return false
	}
}

// Stats reports how many packets have been read from the file so far. There is
// no kernel ring behind a file, so Drops is always 0.
func (s *fileSource) Stats() (RingStats, bool) {
	return RingStats{Packets: s.read.Load()}, true
}

func (s *fileSource) Close() error {
	select {
	case <-s.stop:
		// already closed
	default:
		close(s.stop)
	}
	return s.f.Close()
}
