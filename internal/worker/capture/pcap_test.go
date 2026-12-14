package capture

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

// fileSource must stay usable as an ErrorSource: captureLoop type-asserts a
// source whose packet channel closed to tell a read failure from a clean EOF.
var _ ErrorSource = (*fileSource)(nil)

// writePcap builds a classic pcap file at path holding n minimal
// Ethernet/IPv4/TCP packets and returns it.
func writePcap(t *testing.T, path string, n int) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	w := pcapgo.NewWriter(f)
	if err := w.WriteFileHeader(65536, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		eth := &layers.Ethernet{
			SrcMAC:       []byte{2, 0, 0, 0, 0, 1},
			DstMAC:       []byte{2, 0, 0, 0, 0, 2},
			EthernetType: layers.EthernetTypeIPv4,
		}
		ip := &layers.IPv4{
			Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolTCP,
			SrcIP: []byte{10, 0, 0, 1}, DstIP: []byte{10, 0, 0, 2},
		}
		tcp := &layers.TCP{SrcPort: 40000, DstPort: 80, Seq: uint32(i)}
		_ = tcp.SetNetworkLayerForChecksum(ip)
		buf := gopacket.NewSerializeBuffer()
		if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip, tcp); err != nil {
			t.Fatal(err)
		}
		data := buf.Bytes()
		ci := gopacket.CaptureInfo{Timestamp: time.Unix(int64(1700000000+i), 0), CaptureLength: len(data), Length: len(data)}
		if err := w.WritePacket(ci, data); err != nil {
			t.Fatal(err)
		}
	}
}

func TestFileSourceReplaysPackets(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cap.pcap")
	writePcap(t, path, 3)

	src, err := NewFileSource(path)
	if err != nil {
		t.Fatalf("NewFileSource: %v", err)
	}
	defer src.Close()

	var got int
	deadline := time.After(3 * time.Second)
	for {
		select {
		case pkt, ok := <-src.Packets():
			if !ok {
				if got != 3 {
					t.Fatalf("got %d packets, want 3", got)
				}
				// timestamps must survive the round-trip
				if rs, ok := src.Stats(); !ok || rs.Packets != 3 {
					t.Fatalf("Stats() = %+v, want 3 packets read", rs)
				}
				return
			}
			if pkt.NetworkLayer() == nil || pkt.TransportLayer() == nil {
				t.Errorf("packet %d did not decode L3/L4: %v", got, pkt)
			}
			got++
		case <-deadline:
			t.Fatalf("timed out after %d packets", got)
		}
	}
}

func TestFileSourceRejectsNonPcap(t *testing.T) {
	path := filepath.Join(t.TempDir(), "junk.bin")
	if err := os.WriteFile(path, []byte("this is not a pcap"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewFileSource(path); err == nil {
		t.Fatal("NewFileSource accepted a non-pcap file, want an error")
	}
	if _, err := NewFileSource(filepath.Join(t.TempDir(), "nope.pcap")); err == nil {
		t.Fatal("NewFileSource accepted a missing file, want an error")
	}
}

// appendRaw appends raw bytes to an existing pcap file — used to build
// truncated or otherwise corrupt captures on top of a valid prefix.
func appendRaw(t *testing.T, path string, data []byte) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.Write(data); err != nil {
		t.Fatal(err)
	}
}

// recordHeader builds a classic pcap record header (little-endian, matching
// pcapgo's writer): timestamp seconds, timestamp microseconds, captured
// length, original length.
func recordHeader(capLen, origLen uint32) []byte {
	h := make([]byte, 16)
	binary.LittleEndian.PutUint32(h[0:4], 1700000000)
	binary.LittleEndian.PutUint32(h[4:8], 0)
	binary.LittleEndian.PutUint32(h[8:12], capLen)
	binary.LittleEndian.PutUint32(h[12:16], origLen)
	return h
}

// TestFileSourceSurfacesReadErrors is the regression test for #122: a pcap
// whose last record is truncated (or whose lengths are inconsistent) used to
// end the packet channel exactly like a clean EOF, so the worker reported a
// finished replay instead of failing. Every corruption shape must (a) still
// deliver the packets before it, then (b) record a descriptive error for
// Err() before closing the channel.
func TestFileSourceSurfacesReadErrors(t *testing.T) {
	cases := []struct {
		name    string
		trailer []byte
		wantErr string
	}{
		{
			// The issue's repro: a record header declaring 60 captured
			// bytes followed by only 3 payload bytes.
			name:    "payload cut mid-record",
			trailer: append(recordHeader(60, 60), 1, 2, 3),
			wantErr: "truncated packet record",
		},
		{
			// Same shape with zero payload bytes: pcapgo reports a bare
			// io.EOF here — indistinguishable from a clean EOF except for
			// the parsed record header.
			name:    "record header with no payload at all",
			trailer: recordHeader(60, 60),
			wantErr: "truncated packet record",
		},
		{
			name:    "record header cut short",
			trailer: recordHeader(60, 60)[:10],
			wantErr: "truncated packet header",
		},
		{
			name:    "captured length exceeds original length",
			trailer: append(recordHeader(100, 50), make([]byte, 100)...),
			wantErr: "capture length exceeds original packet length: 100 > 50",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "truncated.pcap")
			writePcap(t, path, 2)
			appendRaw(t, path, tc.trailer)

			src, err := NewFileSource(path)
			if err != nil {
				t.Fatalf("NewFileSource: %v", err)
			}
			defer src.Close()

			var got int
			deadline := time.After(3 * time.Second)
		drain:
			for {
				select {
				case _, ok := <-src.Packets():
					if !ok {
						break drain
					}
					got++
				case <-deadline:
					t.Fatalf("timed out after %d packets", got)
				}
			}
			if got != 2 {
				t.Errorf("delivered %d packets before the failure, want the 2 valid ones", got)
			}
			es, ok := src.(ErrorSource)
			if !ok {
				t.Fatal("fileSource must implement ErrorSource")
			}
			rerr := es.Err()
			if rerr == nil {
				t.Fatal("Err() = nil after a truncated record, want the read error")
			}
			if !strings.Contains(rerr.Error(), tc.wantErr) {
				t.Errorf("Err() = %q, want it to contain %q", rerr, tc.wantErr)
			}
			if !strings.Contains(rerr.Error(), filepath.Base(path)) {
				t.Errorf("Err() = %q, want it to mention the file path", rerr)
			}
			if rs, ok := src.Stats(); !ok || rs.Packets != 2 {
				t.Errorf("Stats() = %+v, want 2 packets read", rs)
			}
		})
	}
}

// TestFileSourceCleanEOFHasNoError pins the other half of #122: a complete
// file must still end silently — Err() nil — so a finished replay is not
// mistaken for a failure.
func TestFileSourceCleanEOFHasNoError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "clean.pcap")
	writePcap(t, path, 3)

	src, err := NewFileSource(path)
	if err != nil {
		t.Fatalf("NewFileSource: %v", err)
	}
	defer src.Close()

	for range src.Packets() {
	}
	es, ok := src.(ErrorSource)
	if !ok {
		t.Fatal("fileSource must implement ErrorSource")
	}
	if rerr := es.Err(); rerr != nil {
		t.Fatalf("Err() = %v after a clean EOF, want nil", rerr)
	}
}

// TestFileSourceCloseIsNotAReadError: a caller-initiated Close (shutdown or
// cancellation) is not a read failure, even when the file would have errored
// later. The file holds more packets than the source's channel buffer plus a
// truncated record at the end; closing while the reader is still blocked on
// the full channel must leave Err() nil.
func TestFileSourceCloseIsNotAReadError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "big.pcap")
	writePcap(t, path, 400) // channel buffer is 256: the reader blocks before packet 400
	appendRaw(t, path, recordHeader(60, 60))

	src, err := NewFileSource(path)
	if err != nil {
		t.Fatalf("NewFileSource: %v", err)
	}

	select {
	case _, ok := <-src.Packets():
		if !ok {
			t.Fatal("packet channel closed before Close() was called")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no packet delivered")
	}
	if err := src.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	deadline := time.After(3 * time.Second)
	for {
		select {
		case _, ok := <-src.Packets():
			if !ok {
				es, isErr := src.(ErrorSource)
				if !isErr {
					t.Fatal("fileSource must implement ErrorSource")
				}
				if rerr := es.Err(); rerr != nil {
					t.Fatalf("Err() = %v after Close(), want nil", rerr)
				}
				return
			}
		case <-deadline:
			t.Fatal("packet channel did not close after Close()")
		}
	}
}

func TestFileSourcePcapngMixedInterfaces(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mixed.pcapng")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	w, err := pcapgo.NewNgWriter(f, layers.LinkTypeEthernet)
	if err != nil {
		t.Fatal(err)
	}
	id, err := w.AddInterface(pcapgo.NgInterface{LinkType: layers.LinkTypeRaw, SnapLength: 65536})
	if err != nil {
		t.Fatal(err)
	}
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: []byte{10, 0, 0, 1}, DstIP: []byte{10, 0, 0, 2}}
	udp := &layers.UDP{SrcPort: 1234, DstPort: 53}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ip, udp); err != nil {
		t.Fatal(err)
	}
	raw := append([]byte(nil), buf.Bytes()...)
	eth := append([]byte{2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2, 8, 0}, raw...)
	for i, data := range [][]byte{eth, raw} {
		ci := gopacket.CaptureInfo{Timestamp: time.Unix(1700000000, 0), CaptureLength: len(data), Length: len(data)}
		if i == 1 {
			ci.InterfaceIndex = id
		}
		if err := w.WritePacket(ci, data); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	src, err := NewFileSource(path)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	count := 0
	for pkt := range src.Packets() {
		if pkt.NetworkLayer() == nil || pkt.TransportLayer() == nil {
			t.Errorf("packet %d failed to decode: %v", count, pkt)
		}
		count++
	}
	if count != 2 {
		t.Errorf("got %d packets, want 2", count)
	}
	if err := src.(ErrorSource).Err(); err != nil {
		t.Fatal(err)
	}
}

func TestFileSourceGzip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "classic.pcap")
	writePcap(t, path, 1)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var compressed bytes.Buffer
	gz := gzip.NewWriter(&compressed)
	if _, err := gz.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	path += ".gz"
	if err := os.WriteFile(path, compressed.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	src, err := NewFileSource(path)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	count := 0
	for pkt := range src.Packets() {
		if pkt.NetworkLayer() == nil {
			t.Error("packet did not decode")
		}
		count++
	}
	if count != 1 {
		t.Errorf("got %d packets, want 1", count)
	}
	if err := src.(ErrorSource).Err(); err != nil {
		t.Fatal(err)
	}
}

func TestFileSourcePcapngBlockBoundaries(t *testing.T) {
	var base bytes.Buffer
	w, err := pcapgo.NewNgWriter(&base, layers.LinkTypeEthernet)
	if err != nil {
		t.Fatal(err)
	}
	packet := make([]byte, 60)
	if err := w.WritePacket(gopacket.CaptureInfo{Timestamp: time.Unix(1700000000, 0), CaptureLength: len(packet), Length: len(packet)}, packet); err != nil {
		t.Fatal(err)
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	// An enhanced packet block claims 32 bytes but ends in its fixed header.
	partialPacket := make([]byte, 16)
	binary.LittleEndian.PutUint32(partialPacket[:4], 6)
	binary.LittleEndian.PutUint32(partialPacket[4:8], 32)
	// A complete, unknown block is a valid trailing non-packet block.
	trailing := make([]byte, 12)
	binary.LittleEndian.PutUint32(trailing[:4], 0x12345678)
	binary.LittleEndian.PutUint32(trailing[4:8], 12)
	binary.LittleEndian.PutUint32(trailing[8:12], 12)
	cases := []struct {
		name       string
		trailer    []byte
		compressed bool
		wantErr    bool
	}{
		{name: "clean"},
		{name: "trailing block", trailer: trailing},
		{name: "partial block header", trailer: []byte{6, 0, 0}, wantErr: true},
		{name: "partial enhanced packet header", trailer: partialPacket, wantErr: true},
		{name: "gzip clean", compressed: true},
		{name: "gzip truncated", trailer: partialPacket, compressed: true, wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			data := append(append([]byte(nil), base.Bytes()...), tc.trailer...)
			if tc.compressed {
				var b bytes.Buffer
				gz := gzip.NewWriter(&b)
				if _, err := gz.Write(data); err != nil {
					t.Fatal(err)
				}
				if err := gz.Close(); err != nil {
					t.Fatal(err)
				}
				data = b.Bytes()
			}
			path := filepath.Join(t.TempDir(), "capture")
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			src, err := NewFileSource(path)
			if err != nil {
				t.Fatal(err)
			}
			defer src.Close()
			count := 0
			for range src.Packets() {
				count++
			}
			if count != 1 {
				t.Errorf("got %d packets, want 1", count)
			}
			readErr := src.(ErrorSource).Err()
			if (readErr != nil) != tc.wantErr {
				t.Errorf("Err() = %v, want error %v", readErr, tc.wantErr)
			}
		})
	}
}
