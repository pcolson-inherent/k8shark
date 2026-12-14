package worker

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/pablocolson/k8shark/internal/worker/capture"
	"github.com/pablocolson/k8shark/pkg/api"
)

// Regression tests for #122: a truncated PCAP record used to end the packet
// channel exactly like a clean EOF, so the worker reported a finished replay
// (exit 0) instead of failing. The file source now records the read error for
// capture.ErrorSource.Err(), and captureLoopWithFailure turns it into a worker
// failure — after the packets read before the corruption have been flushed
// into the sink.

// writeICMPv6Pcap writes a classic pcap file holding n ICMPv6
// destination-unreachable packets. Each produces exactly one entry through
// route()'s per-packet ICMP path (no TCP reassembly or pairing timing
// involved), which makes the replay deterministic for these tests.
func writeICMPv6Pcap(t *testing.T, path string, n int) {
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
	tc := layers.CreateICMPv6TypeCode(layers.ICMPv6TypeDestinationUnreachable, layers.ICMPv6CodeNoRouteToDst)
	for i := 0; i < n; i++ {
		pkt := mkICMPv6Packet(t, fmt.Sprintf("2001:db8::%d", i+1), "2001:db8::ffff", tc)
		data := pkt.Data()
		ci := gopacket.CaptureInfo{
			Timestamp:     time.Unix(int64(1700000000+i), 0),
			CaptureLength: len(data),
			Length:        len(data),
		}
		if err := w.WritePacket(ci, data); err != nil {
			t.Fatal(err)
		}
	}
}

// appendPcapBytes appends raw bytes to an existing pcap file — used to build
// truncated captures on top of a valid prefix.
func appendPcapBytes(t *testing.T, path string, data []byte) {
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

// pcapRecordHeader builds a classic pcap record header (little-endian,
// matching pcapgo's writer): timestamp seconds, timestamp microseconds,
// captured length, original length.
func pcapRecordHeader(capLen, origLen uint32) []byte {
	h := make([]byte, 16)
	binary.LittleEndian.PutUint32(h[0:4], 1700000000)
	binary.LittleEndian.PutUint32(h[4:8], 0)
	binary.LittleEndian.PutUint32(h[8:12], capLen)
	binary.LittleEndian.PutUint32(h[12:16], origLen)
	return h
}

// truncatedPcap writes n valid ICMPv6 packets followed by a record header
// declaring 60 captured bytes with no payload — the issue's corruption shape.
func truncatedPcap(t *testing.T, n int) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "truncated.pcap")
	writeICMPv6Pcap(t, path, n)
	appendPcapBytes(t, path, pcapRecordHeader(60, 60))
	return path
}

// TestCaptureLoopSurfacesPcapReadError drives captureLoopWithFailure with a
// real file source over a truncated pcap: the loop must return the read error,
// signal it on the failed channel (which is what makes Run exit nonzero), and
// only after the valid packets read before the corruption reached the sink.
func TestCaptureLoopSurfacesPcapReadError(t *testing.T) {
	path := truncatedPcap(t, 2)
	src, err := capture.NewFileSource(path)
	if err != nil {
		t.Fatalf("NewFileSource: %v", err)
	}
	defer src.Close()

	s := newSink("", "", "n", discardLogger())
	p := newPipeline(s, "n", "1.2.3.4", discardLogger())
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	failed := make(chan error, 1)
	done := make(chan error, 1)
	go func() { done <- captureLoopWithFailure(ctx, discardLogger(), p, src, nil, failed) }()

	select {
	case err := <-done:
		if err == nil {
			t.Fatal("captureLoopWithFailure returned nil for a truncated pcap, want the read error")
		}
		if !strings.Contains(err.Error(), "truncated packet record") {
			t.Errorf("error = %q, want it to mention the truncation", err)
		}
		if !strings.Contains(err.Error(), filepath.Base(path)) {
			t.Errorf("error = %q, want it to mention the file path", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("captureLoopWithFailure did not return for a truncated pcap")
	}
	select {
	case ferr := <-failed:
		if ferr == nil {
			t.Fatal("failed channel signaled nil, want the read error")
		}
	default:
		t.Fatal("the read error was not signaled on the failed channel")
	}

	// The packets read before the corruption must survive: they were enqueued
	// before the failure was signaled, so shutdown could not drop them.
	got := drain(s)
	if len(got) != 2 {
		t.Fatalf("got %d entries, want 2 (the valid packets before the truncation)", len(got))
	}
	for i, e := range got {
		if e.Protocol != api.ProtocolICMP {
			t.Errorf("entry %d: protocol = %q, want icmp", i, e.Protocol)
		}
	}
}

// mkUDPv4Packet builds a real Ethernet+IPv4+UDP wire packet on a non-DNS port
// pair, so route() accounts it as a generic UDP flow (trackUDP) instead of
// handing it to the DNS handler.
func mkUDPv4Packet(t *testing.T, srcPort, dstPort uint16, payload string) gopacket.Packet {
	t.Helper()
	eth := &layers.Ethernet{
		SrcMAC:       net.HardwareAddr{0x02, 0, 0, 0, 0, 1},
		DstMAC:       net.HardwareAddr{0x02, 0, 0, 0, 0, 2},
		EthernetType: layers.EthernetTypeIPv4,
	}
	ip := &layers.IPv4{
		Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP,
		SrcIP: net.IPv4(10, 0, 0, 1), DstIP: net.IPv4(10, 0, 0, 2),
	}
	udp := &layers.UDP{SrcPort: layers.UDPPort(srcPort), DstPort: layers.UDPPort(dstPort)}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(buf, opts, eth, ip, udp, gopacket.Payload(payload)); err != nil {
		t.Fatal(err)
	}
	return gopacket.NewPacket(buf.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
}

// TestCaptureLoopFinalizesFlowsBeforePcapReadError pins the flow-accounting
// half of the corruption path that TestCaptureLoopSurfacesPcapReadError cannot
// see: ICMP entries are emitted per packet, but a generic UDP flow (like an
// open TCP flow) only reaches the sink through flushFlows' idle sweep — which
// never runs when the very next record is corrupt and the loop exits at once.
// One valid UDP datagram followed by a truncated record used to lose the whole
// flow with the process.
//
// The datagram's timestamp is deliberately in the future: an idle-based flush
// keyed off the wall clock could never emit it, so the assertion also pins
// that finalization consults no timestamps at all.
func TestCaptureLoopFinalizesFlowsBeforePcapReadError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "udp-then-truncated.pcap")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	w := pcapgo.NewWriter(f)
	if err := w.WriteFileHeader(65536, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	data := mkUDPv4Packet(t, 40000, 41000, "one valid datagram").Data()
	ci := gopacket.CaptureInfo{
		Timestamp:     time.Now().Add(time.Hour), // future: no wall-clock idle sweep could emit this flow
		CaptureLength: len(data),
		Length:        len(data),
	}
	if err := w.WritePacket(ci, data); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	appendPcapBytes(t, path, pcapRecordHeader(60, 60)) // truncated record: header, no payload

	src, err := capture.NewFileSource(path)
	if err != nil {
		t.Fatalf("NewFileSource: %v", err)
	}
	defer src.Close()

	s := newSink("", "", "n", discardLogger())
	p := newPipeline(s, "n", "1.2.3.4", discardLogger())
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	failed := make(chan error, 1)
	done := make(chan error, 1)
	go func() { done <- captureLoopWithFailure(ctx, discardLogger(), p, src, nil, failed) }()

	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "truncated packet record") {
			t.Fatalf("captureLoopWithFailure err = %v, want the truncation error", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("captureLoopWithFailure did not return for a truncated pcap")
	}
	select {
	case <-failed:
	default:
		t.Fatal("the read error was not signaled on the failed channel")
	}

	// The valid UDP datagram must have been finalized into an entry before the
	// failure was signaled — not left to an idle sweep that never ran.
	got := drain(s)
	if len(got) != 1 {
		t.Fatalf("got %d entries, want 1 (the valid UDP flow read before the truncation)", len(got))
	}
	e := got[0]
	if e.Protocol != api.ProtocolUDP {
		t.Errorf("protocol = %q, want udp", e.Protocol)
	}
	// newFlow orients the higher port as the client side.
	if e.Source.IP != "10.0.0.2" || e.Source.Port != 41000 || e.Destination.IP != "10.0.0.1" || e.Destination.Port != 40000 {
		t.Errorf("src/dst = %s:%d -> %s:%d, want 10.0.0.2:41000 -> 10.0.0.1:40000",
			e.Source.IP, e.Source.Port, e.Destination.IP, e.Destination.Port)
	}
	if e.Request.Packets != 1 || e.Request.Bytes == 0 {
		t.Errorf("flow accounting = %d packets / %d bytes, want the datagram counted", e.Request.Packets, e.Request.Bytes)
	}
}

// TestCaptureLoopCleanPcapEOFKeepsLoopAlive pins the preserved behavior: a
// complete pcap ends the replay silently (Err() nil), the loop stays alive
// like any clean EOF, and cancellation still returns nil.
func TestCaptureLoopCleanPcapEOFKeepsLoopAlive(t *testing.T) {
	path := filepath.Join(t.TempDir(), "clean.pcap")
	writeICMPv6Pcap(t, path, 2)
	src, err := capture.NewFileSource(path)
	if err != nil {
		t.Fatalf("NewFileSource: %v", err)
	}
	defer src.Close()

	s := newSink("", "", "n", discardLogger())
	s.captureLive.Store(true) // runCaptureSources sets this when opening a pcap
	p := newPipeline(s, "n", "1.2.3.4", discardLogger())
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	failed := make(chan error, 1)
	done := make(chan error, 1)
	go func() { done <- captureLoopWithFailure(ctx, discardLogger(), p, src, nil, failed) }()

	// The replay finishes quickly; the loop must notice the clean EOF but
	// keep running (captureLive off, no error).
	waitForBool(t, s.captureLive.Load, false, "captureLive after clean EOF")
	select {
	case err := <-done:
		t.Fatalf("captureLoopWithFailure exited on clean pcap EOF: %v", err)
	default:
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("captureLoopWithFailure returned %v after cancel, want nil", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("captureLoopWithFailure did not return after cancel")
	}
	select {
	case ferr := <-failed:
		t.Fatalf("clean EOF was signaled as a failure: %v", ferr)
	default:
	}
	if got := len(drain(s)); got != 2 {
		t.Errorf("got %d entries, want 2", got)
	}
}

// TestRunSurfacesPcapReadError is the end-to-end half of #122: worker.Run —
// and therefore the CLI, which returns Run's error through cobra RunE — must
// fail with the pcap read error instead of exiting 0 on a finished-looking
// replay.
func TestRunSurfacesPcapReadError(t *testing.T) {
	path := truncatedPcap(t, 2)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- Run(ctx, discardLogger(), Options{PcapFile: path, Node: "n"}) }()

	select {
	case err := <-done:
		if err == nil {
			t.Fatal("Run returned nil for a truncated pcap, want the read error")
		}
		if !strings.Contains(err.Error(), "truncated packet record") {
			t.Errorf("Run error = %q, want it to mention the truncation", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return for a truncated pcap")
	}
}

// TestRunCleanPcapCancelReturnsNil: a clean replay followed by cancellation
// must still exit 0 — surfacing read errors must not turn shutdown into a
// failure.
func TestRunCleanPcapCancelReturnsNil(t *testing.T) {
	path := filepath.Join(t.TempDir(), "clean.pcap")
	writeICMPv6Pcap(t, path, 2)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- Run(ctx, discardLogger(), Options{PcapFile: path, Node: "n"}) }()

	// Let the (tiny) replay finish so the loop is idle at cancel time; even
	// if the cancel races the replay, the result must be the same.
	time.Sleep(200 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run returned %v after a clean replay + cancel, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after cancel")
	}
}
