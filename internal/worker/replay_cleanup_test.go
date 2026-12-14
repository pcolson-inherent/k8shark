package worker

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/pablocolson/k8shark/pkg/api"
)

func TestReplayCleanupAndEOF(t *testing.T) {
	s := newSink("", "", "n", discardLogger())
	p := newPipeline(s, "n", "", discardLogger())
	p.captureOpts.PcapFile = "replay.pcap"
	src := newFakeSource()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- captureLoop(ctx, discardLogger(), p, src, nil) }()
	start := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	packet := func(at time.Duration) gopacket.Packet {
		ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.IPv4(10, 0, 0, 1), DstIP: net.IPv4(10, 0, 0, 2)}
		udp := &layers.UDP{SrcPort: 40000, DstPort: 12345}
		if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
			t.Fatal(err)
		}
		buf := gopacket.NewSerializeBuffer()
		if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ip, udp, gopacket.Payload("probe")); err != nil {
			t.Fatal(err)
		}
		pkt := gopacket.NewPacket(buf.Bytes(), layers.LayerTypeIPv4, gopacket.Default)
		pkt.Metadata().Timestamp = start.Add(at)
		return pkt
	}
	src.ch <- packet(0)
	src.ch <- packet(time.Second)
	src.ch <- packet(40 * time.Second)
	src.endStream()
	var entries []*api.Entry
	for len(entries) < 2 {
		select {
		case e := <-s.ch:
			entries = append(entries, e)
		case <-time.After(2 * time.Second):
			cancel()
			t.Fatal("replay did not flush flows")
		}
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if entries[0].Request.Packets != 2 || entries[1].Request.Packets != 1 {
		t.Fatalf("capture-time gap and EOF: packet counts %d, %d", entries[0].Request.Packets, entries[1].Request.Packets)
	}
}

func TestReplayClockTCPExpiry(t *testing.T) {
	p := newPipeline(newSink("", "", "n", discardLogger()), "n", "", discardLogger())
	var live atomic.Int64
	var creates atomic.Uint64
	a := newWorkerAssembler(p, &live, &creates)
	defer func() { a.FlushAll(); p.scopeReaders.Wait() }()
	flow := gopacket.NewFlow(layers.EndpointIPv4, net.IPv4(10, 0, 0, 1), net.IPv4(10, 0, 0, 2))
	transport := gopacket.NewFlow(layers.EndpointTCPPort, layers.NewTCPPortEndpoint(1234).Raw(), layers.NewTCPPortEndpoint(80).Raw())
	start := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	var clock replayClock
	clock.advance(p, a, start)
	assembleTestTCP(a, flow, transport, 1234, 80, 1, true, false, "", start)
	clock.advance(p, a, start.Add(30*time.Second))
	assembleTestTCP(a, flow, transport, 1234, 80, 2, false, false, "GET /", start.Add(30*time.Second))
	if creates.Load() != 1 {
		t.Fatalf("continuous TCP created %d streams", creates.Load())
	}
	clock.advance(p, a, start.Add(4*time.Minute))
	assembleTestTCP(a, flow, transport, 1234, 80, 100, true, false, "", start.Add(4*time.Minute))
	if creates.Load() != 2 {
		t.Fatalf("expired TCP created %d streams, want 2", creates.Load())
	}
}
