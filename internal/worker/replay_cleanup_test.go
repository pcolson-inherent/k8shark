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

func TestReplayDNSCorrelation(t *testing.T) {
	start := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	reused := start.Add(time.Minute)
	query := &layers.DNS{ID: 7, Questions: dnsTestQuestion("example.test", layers.DNSTypeA)}
	reply := *query
	reply.QR = true
	const client = 45000
	request := replayTimingPacket(t, client, dnsPort, false, nil, dnsWire(t, query))
	response := replayTimingPacket(t, dnsPort, client, true, nil, dnsWire(t, &reply))
	for _, tc := range []struct {
		name      string
		queries   []time.Time
		replyTime time.Time
	}{
		{"reuse after gap", []time.Time{start, reused}, reused.Add(900 * time.Millisecond)},
		{"missing query timestamp", []time.Time{{}}, start},
	} {
		t.Run(tc.name, func(t *testing.T) {
			log := discardLogger()
			s := newSink("", "", "n", log)
			p := configuredPipeline(s, log, Options{Node: "n", PcapFile: "replay.pcap"})
			src := &fakeSource{ch: make(chan gopacket.Packet, len(tc.queries)+1)}
			send := func(data []byte, ts time.Time) {
				pkt := gopacket.NewPacket(data, layers.LayerTypeEthernet, gopacket.Default)
				pkt.Metadata().Timestamp = ts
				src.ch <- pkt
			}
			for _, ts := range tc.queries {
				send(request, ts)
			}
			send(response, tc.replyTime)
			src.endStream()

			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() { done <- captureLoop(ctx, log, p, src, nil) }()
			t.Cleanup(func() {
				cancel()
				if err := <-done; err != nil {
					t.Error(err)
				}
			})
			timeout := time.NewTimer(2 * time.Second)
			defer timeout.Stop()
			next := func() *api.Entry {
				t.Helper()
				select {
				case entry := <-s.ch:
					return entry
				case <-timeout.C:
					t.Fatal("replay did not emit the expected DNS entries")
					return nil
				}
			}
			if len(tc.queries) == 2 {
				first := next()
				if first.Pairing != api.PairingUnpairedRequest || first.PairingReason != "no reply observed" ||
					first.Request.DNS == nil || first.Request.DNS.Outcome != "no-reply" || !first.Timestamp.Equal(start) {
					t.Fatalf("first query = %+v, want no reply observed at %v", first, start)
				}
			}
			paired := next()
			if paired.Pairing != "" || paired.Request.Question != "example.test" || paired.Response.DNS == nil {
				t.Fatalf("expected a paired DNS transaction, got %+v", paired)
			}
			if len(tc.queries) == 2 {
				if !paired.Timestamp.Equal(reused) || !paired.HasLatency() || paired.ElapsedMs != 900 {
					t.Fatalf("second query = %+v, want timestamp %v and 900 ms latency", paired, reused)
				}
			} else if !paired.Timestamp.Equal(tc.replyTime) || !paired.LatencyUnknown || paired.HasLatency() {
				t.Fatalf("untimestamped query = %+v, want reply timestamp %v and unknown latency", paired, tc.replyTime)
			}
		})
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
