package worker

import (
	"encoding/binary"
	"encoding/json"
	"log/slog"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

func TestAssemblerHTTPCaptureTiming(t *testing.T) {
	tests := []struct {
		name     string
		overtake bool
		upload   float64
		wait     float64
		overlap  float64
		download float64
		elapsed  int64
	}{
		{name: "100 continue and three phases", upload: 25, wait: 45, download: 30, elapsed: 100},
		{name: "response ends before upload", overtake: true, upload: 125, wait: 0, overlap: 55, download: 30, elapsed: 100},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newSink("", "", "timing", slog.Default())
			p := newPipeline(s, "timing", "", slog.Default())
			a := newWorkerAssembler(p, nil, nil)
			client := gopacket.NewFlow(layers.EndpointIPv4, net.IPv4(10, 0, 0, 1), net.IPv4(10, 0, 0, 2))
			const clientPort, serverPort layers.TCPPort = 12345, 80
			transport := gopacket.NewFlow(layers.EndpointTCPPort, layers.NewTCPPortEndpoint(clientPort).Raw(), layers.NewTCPPortEndpoint(serverPort).Raw())
			start := time.Date(2024, 1, 2, 3, 4, 5, 0, time.UTC)
			send := func(response bool, seq uint32, at time.Duration, syn bool, data string) {
				t.Helper()
				if response {
					assembleTestTCP(a, client.Reverse(), transport.Reverse(), serverPort, clientPort, seq, syn, false, data, start.Add(at*time.Millisecond))
				} else {
					assembleTestTCP(a, client, transport, clientPort, serverPort, seq, syn, false, data, start.Add(at*time.Millisecond))
				}
			}
			send(false, 10, -2, true, "")
			send(true, 20, -1, true, "")
			const request = "POST /slow HTTP/1.1\r\nHost: test\r\nContent-Length: 4\r\nExpect: 100-continue\r\n\r\n"
			const interim = "HTTP/1.1 100 Continue\r\n\r\n"
			const response = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nab"
			send(false, 11, 0, false, request)
			send(true, 21, 5, false, interim)
			if !tt.overtake {
				send(false, 11+uint32(len(request)), 25, false, "data")
			}
			send(true, 21+uint32(len(interim)), 70, false, response)
			send(true, 21+uint32(len(interim+response)), 100, false, "cd")
			if tt.overtake {
				send(false, 11+uint32(len(request)), 125, false, "data")
			}
			a.FlushAll()
			got := drain(s)
			if len(got) != 1 || got[0].StatusCode != 200 {
				t.Fatalf("want exactly one final response, got %+v", got)
			}
			entry := got[0]
			if !entry.Timestamp.Equal(start) || entry.ElapsedMs != tt.elapsed {
				t.Errorf("timestamp=%v elapsed=%d; want %v and %dms", entry.Timestamp, entry.ElapsedMs, start, tt.elapsed)
			}
			check := func(detail any, want map[string]any) {
				t.Helper()
				wire, err := json.Marshal(detail)
				if err != nil {
					t.Fatal(err)
				}
				var fields map[string]any
				if err := json.Unmarshal(wire, &fields); err != nil {
					t.Fatal(err)
				}
				for key, value := range want {
					if fields[key] != value {
						t.Errorf("%s=%v, want %v; HTTP detail %s", key, fields[key], value, wire)
					}
				}
			}
			check(entry.Request.HTTP, map[string]any{"uploadMs": tt.upload})
			check(entry.Response.HTTP, map[string]any{
				"timingSource": "capture", "finalTtfbMs": tt.wait, "downloadMs": tt.download,
			})
			if tt.overtake {
				check(entry.Response.HTTP, map[string]any{"uploadOverlapMs": tt.overlap})
			}
		})
	}
}

func assembleTestTCP(a *workerAssembler, netFlow, transport gopacket.Flow, src, dst layers.TCPPort, seq uint32, syn, fin bool, payload string, ts time.Time) {
	raw := make([]byte, 20+len(payload))
	binary.BigEndian.PutUint16(raw[0:2], uint16(src))
	binary.BigEndian.PutUint16(raw[2:4], uint16(dst))
	binary.BigEndian.PutUint32(raw[4:8], seq)
	raw[12] = 5 << 4
	if syn {
		raw[13] |= 0x02
	}
	if fin {
		raw[13] |= 0x01
	}
	copy(raw[20:], payload)
	t := &layers.TCP{}
	if err := t.DecodeFromBytes(raw, gopacket.NilDecodeFeedback); err != nil {
		panic(err)
	}
	a.AssembleWithTimestamp(netFlow, t, ts)
}

func TestAssemblerLifecycleActualPackets(t *testing.T) {
	p := newPipeline(newSink("", "", "", slog.Default()), "", "", slog.Default())
	var live atomic.Int64
	var creates atomic.Uint64
	a := newWorkerAssembler(p, &live, &creates)
	baseline := creates.Load()
	netFlow := gopacket.NewFlow(layers.EndpointIPv4, net.IPv4(10, 0, 0, 1), net.IPv4(10, 0, 0, 2))
	transport := gopacket.NewFlow(layers.EndpointTCPPort, layers.NewTCPPortEndpoint(1234).Raw(), layers.NewTCPPortEndpoint(80).Raw())
	now := time.Now()
	assembleTestTCP(a, netFlow, transport, 1234, 80, 1, true, false, "", now)
	assembleTestTCP(a, netFlow, transport, 1234, 80, 2, false, false, "GET / HTTP/1.0\r\n\r\n", now.Add(time.Millisecond))
	assembleTestTCP(a, netFlow, transport, 1234, 80, 21, false, true, "", now.Add(2*time.Millisecond))
	if live.Load() != 1 {
		t.Fatalf("after SYN/data/FIN, live streams=%d, want 1 before flush", live.Load())
	}
	a.FlushOlderThan(now.Add(time.Hour))
	deadline := time.Now().Add(time.Second)
	for live.Load() != 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if live.Load() != 0 {
		t.Fatalf("stream completion did not decrement live count: %d", live.Load())
	}
	if got := reclaimWorkerAssembler(a, p, &live, &creates, &baseline); got == a {
		t.Fatal("idle assembler was not retired after actual packet lifecycle")
	}

	// A current stream must prevent rotation and continue accepting bytes.
	b := newWorkerAssembler(p, &live, &creates)
	baseline = creates.Load()
	netFlow = gopacket.NewFlow(layers.EndpointIPv4, net.IPv4(10, 0, 0, 3), net.IPv4(10, 0, 0, 4))
	transport = gopacket.NewFlow(layers.EndpointTCPPort, layers.NewTCPPortEndpoint(1235).Raw(), layers.NewTCPPortEndpoint(80).Raw())
	assembleTestTCP(b, netFlow, transport, 1235, 80, 1, true, false, "", now)
	assembleTestTCP(b, netFlow, transport, 1235, 80, 2, false, false, "GET / HTTP/1.0\r\n", now.Add(time.Millisecond))
	if live.Load() == 0 {
		t.Fatal("actual SYN did not create a live stream")
	}
	if got := reclaimWorkerAssembler(b, p, &live, &creates, &baseline); got != b {
		t.Fatal("reclaimed assembler while actual stream was active")
	}
	assembleTestTCP(b, netFlow, transport, 1235, 80, 2+uint32(len("GET / HTTP/1.0\r\n")), false, false, "\r\n", now.Add(2*time.Millisecond))
	b.FlushAll()
}

func TestReclaimWorkerAssemblerPreservesActiveStreams(t *testing.T) {
	p := newPipeline(newSink("", "", "", slog.Default()), "", "", slog.Default())
	var live atomic.Int64
	var creates atomic.Uint64
	a := newWorkerAssembler(p, &live, &creates)
	baseline := creates.Load()
	live.Store(1)
	if got := reclaimWorkerAssembler(a, p, &live, &creates, &baseline); got != a {
		t.Fatal("reclaimed assembler while a stream was active")
	}
}

func TestReclaimWorkerAssemblerRotatesWhenIdle(t *testing.T) {
	p := newPipeline(newSink("", "", "", slog.Default()), "", "", slog.Default())
	var live atomic.Int64
	var creates atomic.Uint64
	a := newWorkerAssembler(p, &live, &creates)
	creates.Add(1) // represent a burst that created a stream, now idle
	baseline := uint64(0)
	if got := reclaimWorkerAssembler(a, p, &live, &creates, &baseline); got == a {
		t.Fatal("idle assembler was not retired")
	}
}

func TestNewWorkerAssemblerKeepsReassemblyBounds(t *testing.T) {
	p := newPipeline(newSink("", "", "", slog.Default()), "", "", slog.Default())
	var live atomic.Int64
	var creates atomic.Uint64
	a := newWorkerAssembler(p, &live, &creates)
	if a.MaxBufferedPagesTotal != maxBufferedPagesTotal || a.MaxBufferedPagesPerConnection != maxBufferedPagesPerConnection {
		t.Fatalf("assembler bounds changed: total=%d/conn=%d", a.MaxBufferedPagesTotal, a.MaxBufferedPagesPerConnection)
	}
}

func TestTCPAdmissionReservesBothDirectionsAndFallsBackToL4(t *testing.T) {
	log := discardLogger()
	s := newSink("", "", "", log)
	p := newPipeline(s, "", "", log)
	var live atomic.Int64
	var creates atomic.Uint64
	a := newWorkerAssembler(p, &live, &creates)
	a.admission.limit = 2
	t.Cleanup(func() { a.FlushAll() })
	send := func(src, dst layers.TCPPort, seq uint32, syn, fin bool, payload string) {
		t.Helper()
		pkt := drainRegressionTCPPacket(t, src, dst, seq, syn, fin, payload)
		if syn && src == 80 {
			pkt.Layer(layers.LayerTypeTCP).(*layers.TCP).ACK = true
		}
		p.route(a, pkt)
	}

	send(41000, 80, 10, true, false, "")
	send(42000, 80, 20, true, false, "")
	send(80, 42000, 30, true, false, "")
	send(80, 41000, 40, true, false, "")
	if live.Load() != 2 || creates.Load() != 2 || len(a.admission.directions) != 2 {
		t.Fatalf("want two reserved and assembled directions, got live=%d created=%d reserved=%d",
			live.Load(), creates.Load(), len(a.admission.directions))
	}
	if s.tcpAdmissionDrops.Load() != 1 {
		t.Fatalf("rejected opening SYNs=%d, want 1", s.tcpAdmissionDrops.Load())
	}
	send(41000, 80, 11, false, true, "")
	if live.Load() != 1 || len(a.admission.directions) != 2 {
		t.Fatal("half-close did not preserve the reciprocal direction")
	}
	send(80, 41000, 41, false, true, "")
	if live.Load() != 0 || len(a.admission.directions) != 0 {
		t.Fatal("closing both directions did not release their slots")
	}
	send(42000, 80, 21, false, false, "GET /status HTTP/1.1\r\nHost: test\r\n\r\n")
	send(42000, 80, 57, false, true, "")
	if creates.Load() != 2 {
		t.Fatal("traffic refused at SYN gained assembly state midstream")
	}
	entries := drain(s)
	for _, entry := range entries {
		if entry.Source.Port == 42000 {
			if entry.Protocol != "tcp" || entry.Request.Packets != 4 || entry.Request.Raw != nil {
				t.Fatalf("refused flow should retain L4 accounting without raw payload, got %#v", entry)
			}
			send(43000, 80, 50, true, false, "")
			if live.Load() != 1 || creates.Load() != 3 {
				t.Fatal("fresh SYN could not reuse released capacity")
			}
			return
		}
	}
	t.Fatal("refused flow produced no L4 entry")
}
