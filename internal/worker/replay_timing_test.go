package worker

import (
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/pablocolson/k8shark/internal/worker/capture"
	"github.com/pablocolson/k8shark/pkg/api"
)

func TestRecordedReplayTiming(t *testing.T) {
	start := time.Date(2018, 2, 3, 4, 5, 6, 0, time.UTC)
	path := filepath.Join(t.TempDir(), "timing.pcap")
	writeReplayTimingPCAP(t, path, start)
	for _, replay := range []struct {
		name  string
		delay time.Duration
	}{
		{"unpaced", 0},
		{"paced", time.Millisecond},
	} {
		t.Run(replay.name, func(t *testing.T) {
			log := discardLogger()
			s := newSink("", "", "n", log)
			p := configuredPipeline(s, log, Options{Node: "n", PcapFile: path})
			a := newWorkerAssembler(p, new(atomic.Int64), new(atomic.Uint64))
			src, err := capture.NewFileSource(path)
			if err != nil {
				t.Fatal(err)
			}
			defer src.Close()
			for pkt := range src.Packets() {
				time.Sleep(replay.delay)
				p.route(a, pkt)
				// Force wall-clock GC between historical queries and replies
				// without waiting for the worker ticker.
				p.gc()
			}
			a.FlushAll()
			p.scopeReaders.Wait()

			want := map[string]time.Duration{
				"dns/udp": 0, "dns/tcp": 2 * time.Second,
				string(api.ProtocolKafka): 4 * time.Second, string(api.ProtocolMongo): 6 * time.Second,
				"icmp": 8 * time.Second,
			}
			for _, e := range drain(s) {
				key := string(e.Protocol)
				if e.Protocol == api.ProtocolDNS && e.Request.DNS != nil {
					key += "/" + e.Request.DNS.Transport
				}
				offset, ok := want[key]
				if !ok {
					t.Errorf("unexpected entry for %s: %+v", key, e)
					continue
				}
				delete(want, key)
				if !e.Timestamp.Equal(start.Add(offset)) {
					t.Errorf("%s timestamp = %v, want %v", key, e.Timestamp, start.Add(offset))
				}
				if e.Protocol != api.ProtocolICMP && (!e.HasLatency() || e.ElapsedMs != 900) {
					t.Errorf("%s pairing = %q, has latency = %v, elapsed = %d ms, want paired with 900 ms", key, e.Pairing, e.HasLatency(), e.ElapsedMs)
				}
			}
			if len(want) != 0 {
				t.Fatalf("missing entries: %v", want)
			}
		})
	}
}

func writeReplayTimingPCAP(t *testing.T, path string, start time.Time) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	w := pcapgo.NewWriter(f)
	if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	write := func(ts time.Time, data []byte) {
		t.Helper()
		if err := w.WritePacket(gopacket.CaptureInfo{Timestamp: ts, CaptureLength: len(data), Length: len(data)}, data); err != nil {
			t.Fatal(err)
		}
	}

	query := &layers.DNS{ID: 1, Questions: []layers.DNSQuestion{{
		Name: []byte("example.test"), Type: layers.DNSTypeA, Class: layers.DNSClassIN,
	}}}
	answer := *query
	answer.QR = true
	dnsReq, dnsResp := dnsWire(t, query), dnsWire(t, &answer)
	const client = 45000
	write(start, replayTimingPacket(t, client, dnsPort, false, nil, dnsReq))
	write(start.Add(900*time.Millisecond), replayTimingPacket(t, dnsPort, client, true, nil, dnsResp))

	writeTCP := func(ts time.Time, port uint16, req, resp []byte) {
		t.Helper()
		send := func(offset time.Duration, reverse bool, seq uint32, syn bool, payload []byte) {
			src, dst := uint16(client), port
			if reverse {
				src, dst = dst, src
			}
			tcp := &layers.TCP{SrcPort: layers.TCPPort(src), DstPort: layers.TCPPort(dst), Seq: seq, SYN: syn, ACK: reverse || !syn}
			write(ts.Add(offset), replayTimingPacket(t, src, dst, reverse, tcp, payload))
		}
		send(-2*time.Millisecond, false, 1, true, nil)
		send(-time.Millisecond, true, 1, true, nil)
		// Split the request prefix and the reply tail to make both frame
		// boundaries distinct from the packet that carries the rest.
		send(0, false, 2, false, req[:1])
		send(40*time.Millisecond, false, 3, false, req[1:])
		send(850*time.Millisecond, true, 2, false, resp[:len(resp)-1])
		send(900*time.Millisecond, true, uint32(len(resp)+1), false, resp[len(resp)-1:])
	}
	writeTCP(start.Add(2*time.Second), dnsPort, dnsTCPFrame(dnsReq), dnsTCPFrame(dnsResp))
	writeTCP(start.Add(4*time.Second), kafkaPort,
		kafkaFrame(append(kafkaReqHeaderBytes(0, 7, 42, "producer"), kafkaProduceReqBody("orders")...)),
		kafkaFrame(kafkaProduceRespPayload(42, "orders", 0)))
	writeTCP(start.Add(6*time.Second), mongoPort,
		opMsgMsg(100, 0, bsonDoc(bsonStrElem("find", "users"), bsonStrElem("$db", "shop"))),
		opMsgMsg(200, 100, bsonDoc(bsonDblElem("ok", 1.0))))

	icmp := mkICMPv6Packet(t, "2001:db8::1", "2001:db8::2",
		layers.CreateICMPv6TypeCode(layers.ICMPv6TypeDestinationUnreachable, layers.ICMPv6CodeNoRouteToDst))
	write(start.Add(8*time.Second), icmp.Data())
}

func replayTimingPacket(t *testing.T, src, dst uint16, reverse bool, tcp *layers.TCP, payload []byte) []byte {
	t.Helper()
	ip := &layers.IPv4{Version: 4, TTL: 64, SrcIP: net.IPv4(10, 0, 0, 1), DstIP: net.IPv4(10, 0, 0, 2)}
	if reverse {
		ip.SrcIP, ip.DstIP = ip.DstIP, ip.SrcIP
	}
	eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{0, 1, 2, 3, 4, 5}, DstMAC: net.HardwareAddr{5, 4, 3, 2, 1, 0}, EthernetType: layers.EthernetTypeIPv4}
	var transport interface {
		gopacket.SerializableLayer
		SetNetworkLayerForChecksum(gopacket.NetworkLayer) error
	}
	if tcp == nil {
		ip.Protocol = layers.IPProtocolUDP
		transport = &layers.UDP{SrcPort: layers.UDPPort(src), DstPort: layers.UDPPort(dst)}
	} else {
		ip.Protocol = layers.IPProtocolTCP
		transport = tcp
	}
	if err := transport.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip, transport, gopacket.Payload(payload)); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestCaptureLatencyAvailability(t *testing.T) {
	ts := time.Unix(100, 0)
	for _, tc := range []struct {
		name       string
		start, end time.Time
		known      bool
	}{
		{"missing request", time.Time{}, ts, false},
		{"missing reply", ts, time.Time{}, false},
		{"reversed", ts, ts.Add(-time.Millisecond), false},
		{"measured zero", ts, ts, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := &api.Entry{Protocol: api.ProtocolDNS}
			setCaptureLatency(e, tc.start, tc.end)
			if e.HasLatency() != tc.known || e.ElapsedMs != 0 {
				t.Fatalf("has latency = %v, elapsed = %d ms", e.HasLatency(), e.ElapsedMs)
			}
		})
	}
}
