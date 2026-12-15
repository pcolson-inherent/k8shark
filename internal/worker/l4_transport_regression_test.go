package worker

import (
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/pablocolson/k8shark/pkg/api"
)

func udpFlows(clientPort, serverPort int) (gopacket.Flow, gopacket.Flow, gopacket.Flow, gopacket.Flow) {
	n, _, rn, _ := flows(clientPort, serverPort)
	c := layers.NewUDPPortEndpoint(layers.UDPPort(clientPort))
	s := layers.NewUDPPortEndpoint(layers.UDPPort(serverPort))
	tr, _ := gopacket.FlowFromEndpoints(c, s)
	rt, _ := gopacket.FlowFromEndpoints(s, c)
	return n, tr, rn, rt
}

func TestTransportFlowIsolation(t *testing.T) {
	for _, tcpFirst := range []bool{true, false} {
		for _, finalize := range []bool{true, false} {
			for _, l7 := range []bool{true, false} {
				s := newSink("", "", "n", discardLogger())
				p := newPipeline(s, "n", "1.2.3.4", discardLogger())
				n, tr, rn, rt := flows(42000, 8080)
				un, ut, urn, urt := udpFlows(42000, 8080)
				base := time.Now().Add(-time.Minute)
				tcp := func() {
					p.trackTCP(n, tr, &layers.TCP{BaseLayer: layers.BaseLayer{Payload: []byte("tcp")}}, 60, base, l4meta{})
					p.trackTCP(rn, rt, &layers.TCP{Seq: 5}, 70, base.Add(time.Second), l4meta{})
				}
				udp := func() {
					p.trackUDP(un, ut, 30, base.Add(2*time.Second), []byte("udp"))
					p.trackUDP(urn, urt, 40, base.Add(3*time.Second), nil)
				}
				if tcpFirst {
					tcp()
					udp()
				} else {
					udp()
					tcp()
				}
				if l7 {
					p.markL7(connKey(n, tr))
				}
				if p.snapshotL4(connKey(n, tr)) == nil {
					t.Fatal("missing TCP snapshot")
				}
				if finalize {
					p.finalizeFlows()
				} else {
					p.flushFlows(20 * time.Second)
				}
				entries := drain(s)
				want := 2
				if l7 {
					want = 1
				}
				if len(entries) != want {
					t.Fatalf("tcpFirst=%v finalize=%v l7=%v: got %d entries", tcpFirst, finalize, l7, len(entries))
				}
				for _, e := range entries {
					switch e.Protocol {
					case api.ProtocolTCP:
						if l7 || e.Request.Packets != 2 || e.Request.Bytes != 130 || !e.Timestamp.Equal(base) || e.Request.Raw == nil {
							t.Fatalf("TCP entry: %+v", e)
						}
					case api.ProtocolUDP:
						if e.Request.Packets != 2 || e.Request.Bytes != 70 || !e.Timestamp.Equal(base.Add(2*time.Second)) || e.Request.Raw == nil {
							t.Fatalf("UDP entry: %+v", e)
						}
					default:
						t.Fatalf("unexpected protocol: %v", e.Protocol)
					}
				}
			}
		}
	}
}

func TestClosedTCPReuse(t *testing.T) {
	for _, fin := range []bool{false, true} {
		for _, l7 := range []bool{false, true} {
			s := newSink("", "", "n", discardLogger())
			p := newPipeline(s, "n", "1.2.3.4", discardLogger())
			n, tr, _, _ := flows(42000, 8080)
			base := time.Now()
			p.trackTCP(n, tr, &layers.TCP{SYN: true, Seq: 10}, 60, base, l4meta{})
			if l7 {
				p.markL7(connKey(n, tr))
			}
			p.trackTCP(n, tr, &layers.TCP{FIN: fin, RST: !fin}, 60, base.Add(time.Second), l4meta{})
			p.trackTCP(n, tr, &layers.TCP{ACK: true}, 60, base.Add(2*time.Second), l4meta{})
			p.trackTCP(n, tr, &layers.TCP{SYN: true, Seq: 10}, 60, base.Add(3*time.Second), l4meta{})
			p.trackTCP(n, tr, &layers.TCP{SYN: true, Seq: 20}, 60, base.Add(4*time.Second), l4meta{})
			p.trackTCP(n, tr, &layers.TCP{RST: true}, 60, base.Add(5*time.Second), l4meta{})
			entries := drain(s)
			want := 2
			if l7 {
				want = 1
			}
			if len(entries) != want {
				t.Fatalf("fin=%v l7=%v: got %d entries", fin, l7, len(entries))
			}
			last := entries[len(entries)-1]
			if last.Request.Packets != 2 || !last.Timestamp.Equal(base.Add(4*time.Second)) {
				t.Fatalf("replacement: %+v", last)
			}
		}
	}
}

func TestTCPHandshakeOrientation(t *testing.T) {
	for _, ports := range [][2]int{{40000, 50000}, {50000, 50000}} {
		for _, reverseFirst := range []bool{false, true} {
			for _, placeholder := range []bool{false, true} {
				s := newSink("", "", "n", discardLogger())
				p := newPipeline(s, "n", "1.2.3.4", discardLogger())
				n, tr, rn, rt := flows(ports[0], ports[1])
				base := time.Unix(1700000000, 0)
				key := connKey(n, tr)
				if placeholder {
					p.markL7(key)
				}
				syn := func() { p.trackTCP(n, tr, &layers.TCP{SYN: true, Seq: 100}, 60, base, l4meta{}) }
				synack := func() {
					p.trackTCP(rn, rt, &layers.TCP{SYN: true, ACK: true, Seq: 200}, 70, base.Add(20*time.Millisecond), l4meta{})
				}
				if reverseFirst {
					synack()
					syn()
				} else {
					syn()
					synack()
				}
				p.trackTCP(n, tr, &layers.TCP{ACK: true}, 80, base.Add(30*time.Millisecond), l4meta{})
				p.trackTCP(rn, rt, &layers.TCP{ACK: true}, 90, base.Add(40*time.Millisecond), l4meta{})
				f := p.flows[flowKey{key, api.ProtocolTCP}]
				if f.src.IP != "10.0.0.1" || f.src.Port != ports[0] || f.dst.IP != "10.0.0.2" || f.dst.Port != ports[1] || f.l7 != placeholder {
					t.Fatalf("ports=%v reverse=%v placeholder=%v: flow=%+v", ports, reverseFirst, placeholder, f)
				}
				info := p.snapshotL4(key)
				if info.SeqStart != 100 || info.AckStart != 200 || info.RTTMs != 20 || info.ClientBytes != 140 || info.ServerBytes != 160 || info.ClientPackets != 2 || info.ServerPackets != 2 {
					t.Fatalf("ports=%v reverse=%v placeholder=%v: info=%+v", ports, reverseFirst, placeholder, info)
				}
			}
		}
	}
}

func TestTCPReuseLowerClientPort(t *testing.T) {
	s := newSink("", "", "n", discardLogger())
	p := newPipeline(s, "n", "1.2.3.4", discardLogger())
	n, tr, rn, rt := flows(40000, 50000)
	base := time.Unix(1700000000, 0)
	p.trackTCP(n, tr, &layers.TCP{SYN: true, Seq: 10}, 60, base, l4meta{})
	p.trackTCP(rn, rt, &layers.TCP{RST: true}, 70, base.Add(time.Second), l4meta{})
	p.trackTCP(n, tr, &layers.TCP{SYN: true, Seq: 10}, 60, base.Add(2*time.Second), l4meta{})
	p.trackTCP(n, tr, &layers.TCP{SYN: true, Seq: 20}, 80, base.Add(3*time.Second), l4meta{})
	p.trackTCP(rn, rt, &layers.TCP{RST: true}, 90, base.Add(4*time.Second), l4meta{})
	entries := drain(s)
	if len(entries) != 2 || entries[0].Request.Packets != 2 || entries[1].Request.Packets != 2 || entries[1].Request.Bytes != 170 || !entries[1].Timestamp.Equal(base.Add(3*time.Second)) {
		t.Fatalf("unexpected flows: %+v", entries)
	}
}
