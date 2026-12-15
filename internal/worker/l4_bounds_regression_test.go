package worker

import (
	"testing"
	"time"

	"github.com/google/gopacket/layers"
	"github.com/pablocolson/k8shark/pkg/api"
)

func TestFlowCaptureBounds(t *testing.T) {
	for _, proto := range []api.Protocol{api.ProtocolTCP, api.ProtocolUDP} {
		t.Run(string(proto), func(t *testing.T) {
			s := newSink("", "", "n", discardLogger())
			p := newPipeline(s, "n", "1.2.3.4", discardLogger())
			net, tr, reverseNet, reverseTr := flows(42000, 80)
			base := time.Now().Add(-time.Second)
			if proto == api.ProtocolUDP {
				net, tr, reverseNet, reverseTr = udpFlows(42000, 80)
			} else {
				p.markL7(connKey(net, tr))
			}
			for i, ts := range []time.Time{{}, base, base.Add(-2 * time.Second), base, base.Add(-time.Second)} {
				n, r := net, tr
				if i%2 == 1 {
					n, r = reverseNet, reverseTr
				}
				if proto == api.ProtocolTCP {
					p.trackTCP(n, r, &layers.TCP{Seq: uint32(i)}, 60, ts, l4meta{})
				} else {
					p.trackUDP(n, r, 60, ts, nil)
				}
			}
			f := p.flows[flowKey{connKey(net, tr), proto}]
			if f.l7 != (proto == api.ProtocolTCP) || f.proto != proto || !f.firstSeen.Equal(base.Add(-2*time.Second)) || !f.lastSeen.Equal(base) {
				t.Fatalf("flow bounds or placeholder: %+v", f)
			}
			info := buildL4Info(f)
			if info == nil || info.DurationMs != 2000 {
				t.Fatalf("L4 info: %+v", info)
			}
			f.l7 = false
			p.flushFlows(2 * time.Second)
			if len(drain(s)) != 0 {
				t.Fatal("recent flow expired")
			}
			p.flushFlows(0)
			entries := drain(s)
			if len(entries) != 1 || entries[0].ElapsedMs != 2000 || entries[0].L4.DurationMs != 2000 {
				t.Fatalf("entries: %+v", entries)
			}
			p.flushFlows(0)
			if len(drain(s)) != 0 {
				t.Fatal("flow emitted twice")
			}
		})
	}
}

func TestL4DuplicateWindow(t *testing.T) {
	base := time.Unix(100, 0)
	for _, delta := range []time.Duration{-6 * time.Second, -5 * time.Millisecond, -time.Millisecond, 0, time.Millisecond, 5 * time.Millisecond, 6 * time.Second} {
		t.Run(delta.String(), func(t *testing.T) {
			s := newSink("", "", "n", discardLogger())
			p := newPipeline(s, "n", "1.2.3.4", discardLogger())
			net, tr, rn, rt := flows(42001, 80)
			packet := &layers.TCP{Seq: 100, BaseLayer: layers.BaseLayer{Payload: []byte("abc")}}
			p.trackTCP(net, tr, packet, 60, base, l4meta{})
			p.trackTCP(net, tr, packet, 60, base.Add(delta), l4meta{})
			p.trackTCP(rn, rt, packet, 60, base.Add(delta), l4meta{})
			f := p.flows[flowKey{connKey(net, tr), api.ProtocolTCP}]
			want := int64(3)
			if delta > -dedupWindow && delta < dedupWindow {
				want = 2
			}
			if f.packets != want || f.bytes != want*60 || f.serverPackets != 1 {
				t.Fatalf("packets=%d bytes=%d server=%d, want %d/%d/1", f.packets, f.bytes, f.serverPackets, want, want*60)
			}
		})
	}
}

func TestL4SequenceWrap(t *testing.T) {
	cases := []struct {
		name    string
		seq     []uint32
		retrans int
	}{
		{"ordinary", []uint32{100, 108, 100}, 1},
		{"contiguous wrap", []uint32{0xfffffff8, 0, 8}, 0},
		{"gap across wrap", []uint32{0xfffffff0, 8, 16}, 0},
		{"late before wrap", []uint32{0xfffffff8, 0, 0xfffffff0, 8}, 1},
		{"overlap advances", []uint32{100, 104, 112}, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := newSink("", "", "n", discardLogger())
			p := newPipeline(s, "n", "1.2.3.4", discardLogger())
			net, tr, rn, rt := flows(42002, 80)
			for i, seq := range tc.seq {
				packet := &layers.TCP{Seq: seq, BaseLayer: layers.BaseLayer{Payload: make([]byte, 8)}}
				ts := time.Unix(100, 0).Add(time.Duration(i) * time.Second)
				p.trackTCP(net, tr, packet, 60, ts, l4meta{})
				p.trackTCP(rn, rt, packet, 60, ts, l4meta{})
			}
			f := p.flows[flowKey{connKey(net, tr), api.ProtocolTCP}]
			info := buildL4Info(f)
			if info.Retransmits != 2*tc.retrans || f.packets != int64(2*len(tc.seq)) || f.bytes != int64(120*len(tc.seq)) {
				t.Fatalf("info=%+v packets=%d bytes=%d", info, f.packets, f.bytes)
			}
		})
	}
}

func TestL4ReversedHandshakeAndZeroDuration(t *testing.T) {
	s := newSink("", "", "n", discardLogger())
	p := newPipeline(s, "n", "1.2.3.4", discardLogger())
	net, tr, rn, rt := flows(42003, 80)
	base := time.Unix(100, 0)
	p.trackTCP(net, tr, &layers.TCP{SYN: true}, 60, base, l4meta{})
	p.trackTCP(rn, rt, &layers.TCP{SYN: true, ACK: true}, 60, base.Add(-time.Second), l4meta{})
	if got := p.snapshotL4(connKey(net, tr)).RTTMs; got != 0 {
		t.Fatalf("negative RTT: %v", got)
	}
	f := newFlow(api.ProtocolUDP, net, tr, base)
	f.packets = 1
	if got := buildL4Info(f); got == nil || got.DurationMs != 0 {
		t.Fatalf("zero duration: %+v", got)
	}
}
