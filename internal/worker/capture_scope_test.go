package worker

import (
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/pablocolson/k8shark/pkg/api"
)

func scopePacket(t *testing.T, src, dst string) gopacket.Packet {
	t.Helper()
	var network gopacket.SerializableLayer
	var decoder gopacket.Decoder
	if netip.MustParseAddr(src).Is4() {
		network = &layers.IPv4{Version: 4, TTL: 64, SrcIP: net.ParseIP(src), DstIP: net.ParseIP(dst), Protocol: layers.IPProtocolUDP}
		decoder = layers.LayerTypeIPv4
	} else {
		network = &layers.IPv6{Version: 6, HopLimit: 64, SrcIP: net.ParseIP(src), DstIP: net.ParseIP(dst), NextHeader: layers.IPProtocolUDP}
		decoder = layers.LayerTypeIPv6
	}
	buf := gopacket.NewSerializeBuffer()
	udp := &layers.UDP{SrcPort: 40000, DstPort: 40001}
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true}, network, udp, gopacket.Payload("local test")); err != nil {
		t.Fatal(err)
	}
	pkt := gopacket.NewPacket(buf.Bytes(), decoder, gopacket.Default)
	pkt.Metadata().Timestamp = time.Now()
	return pkt
}

func TestTargetedPacketGate(t *testing.T) {
	for _, tc := range []struct {
		name, src, dst, selected string
		targeted                 bool
		want                     int
	}{
		{"default", "10.0.0.1", "10.0.0.2", "", false, 1},
		{"initial", "10.0.0.1", "10.0.0.2", "", true, 0},
		{"empty", "10.0.0.1", "10.0.0.2", "", true, 0},
		{"IPv4 source", "10.0.0.1", "10.0.0.2", "10.0.0.1", true, 1},
		{"IPv6 destination", "fd00::1", "fd00::2", "fd00::2", true, 1},
		{"unmatched", "10.0.0.1", "10.0.0.2", "10.0.0.3", true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newSink("", "", "n", discardLogger())
			p := newPipeline(s, "n", "", discardLogger())
			if tc.targeted {
				s.scope = &workerScope{}
			}
			if tc.name != "initial" && tc.targeted {
				ips := make(map[netip.Addr]bool)
				if tc.selected != "" {
					ips[netip.MustParseAddr(tc.selected)] = true
				}
				s.scope.install(&scopeLease{generation: "a", expires: time.Now().Add(time.Second), ips: ips})
				p.scopeEpoch = s.scope.lease.Load().epoch
			}
			p.route(nil, scopePacket(t, tc.src, tc.dst))
			p.flushFlows(0)
			if got := len(s.ch); got != tc.want {
				t.Fatalf("got %d entries, want %d", got, tc.want)
			}
		})
	}
}

func TestTargetedScopeInvalidatesQueuedEntries(t *testing.T) {
	s := newSink("", "", "n", discardLogger())
	s.scope = &workerScope{}
	s.scope.install(&scopeLease{generation: "first", expires: time.Now().Add(time.Second)})
	p := newPipeline(s, "n", "", discardLogger())
	p.scopeEpoch = s.scope.lease.Load().epoch
	p.emit(&api.Entry{})
	first := <-s.ch
	p.emit(&api.Entry{})
	// The same endpoint IP may be captured again under a new pod UID.
	s.scope.install(&scopeLease{generation: "reused", expires: time.Now().Add(time.Second)})
	p.emit(&api.Entry{})
	if len(s.ch) != 1 {
		t.Fatal("retired pipeline emitted an entry")
	}
	if _, entries := s.assembleBatch(first); len(entries) != 0 {
		t.Fatal("retired first entry was batched")
	}
	p.scopeEpoch = s.scope.lease.Load().epoch
	p.emit(&api.Entry{})
	next := <-s.ch
	if _, entries := s.assembleBatch(next); len(entries) != 0 {
		t.Fatal("retired queued entry was batched")
	}
	next = <-s.ch
	if !s.entryInScope(next) {
		t.Fatal("fresh entry was rejected")
	}
	s.scope.install(nil)
	if s.entryInScope(next) {
		t.Fatal("entry remained eligible after inventory failure")
	}
}

func TestTargetedScopeLeaseExpiry(t *testing.T) {
	c := &workerScope{}
	now := time.Now()
	c.lease.Store(&scopeLease{generation: "a", epoch: 1, expires: now.Add(-time.Millisecond)})
	if c.lease.Load().allows(1, now) {
		t.Fatal("expired scope admitted entries")
	}
	c.install(&scopeLease{generation: "a", expires: now.Add(time.Second)})
	if c.lease.Load().allows(1, now) {
		t.Fatal("revision renewal after expiry reused stale flow state")
	}
}

func TestTargetedCaptureRejectsAlternateInputs(t *testing.T) {
	for _, opts := range []Options{{Demo: true}, {PcapFile: "test.pcap"}, {EnableTLS: true}, {EnableGoTLS: true}} {
		t.Run(fmt.Sprintf("%+v", opts), func(t *testing.T) {
			opts.Targeted = true
			if err := Run(t.Context(), discardLogger(), opts); err == nil {
				t.Fatal("accepted unsupported targeted capture input")
			}
		})
	}
}
