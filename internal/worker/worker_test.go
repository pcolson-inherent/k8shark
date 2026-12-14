package worker

import (
	"net"
	"strings"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/pablocolson/k8shark/pkg/api"
)

func TestRouteTracksUDPUntilIdle(t *testing.T) {
	s := newSink("", "", "n", discardLogger())
	p := newPipeline(s, "n", "1.2.3.4", discardLogger())
	ip := &layers.IPv4{
		Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP,
		SrcIP: net.IPv4(10, 0, 0, 1), DstIP: net.IPv4(10, 0, 0, 2),
	}
	udp := &layers.UDP{SrcPort: 40000, DstPort: 12345}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(buf, opts, ip, udp, gopacket.Payload("probe")); err != nil {
		t.Fatal(err)
	}
	pkt := gopacket.NewPacket(buf.Bytes(), layers.LayerTypeIPv4, gopacket.Default)
	ts := time.Now().Add(-time.Minute)
	pkt.Metadata().Timestamp = ts

	p.route(nil, pkt)
	if got := drain(s); len(got) != 0 {
		t.Fatalf("got %d entries before flushing, want 0", len(got))
	}
	p.flushFlows(20 * time.Second)
	p.flushFlows(20 * time.Second)

	got := drain(s)
	if len(got) != 1 {
		t.Fatalf("got %d entries after flushing twice, want 1", len(got))
	}
	e := got[0]
	if e.Protocol != api.ProtocolUDP || !strings.HasPrefix(e.Response.Summary, "idle · ") {
		t.Errorf("protocol = %q, response = %q, want an idle UDP entry", e.Protocol, e.Response.Summary)
	}
	if e.Source.Port != 40000 || e.Destination.Port != 12345 || e.Timestamp != ts {
		t.Errorf("src/dst = %d/%d, timestamp = %v, want 40000/12345 at %v", e.Source.Port, e.Destination.Port, e.Timestamp, ts)
	}
	if e.Request.Packets != 1 || e.Request.Bytes != int64(len(pkt.Data())) {
		t.Errorf("accounting = %d packets, %d bytes, want 1 packet and %d bytes", e.Request.Packets, e.Request.Bytes, len(pkt.Data()))
	}
}

func TestRouteDispatchesICMPv4Echo(t *testing.T) {
	s := newSink("", "", "n", discardLogger())
	p := newPipeline(s, "n", "1.2.3.4", discardLogger())
	ip := &layers.IPv4{
		Version: 4, TTL: 64, Protocol: layers.IPProtocolICMPv4,
		SrcIP: net.IPv4(10, 0, 0, 1), DstIP: net.IPv4(10, 0, 0, 2),
	}
	icmp := &layers.ICMPv4{TypeCode: layers.CreateICMPv4TypeCode(layers.ICMPv4TypeEchoRequest, 0), Id: 42, Seq: 1}
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(buf, opts, ip, icmp, gopacket.Payload("probe")); err != nil {
		t.Fatal(err)
	}
	pkt := gopacket.NewPacket(buf.Bytes(), layers.LayerTypeIPv4, gopacket.Default)
	p.route(nil, pkt)

	got := drain(s)
	if len(got) != 1 {
		t.Fatalf("got %d entries, want 1", len(got))
	}
	e := got[0]
	if e.Protocol != api.ProtocolICMP || e.Status != "success" || e.Request.Summary != "EchoRequest" {
		t.Errorf("protocol = %q, status = %q, request = %q, want a successful ICMP echo request", e.Protocol, e.Status, e.Request.Summary)
	}
	if e.Source.IP != "10.0.0.1" || e.Destination.IP != "10.0.0.2" {
		t.Errorf("src/dst = %s/%s, want 10.0.0.1/10.0.0.2", e.Source.IP, e.Destination.IP)
	}
}

// mkICMPv6Packet builds a real Ethernet+IPv6+ICMPv6 wire packet (checksums
// computed over the IPv6 pseudo-header, as RFC 4443 requires) and decodes it
// back exactly as capture.NewLive's gopacket.NewPacketSource would off the
// wire — an end-to-end fixture for route(), not just the handler.
func mkICMPv6Packet(t *testing.T, src, dst string, tc layers.ICMPv6TypeCode) gopacket.Packet {
	t.Helper()
	eth := &layers.Ethernet{
		SrcMAC:       net.HardwareAddr{0x02, 0, 0, 0, 0, 1},
		DstMAC:       net.HardwareAddr{0x02, 0, 0, 0, 0, 2},
		EthernetType: layers.EthernetTypeIPv6,
	}
	ip6 := &layers.IPv6{
		Version:    6,
		NextHeader: layers.IPProtocolICMPv6,
		HopLimit:   64,
		SrcIP:      net.ParseIP(src),
		DstIP:      net.ParseIP(dst),
	}
	icmp6 := &layers.ICMPv6{TypeCode: tc}
	if err := icmp6.SetNetworkLayerForChecksum(ip6); err != nil {
		t.Fatal(err)
	}

	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(buf, opts, eth, ip6, icmp6, gopacket.Payload("probe")); err != nil {
		t.Fatal(err)
	}
	return gopacket.NewPacket(buf.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
}

// TestRouteDispatchesICMPv6 is the CAP-7 regression test: before, route() only
// recognised layers.LayerTypeICMPv4, so ping6/unreachable-v6 packets fell
// through to nothing at all (not even a generic L4 flow, since ICMPv6 isn't
// TCP/UDP either) — dual-stack/IPv6-only traffic was silently invisible.
func TestRouteDispatchesICMPv6(t *testing.T) {
	s := newSink("", "", "n", discardLogger())
	p := newPipeline(s, "n", "1.2.3.4", discardLogger())

	tc := layers.CreateICMPv6TypeCode(layers.ICMPv6TypeDestinationUnreachable, layers.ICMPv6CodeNoRouteToDst)
	pkt := mkICMPv6Packet(t, "2001:db8::1", "2001:db8::2", tc)
	p.route(nil, pkt)

	got := drain(s)
	if len(got) != 1 {
		t.Fatalf("got %d entries, want 1", len(got))
	}
	e := got[0]
	if e.Protocol != api.ProtocolICMP {
		t.Errorf("protocol = %q, want icmp", e.Protocol)
	}
	if e.Status != "error" {
		t.Errorf("status = %q, want error (destination unreachable)", e.Status)
	}
	if e.Source.IP != "2001:db8::1" || e.Destination.IP != "2001:db8::2" {
		t.Errorf("src/dst = %s/%s, want 2001:db8::1/2001:db8::2", e.Source.IP, e.Destination.IP)
	}
}

// TestICMP6DescSeverity checks the RFC 4443 type -> status mapping mirrors
// icmpDesc's v4 severities (unreachable/time-exceeded => error, packet-too-big/
// redirect => warning, everything else — echo, neighbor discovery, MLD =>
// success).
func TestICMP6DescSeverity(t *testing.T) {
	cases := []struct {
		typ  uint8
		want string
	}{
		{layers.ICMPv6TypeDestinationUnreachable, "error"},
		{layers.ICMPv6TypeTimeExceeded, "error"},
		{layers.ICMPv6TypePacketTooBig, "warning"},
		{layers.ICMPv6TypeRedirect, "warning"},
		{layers.ICMPv6TypeEchoRequest, "success"},
		{layers.ICMPv6TypeEchoReply, "success"},
		{layers.ICMPv6TypeNeighborSolicitation, "success"},
	}
	for _, c := range cases {
		_, status := icmp6Desc(layers.CreateICMPv6TypeCode(c.typ, 0))
		if status != c.want {
			t.Errorf("icmp6Desc(type %d) status = %q, want %q", c.typ, status, c.want)
		}
	}
}
