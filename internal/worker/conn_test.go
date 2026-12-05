package worker

import (
	"net"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// TestConnIDKeyMatchesConnKey guarantees connID.key() orders identically to
// the pre-existing connKey(netFlow, transport): AF_PACKET and eBPF-fed
// streams must land in the same p.conns/p.flows bucket whenever they
// describe the same connection.
func TestConnIDKeyMatchesConnKey(t *testing.T) {
	reqNet, reqTr, respNet, respTr := flows(40000, 5432)

	got := connIDFromFlows(reqNet, reqTr).key()
	want := connKey(reqNet, reqTr)
	if got != want {
		t.Errorf("connIDFromFlows(req).key() = %v, want %v", got, want)
	}

	// The response direction's flows are reversed; both directions of one
	// connection must still resolve to the same canonical key.
	gotResp := connIDFromFlows(respNet, respTr).key()
	if gotResp != want {
		t.Errorf("connIDFromFlows(resp).key() = %v, want %v", gotResp, want)
	}
	if gotResp != got {
		t.Errorf("request and response directions disagree: %v vs %v", got, gotResp)
	}
}

func TestConnIDEndpoints(t *testing.T) {
	reqNet, reqTr, _, _ := flows(40000, 5432)
	c := connIDFromFlows(reqNet, reqTr)
	src, dst := c.endpoints()
	wantSrc, wantDst := flowEndpoints(reqNet, reqTr)
	if src != wantSrc || dst != wantDst {
		t.Errorf("endpoints() = (%+v,%+v), want (%+v,%+v)", src, dst, wantSrc, wantDst)
	}
}

func tcpFlows(t *testing.T, srcIP, dstIP string, srcPort, dstPort int) (netFlow, transport gopacket.Flow) {
	t.Helper()
	netFlow, err := gopacket.FlowFromEndpoints(layers.NewIPEndpoint(net.ParseIP(srcIP)), layers.NewIPEndpoint(net.ParseIP(dstIP)))
	if err != nil {
		t.Fatal(err)
	}
	transport, err = gopacket.FlowFromEndpoints(
		layers.NewTCPPortEndpoint(layers.TCPPort(srcPort)), layers.NewTCPPortEndpoint(layers.TCPPort(dstPort)))
	if err != nil {
		t.Fatal(err)
	}
	return netFlow, transport
}

// An eBPF record carries the tuple as strings, AF_PACKET as raw layer bytes:
// both must produce the same key, from either end of the connection.
func TestConnTupleJoinsAFPacketAndTLSIdentities(t *testing.T) {
	for _, tc := range []struct {
		name, wireA, wireB, tlsA, tlsB string
	}{
		{"ipv4", "10.0.0.1", "10.0.0.2", "10.0.0.1", "10.0.0.2"},
		{"ipv6", "2001:db8::1", "2001:db8::2", "2001:db8::1", "2001:db8::2"},
		{"ipv6 spelled long", "2001:db8::1", "2001:db8::2", "2001:0db8:0:0:0:0:0:1", "2001:DB8::2"},
		{"v4-mapped dual-stack socket", "10.0.0.1", "10.0.0.2", "::ffff:10.0.0.1", "::ffff:10.0.0.2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			netFlow, transport := tcpFlows(t, tc.wireA, tc.wireB, 40000, 443)
			want := connKey(netFlow, transport)
			if want.synthetic != "" || !want.lo.IsValid() || !want.hi.IsValid() {
				t.Fatalf("wire key = %+v, want an IP tuple", want)
			}
			for _, c := range []connID{
				connIDFromFlows(netFlow, transport),
				{srcIP: tc.tlsA, dstIP: tc.tlsB, srcPort: 40000, dstPort: 443},
				{srcIP: tc.tlsB, dstIP: tc.tlsA, srcPort: 443, dstPort: 40000},
			} {
				if got := c.key(); got != want {
					t.Errorf("%+v.key() = %+v, want %+v", c, got, want)
				}
			}
		})
	}
}

func TestConnTupleDistinguishesConnections(t *testing.T) {
	base := connID{srcIP: "10.0.0.1", dstIP: "10.0.0.2", srcPort: 40000, dstPort: 80}
	// Ports swapped between the hosts is a different connection.
	swapped := connID{srcIP: "10.0.0.1", dstIP: "10.0.0.2", srcPort: 80, dstPort: 40000}
	if base.key() == swapped.key() {
		t.Error("swapping the ports between hosts must change the key")
	}
	// Unresolved eBPF identities carry a thread id where the port would be,
	// which can exceed 16 bits and must not be truncated into a collision.
	a := connID{srcIP: "pid:7", dstIP: "pid:7:tls", srcPort: 70000, dstPort: 1}
	b := connID{srcIP: "pid:7", dstIP: "pid:7:tls", srcPort: 70000 - 65536, dstPort: 1}
	if a.key() == b.key() {
		t.Error("thread ids 65536 apart must not share a key")
	}
	reversed := connID{srcIP: a.dstIP, dstIP: a.srcIP, srcPort: a.dstPort, dstPort: a.srcPort}
	if a.key() != reversed.key() || a.key().synthetic == "" {
		t.Errorf("synthetic key must be direction independent: %+v vs %+v", a.key(), reversed.key())
	}
}

func TestPacketPathKeyIsAllocationFree(t *testing.T) {
	for _, ips := range [][2]string{{"10.0.0.1", "10.0.0.2"}, {"2001:db8::1", "2001:db8::2"}} {
		netFlow, transport := tcpFlows(t, ips[0], ips[1], 40000, 80)
		var key connTuple
		if n := testing.AllocsPerRun(200, func() { key = connKey(netFlow, transport) }); n != 0 {
			t.Errorf("connKey(%s) allocated %v times, want 0", ips[0], n)
		}
		if key.lo.Compare(key.hi) > 0 {
			t.Errorf("key %+v is not canonically ordered", key)
		}
	}
}
