package worker

import (
	"net/netip"
	"strconv"

	"github.com/google/gopacket"
	"github.com/pablocolson/k8shark/pkg/api"
)

// connID identifies one direction's TCP connection independent of how it was
// discovered. AF_PACKET reports it as a pair of gopacket flows (real IPs and
// ports); the eBPF TLS uprobe path (see tls_pipeline.go) reports it as a
// synthetic pid/tid-keyed identity (Phase 2a has no in-kernel 4-tuple
// resolution yet — that is Phase 2b). Both feed the same connID-keyed
// dissectors so decrypted TLS streams pair through the exact same
// p.conns/p.flows state as plaintext AF_PACKET streams.
type connID struct {
	srcIP   string
	dstIP   string
	srcPort int
	dstPort int
}

// connTuple is the canonical, direction-independent identity of a connection,
// keying the pairing and flow maps. It is comparable and, for IP connections,
// built without allocating: trackTCP needs one for every captured packet, so
// formatting a string there dominated TCP accounting's allocations.
type connTuple struct {
	lo, hi netip.AddrPort // ordered so both directions produce the same value
	// synthetic identifies the connections that have no IP tuple: eBPF TLS
	// streams whose socket was not resolved are named "pid:<n>" and carry a
	// thread id where the port would be, which does not fit an AddrPort.
	synthetic string
}

// reqKey pairs the protocols that correlate by request id rather than by order
// (MongoDB requestID, Kafka correlation_id).
type reqKey struct {
	conn connTuple
	id   int32
}

func newConnTuple(a, b netip.AddrPort) connTuple {
	if b.Compare(a) < 0 {
		a, b = b, a
	}
	return connTuple{lo: a, hi: b}
}

// key returns the canonical connection key. It MUST equal connKey(netFlow,
// transport) for the same connection so entries reaching the pipeline via
// different sources (AF_PACKET vs. eBPF) join the same FIFO pairing state.
// IPv4-mapped IPv6 addresses (a dual-stack socket) are unmapped on both paths.
func (c connID) key() connTuple {
	src, srcOK := parseAddrPort(c.srcIP, c.srcPort)
	dst, dstOK := parseAddrPort(c.dstIP, c.dstPort)
	if srcOK && dstOK {
		return newConnTuple(src, dst)
	}
	a := c.srcIP + ":" + strconv.Itoa(c.srcPort)
	b := c.dstIP + ":" + strconv.Itoa(c.dstPort)
	if b < a {
		a, b = b, a
	}
	return connTuple{synthetic: a + "|" + b}
}

func parseAddrPort(ip string, port int) (netip.AddrPort, bool) {
	addr, err := netip.ParseAddr(ip)
	if err != nil || port < 0 || port > 0xffff {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(addr.Unmap(), uint16(port)), true
}

// endpoints returns the (src, dst) api.Endpoint pair, unresolved (Name/
// Namespace are filled in later by hub-side enrichment, same as the
// AF_PACKET path today).
func (c connID) endpoints() (src, dst api.Endpoint) {
	return api.Endpoint{IP: c.srcIP, Port: c.srcPort}, api.Endpoint{IP: c.dstIP, Port: c.dstPort}
}

type responseFlow struct {
	key            connTuple
	protocol       api.Protocol
	client, server api.Endpoint
}

func (c connID) responseFlow(proto api.Protocol) responseFlow {
	server, client := c.endpoints()
	return responseFlow{key: c.key(), protocol: proto, client: client, server: server}
}

// connIDFromFlows builds a connID from the gopacket flows AF_PACKET's TCP
// reassembler hands the pipeline.
func connIDFromFlows(netFlow, transport gopacket.Flow) connID {
	return connID{
		srcIP:   netFlow.Src().String(),
		dstIP:   netFlow.Dst().String(),
		srcPort: portOf(transport.Src().String()),
		dstPort: portOf(transport.Dst().String()),
	}
}
