package worker

import (
	"bytes"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/pablocolson/k8shark/pkg/api"
)

func feedDNSUDP(t *testing.T, p *pipeline, c connID, msg *layers.DNS) {
	t.Helper()
	raw := dnsWire(t, msg)
	var dns layers.DNS
	if err := decodeDNS(&dns, raw); err != nil {
		t.Fatal(err)
	}
	netFlow := gopacket.NewFlow(layers.EndpointIPv4, net.ParseIP(c.srcIP).To4(), net.ParseIP(c.dstIP).To4())
	p.handleDNS(netFlow, &layers.UDP{SrcPort: layers.UDPPort(c.srcPort), DstPort: layers.UDPPort(c.dstPort)}, &dns, raw, time.Now())
}

func TestDNSUDPTruncatedReplyDoesNotConsumeTCPQuery(t *testing.T) {
	s := newSink("", "", "n", discardLogger())
	p := newPipeline(s, "n", "", discardLogger())
	cli := connID{srcIP: "10.0.0.1", dstIP: "10.0.0.2", srcPort: 40200, dstPort: 53}
	srv := connID{srcIP: cli.dstIP, dstIP: cli.srcIP, srcPort: cli.dstPort, dstPort: cli.srcPort}
	questions := dnsTestQuestion("service.local", layers.DNSTypeA)
	query := &layers.DNS{ID: 8, Questions: questions}
	feedDNSUDP(t, p, cli, query)
	// The captures can overlap: the TCP request is decoded before the UDP
	// truncated reply, even though the client saw the UDP packet first.
	p.consumeStreamID(cli, bytes.NewReader(dnsTCPFrame(dnsWire(t, query))))
	feedDNSUDP(t, p, srv, &layers.DNS{ID: 8, QR: true, TC: true, Questions: questions})
	p.consumeStreamID(srv, bytes.NewReader(dnsTCPFrame(dnsWire(t, &layers.DNS{
		ID: 8, QR: true, Questions: questions, Answers: dnsTestAnswer("service.local", net.IPv4(192, 0, 2, 1)),
	}))))
	got := drain(s)
	if len(got) != 2 || got[0].Request.Question != "service.local" || got[0].Response.Answer != "" ||
		got[1].Request.Question != "service.local" || got[1].Response.Answer != "192.0.2.1" {
		t.Fatalf("got %+v, want the truncated UDP reply and independent TCP answer", got)
	}
	udp, tcp := got[0].Response.DNS, got[1].Response.DNS
	if udp == nil || udp.Transport != "udp" || !udp.Truncated || udp.Outcome != "other" || got[0].Status != "warning" ||
		tcp == nil || tcp.Transport != "tcp" || tcp.Truncated || tcp.Outcome != "answer" || got[1].Status != "success" {
		t.Errorf("UDP = %+v, TCP = %+v; want a truncated UDP reply and a complete TCP answer", udp, tcp)
	}
}

func dnsTestQuestion(name string, typ layers.DNSType) []layers.DNSQuestion {
	return []layers.DNSQuestion{{Name: []byte(name), Type: typ, Class: layers.DNSClassIN}}
}

func dnsTestAnswer(name string, ip net.IP) []layers.DNSResourceRecord {
	return []layers.DNSResourceRecord{{Name: []byte(name), Type: layers.DNSTypeA, Class: layers.DNSClassIN, TTL: 30, IP: ip}}
}

func TestDNSEchoedQuestionMustMatch(t *testing.T) {
	s := newSink("", "", "n", discardLogger())
	p := newPipeline(s, "n", "", discardLogger())
	cli := connID{srcIP: "10.0.0.1", dstIP: "10.0.0.2", srcPort: 40200, dstPort: 53}
	srv := connID{srcIP: cli.dstIP, dstIP: cli.srcIP, srcPort: cli.dstPort, dstPort: cli.srcPort}
	feedDNSUDP(t, p, cli, &layers.DNS{ID: 9, Questions: dnsTestQuestion("service.local", layers.DNSTypeA)})
	feedDNSUDP(t, p, srv, &layers.DNS{ID: 9, QR: true, Questions: dnsTestQuestion("service.local", layers.DNSTypeAAAA)})
	feedDNSUDP(t, p, srv, &layers.DNS{ID: 9, QR: true, Questions: dnsTestQuestion("SERVICE.LOCAL", layers.DNSTypeA),
		Answers: dnsTestAnswer("service.local", net.IPv4(192, 0, 2, 1))})
	got := drain(s)
	if len(got) != 2 || got[0].Pairing != "unpaired-response" || got[0].Request.Question != "" || got[1].Request.Question != "service.local" ||
		got[1].Response.Answer != "192.0.2.1" {
		t.Fatalf("got %+v, want mismatched reply alone followed by correct pair", got)
	}
}

// Count-based eviction drops a pending query without the strict window a byte
// budget refusal sets, so a late questionless reply for the evicted query could
// otherwise pair with a new query reusing its transaction id (#192).
func TestDNSEvictedQueryLateReplyStaysUnpaired(t *testing.T) {
	s := newSink("", "", "n", discardLogger())
	p := newPipeline(s, "n", "", discardLogger())
	cli := connID{srcIP: "10.0.0.1", dstIP: "10.0.0.2", srcPort: 40200, dstPort: 53}
	srv := connID{srcIP: cli.dstIP, dstIP: cli.srcIP, srcPort: cli.dstPort, dstPort: cli.srcPort}

	// Force count eviction on its own: the byte budget stays at its default, so
	// only the count cap can evict. With the pending map empty, the a.example
	// lookup is evicted the moment it is stored.
	p.maxPending = 0
	feedDNSUDP(t, p, cli, &layers.DNS{ID: 7, Questions: dnsTestQuestion("a.example", layers.DNSTypeA)})
	got := drain(s)
	if len(got) != 1 || got[0].Request.Question != "a.example" || got[0].Pairing != "unpaired-request" ||
		got[0].PairingReason != "pending query evicted; no reply observed" {
		t.Fatalf("evicted query = %+v, want the a.example lookup reported as evicted", got)
	}

	// b.example reuses the endpoints, transport and transaction id, and stays
	// pending: only a reply echoing its question may complete it.
	p.maxPending = 1
	feedDNSUDP(t, p, cli, &layers.DNS{ID: 7, Questions: dnsTestQuestion("b.example", layers.DNSTypeA)})

	// The delayed a.example reply arrives questionless. It is ambiguous, so it
	// must stay unpaired instead of consuming b.example.
	feedDNSUDP(t, p, srv, &layers.DNS{ID: 7, QR: true, ResponseCode: layers.DNSResponseCodeServFail})
	got = drain(s)
	if len(got) != 1 || got[0].Pairing != "unpaired-response" ||
		got[0].PairingReason != "ambiguous transaction ID without echoed question" || got[0].Request.Question != "" {
		t.Fatalf("questionless reply = %+v, want it unpaired without consuming b.example", got)
	}

	// The echoed b.example reply still completes the correct request, and the
	// pending state is fully released.
	feedDNSUDP(t, p, srv, &layers.DNS{ID: 7, QR: true, Questions: dnsTestQuestion("b.example", layers.DNSTypeA),
		Answers: dnsTestAnswer("b.example", net.IPv4(192, 0, 2, 2))})
	got = drain(s)
	if len(got) != 1 || got[0].Pairing != "" || got[0].Request.Question != "b.example" ||
		got[0].Response.Answer != "192.0.2.2" {
		t.Fatalf("echoed reply = %+v, want it paired with b.example", got)
	}
	if n := pendingBytesNow(p); n != 0 {
		t.Errorf("pendingBytes = %d after pairing, want 0", n)
	}
}

func TestDNSUnansweredQueryIsAnObservation(t *testing.T) {
	s := newSink("", "", "n", discardLogger())
	p := newPipeline(s, "n", "", discardLogger())
	cli := connID{srcIP: "10.0.0.1", dstIP: "10.0.0.2", srcPort: 40200, dstPort: 53}
	feedDNSUDP(t, p, cli, &layers.DNS{ID: 10, Questions: dnsTestQuestion("missing.local", layers.DNSTypeA)})
	p.mu.Lock()
	for _, pending := range p.dns {
		pending.ts = time.Now().Add(-time.Minute)
	}
	p.mu.Unlock()
	p.gc()
	p.gc()
	got := drain(s)
	if len(got) != 1 {
		t.Fatalf("got %d entries, want one query for which no reply was observed", len(got))
	}
	if e := got[0]; e.Request.Question != "missing.local" || e.Response.DNS != nil || e.Status != "warning" ||
		e.PairingReason != "no reply observed" || e.Request.DNS == nil || e.Request.DNS.Outcome != "no-reply" ||
		e.Request.DNS.Transport != "udp" {
		t.Errorf("entry = %+v, want the query alone, with an observation rather than a timeout", e)
	}
}

func TestDNSNoErrorWithoutRequestedTypeIsNotSuccess(t *testing.T) {
	s := newSink("", "", "n", discardLogger())
	p := newPipeline(s, "n", "", discardLogger())
	cli := connID{srcIP: "10.0.0.1", dstIP: "10.0.0.2", srcPort: 40200, dstPort: 53}
	srv := connID{srcIP: cli.dstIP, dstIP: cli.srcIP, srcPort: cli.dstPort, dstPort: cli.srcPort}
	questions := dnsTestQuestion("service.local", layers.DNSTypeAAAA)
	feedDNSUDP(t, p, cli, &layers.DNS{ID: 11, Questions: questions})
	feedDNSUDP(t, p, srv, &layers.DNS{ID: 11, QR: true, Questions: questions,
		Answers: dnsTestAnswer("service.local", net.IPv4(192, 0, 2, 1))})
	got := drain(s)
	if len(got) != 1 || got[0].Status != "warning" || got[0].Response.DNS == nil || got[0].Response.DNS.Outcome != "nodata" {
		t.Fatalf("NOERROR with A but no requested AAAA yielded %+v; want a no-data warning", got)
	}
}

func TestDNSReplyOutcomes(t *testing.T) {
	for _, tt := range []struct {
		code            layers.DNSResponseCode
		outcome, status string
	}{
		{layers.DNSResponseCodeNXDomain, "nxdomain", "error"},
		{layers.DNSResponseCodeServFail, "servfail", "error"},
		{layers.DNSResponseCodeRefused, "refused", "error"},
		{layers.DNSResponseCodeNoErr, "nodata", "warning"},
	} {
		t.Run(tt.outcome, func(t *testing.T) {
			s := newSink("", "", "n", discardLogger())
			p := newPipeline(s, "n", "", discardLogger())
			cli := connID{srcIP: "10.0.0.1", dstIP: "10.0.0.2", srcPort: 40200, dstPort: 53}
			srv := connID{srcIP: cli.dstIP, dstIP: cli.srcIP, srcPort: cli.dstPort, dstPort: cli.srcPort}
			feedDNSUDP(t, p, cli, &layers.DNS{ID: 12, Questions: dnsTestQuestion("service.local", layers.DNSTypeA)})
			feedDNSUDP(t, p, srv, &layers.DNS{ID: 12, QR: true, ResponseCode: tt.code}) // echo is optional
			got := drain(s)
			if len(got) != 1 || got[0].Pairing != "" || got[0].Status != tt.status ||
				got[0].Response.DNS == nil || got[0].Response.DNS.Outcome != tt.outcome {
				t.Fatalf("want paired DNS outcome %q with status %q; got %+v", tt.outcome, tt.status, got)
			}
		})
	}
}

func TestDNSSameIDDistinctResolvers(t *testing.T) {
	s := newSink("", "", "n", discardLogger())
	p := newPipeline(s, "n", "", discardLogger())
	for i, resolver := range []string{"10.0.0.2", "10.0.0.3"} {
		name := []string{"first.local", "second.local"}[i]
		feedDNSUDP(t, p, connID{srcIP: "10.0.0.1", dstIP: resolver, srcPort: 40200, dstPort: 53},
			&layers.DNS{ID: 7, Questions: dnsTestQuestion(name, layers.DNSTypeA)})
	}
	for i, resolver := range []string{"10.0.0.2", "10.0.0.3"} {
		name := []string{"first.local", "second.local"}[i]
		feedDNSUDP(t, p, connID{srcIP: resolver, dstIP: "10.0.0.1", srcPort: 53, dstPort: 40200},
			&layers.DNS{ID: 7, QR: true, Questions: dnsTestQuestion(name, layers.DNSTypeA),
				Answers: dnsTestAnswer(name, net.IPv4(192, 0, 2, byte(i+1)))})
	}
	got := drain(s)
	if len(got) != 2 {
		t.Errorf("got %d entries, want independent matches from both resolvers", len(got))
	}
	want := map[string]string{"first.local": "192.0.2.1", "second.local": "192.0.2.2"}
	for _, e := range got {
		if e.Response.Answer != want[e.Request.Question] {
			t.Errorf("%s to %s got %s, want %s", e.Request.Question, e.Destination.IP, e.Response.Answer, want[e.Request.Question])
		}
	}
}

func TestDNSAgeExpiryProtectsReusedKey(t *testing.T) {
	s := newSink("", "", "n", discardLogger())
	p := newPipeline(s, "n", "", discardLogger())
	cli := connID{srcIP: "10.0.0.1", dstIP: "10.0.0.2", srcPort: 40200, dstPort: 53}
	srv := connID{srcIP: cli.dstIP, dstIP: cli.srcIP, srcPort: cli.dstPort, dstPort: cli.srcPort}
	feedDNSUDP(t, p, cli, &layers.DNS{ID: 7, Questions: dnsTestQuestion("a.example", layers.DNSTypeA)})
	p.mu.Lock()
	for _, d := range p.dns {
		d.ts = time.Now().Add(-time.Minute)
	}
	p.mu.Unlock()
	p.gc()
	p.gc()
	if got := drain(s); len(got) != 1 || got[0].Request.Question != "a.example" || got[0].PairingReason != "no reply observed" {
		t.Fatalf("expired query = %+v", got)
	}
	if n := pendingBytesNow(p); n != 0 {
		t.Fatalf("pending bytes after expiry = %d", n)
	}
	feedDNSUDP(t, p, cli, &layers.DNS{ID: 7, Questions: dnsTestQuestion("b.example", layers.DNSTypeA)})
	feedDNSUDP(t, p, srv, &layers.DNS{ID: 7, QR: true})
	if got := drain(s); len(got) != 1 || got[0].PairingReason != "ambiguous transaction ID without echoed question" {
		t.Fatalf("late reply = %+v", got)
	}
	// An unrelated key still accepts a questionless reply.
	feedDNSUDP(t, p, cli, &layers.DNS{ID: 8, Questions: dnsTestQuestion("other.example", layers.DNSTypeA)})
	feedDNSUDP(t, p, srv, &layers.DNS{ID: 8, QR: true})
	if got := drain(s); len(got) != 1 || got[0].Pairing != "" || got[0].Request.Question != "other.example" {
		t.Fatalf("unrelated reply = %+v", got)
	}
	feedDNSUDP(t, p, srv, &layers.DNS{ID: 7, QR: true, Questions: dnsTestQuestion("b.example", layers.DNSTypeA)})
	if got := drain(s); len(got) != 1 || got[0].Pairing != "" || got[0].Request.Question != "b.example" {
		t.Fatalf("matching reply = %+v", got)
	}
	if n := pendingBytesNow(p); n != 0 {
		t.Errorf("pending bytes after pairing = %d", n)
	}
	p.mu.Lock()
	for key := range p.dnsExpired {
		p.dnsExpired[key] = time.Now().Add(-time.Second)
	}
	p.mu.Unlock()
	p.gc()
	feedDNSUDP(t, p, cli, &layers.DNS{ID: 7, Questions: dnsTestQuestion("c.example", layers.DNSTypeA)})
	feedDNSUDP(t, p, srv, &layers.DNS{ID: 7, QR: true})
	if got := drain(s); len(got) != 1 || got[0].Pairing != "" || got[0].Request.Question != "c.example" {
		t.Fatalf("reply after marker expiry = %+v", got)
	}
}

func TestDNSAgeExpiryMarkerCapacity(t *testing.T) {
	s := newSink("", "", "n", discardLogger())
	p := newPipeline(s, "n", "", discardLogger())
	p.maxPending = 1
	cli := connID{srcIP: "10.0.0.1", dstIP: "10.0.0.2", srcPort: 40200, dstPort: 53}
	for id := uint16(1); id <= 2; id++ {
		feedDNSUDP(t, p, cli, &layers.DNS{ID: id, Questions: dnsTestQuestion("a.example", layers.DNSTypeA)})
		p.mu.Lock()
		for _, d := range p.dns {
			d.ts = time.Now().Add(-time.Minute)
		}
		p.mu.Unlock()
		p.gc()
	}
	if len(p.dnsExpired) != 1 || !time.Now().Before(p.dnsStrictUntil) {
		t.Fatalf("markers = %d, strict until = %v; want bounded markers and fallback", len(p.dnsExpired), p.dnsStrictUntil)
	}
	if n := pendingBytesNow(p); n != 0 {
		t.Errorf("pending bytes after expiries = %d", n)
	}
}

func TestDNSReuseExpiryBeforeDeduplication(t *testing.T) {
	for _, transport := range []string{"udp", "tcp"} {
		for _, replay := range []bool{false, true} {
			for _, sweep := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/replay=%t/sweep=%t", transport, replay, sweep), func(t *testing.T) {
					s := newSink("", "", "n", discardLogger())
					p := newPipeline(s, "n", "", discardLogger())
					if replay {
						p.captureOpts.PcapFile = "replay.pcap"
					}
					client := api.Endpoint{IP: "10.0.0.1", Port: 40000}
					server := api.Endpoint{IP: "10.0.0.2", Port: 53}
					start := time.Now().Add(-33 * time.Second)
					query := &layers.DNS{ID: 7, Questions: dnsTestQuestion("a.example", layers.DNSTypeA)}
					p.dnsQuery(client, server, transport, query, nil, start)
					// Exactly 30 seconds remains a retransmission under sweep semantics.
					p.dnsQuery(client, server, transport, query, nil, start.Add(unansweredTimeout))
					if got := drain(s); len(got) != 0 {
						t.Fatalf("boundary emitted %+v", got)
					}
					if sweep {
						p.gcCorrelations(start.Add(32*time.Second), false)
					}
					second := start.Add(32 * time.Second)
					p.dnsQuery(client, server, transport, query, nil, second)
					if got := drain(s); len(got) != 1 || got[0].PairingReason != "no reply observed" {
						t.Fatalf("expiry = %+v", got)
					}
					p.dnsResponse(client, server, transport, &layers.DNS{ID: 7, QR: true}, nil, second.Add(50*time.Millisecond))
					if got := drain(s); len(got) != 1 || got[0].PairingReason != "ambiguous transaction ID without echoed question" {
						t.Fatalf("ambiguous = %+v", got)
					}
					p.dnsResponse(client, server, transport, &layers.DNS{ID: 7, QR: true, Questions: query.Questions}, nil, second.Add(100*time.Millisecond))
					if got := drain(s); len(got) != 1 || !got[0].HasLatency() || got[0].ElapsedMs != 100 {
						t.Fatalf("reply = %+v", got)
					}
					if n := pendingBytesNow(p); n != 0 {
						t.Fatalf("pending bytes = %d", n)
					}
				})
			}
		}
	}
}

func TestDNSReuseUntimestampedFallbackExpiry(t *testing.T) {
	for _, replay := range []bool{false, true} {
		t.Run(fmt.Sprintf("replay=%t", replay), func(t *testing.T) {
			s := newSink("", "", "n", discardLogger())
			p := newPipeline(s, "n", "", discardLogger())
			if replay {
				p.captureOpts.PcapFile = "replay.pcap"
			}
			client := api.Endpoint{IP: "10.0.0.1", Port: 40000}
			server := api.Endpoint{IP: "10.0.0.2", Port: 53}
			query := &layers.DNS{ID: 7, Questions: dnsTestQuestion("a.example", layers.DNSTypeA)}
			p.dnsQuery(client, server, "udp", query, nil, time.Time{})
			p.mu.Lock()
			p.dns[dnsKey(client, server, "udp", 7)].fallbackAge = time.Now().Add(-unansweredTimeout - time.Second)
			p.mu.Unlock()
			p.dnsQuery(client, server, "udp", query, nil, time.Time{})
			if got := drain(s); len(got) != 1 || got[0].PairingReason != "no reply observed" {
				t.Fatalf("expiry = %+v", got)
			}
			p.dnsResponse(client, server, "udp", &layers.DNS{ID: 7, QR: true, Questions: query.Questions}, nil, time.Time{})
			if got := drain(s); len(got) != 1 || got[0].Pairing != "" {
				t.Fatalf("reply = %+v", got)
			}
			if n := pendingBytesNow(p); n != 0 {
				t.Fatalf("pending bytes = %d", n)
			}
		})
	}
}

func TestDNSResponseExpiryMatchesSweep(t *testing.T) {
	for _, transport := range []string{"udp", "tcp"} {
		for _, replay := range []bool{false, true} {
			for _, sweep := range []bool{false, true} {
				for _, delta := range []time.Duration{unansweredTimeout - time.Second, unansweredTimeout, unansweredTimeout + time.Second} {
					t.Run(fmt.Sprintf("%s/replay=%t/sweep=%t/delta=%s", transport, replay, sweep, delta), func(t *testing.T) {
						s := newSink("", "", "n", discardLogger())
						p := newPipeline(s, "n", "", discardLogger())
						if replay {
							p.captureOpts.PcapFile = "replay.pcap"
						}
						client := api.Endpoint{IP: "10.0.0.1", Port: 40000}
						server := api.Endpoint{IP: "10.0.0.2", Port: 53}
						start := time.Now().Add(-time.Minute)
						query := &layers.DNS{ID: 7, Questions: dnsTestQuestion("a.example", layers.DNSTypeA)}
						p.dnsQuery(client, server, transport, query, nil, start)
						if sweep {
							p.gcCorrelations(start.Add(delta), false)
						}
						p.dnsResponse(client, server, transport, &layers.DNS{ID: 7, QR: true, Questions: query.Questions}, nil, start.Add(delta))
						got := drain(s)
						if delta <= unansweredTimeout {
							if len(got) != 1 || got[0].Pairing != "" || !got[0].HasLatency() {
								t.Fatalf("paired response = %+v", got)
							}
						} else {
							if len(got) != 2 || got[0].PairingReason != "no reply observed" || got[1].Pairing != api.PairingUnpairedResponse {
								t.Fatalf("expired response = %+v", got)
							}
							p.dnsQuery(client, server, transport, query, nil, start.Add(delta))
							p.dnsResponse(client, server, transport, &layers.DNS{ID: 7, QR: true}, nil, start.Add(delta))
							if entries := drain(s); len(entries) != 1 || entries[0].PairingReason != "ambiguous transaction ID without echoed question" {
								t.Fatalf("reused key = %+v", entries)
							}
							p.dnsResponse(client, server, transport, &layers.DNS{ID: 7, QR: true, Questions: query.Questions}, nil, start.Add(delta))
							drain(s)
						}
						if n := pendingBytesNow(p); n != 0 {
							t.Fatalf("pending bytes = %d", n)
						}
					})
				}
			}
		}
	}
}

func TestDNSUntimedResponseExpiry(t *testing.T) {
	for _, replay := range []bool{false, true} {
		for _, sweep := range []bool{false, true} {
			t.Run(fmt.Sprintf("replay=%t/sweep=%t", replay, sweep), func(t *testing.T) {
				s := newSink("", "", "n", discardLogger())
				p := newPipeline(s, "n", "", discardLogger())
				if replay {
					p.captureOpts.PcapFile = "replay.pcap"
				}
				client := api.Endpoint{IP: "10.0.0.1", Port: 40000}
				server := api.Endpoint{IP: "10.0.0.2", Port: 53}
				query := &layers.DNS{ID: 7, Questions: dnsTestQuestion("a.example", layers.DNSTypeA)}
				p.dnsQuery(client, server, "udp", query, nil, time.Time{})
				p.mu.Lock()
				p.dns[dnsKey(client, server, "udp", 7)].fallbackAge = time.Now().Add(-unansweredTimeout - time.Second)
				p.mu.Unlock()
				if sweep {
					p.gcCorrelations(time.Now(), false)
				}
				p.dnsResponse(client, server, "udp", &layers.DNS{ID: 7, QR: true, Questions: query.Questions}, nil, time.Time{})
				if got := drain(s); len(got) != 2 || got[0].PairingReason != "no reply observed" || got[1].Pairing != api.PairingUnpairedResponse {
					t.Fatalf("untimed response = %+v", got)
				}
				if n := pendingBytesNow(p); n != 0 {
					t.Fatalf("pending bytes = %d", n)
				}
			})
		}
	}
}
