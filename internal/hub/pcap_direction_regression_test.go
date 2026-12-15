package hub

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/pablocolson/k8shark/pkg/api"
)

func TestPcapStandaloneDirections(t *testing.T) {
	base := api.Entry{Timestamp: time.Now(), Source: api.Endpoint{IP: "10.0.0.1"}, Destination: api.Endpoint{IP: "10.0.0.2"}, Request: api.Payload{Summary: "request"}, Response: api.Payload{Summary: "annotation"}}
	cases := []struct {
		name      string
		entry     api.Entry
		count     int
		typ, code uint8
	}{}
	for _, tc := range []struct{ typ, code uint8 }{{8, 0}, {0, 0}, {3, 3}} {
		e := base
		e.Protocol = api.ProtocolICMP
		e.ICMPv4 = &api.ICMPv4Info{Type: tc.typ, Code: tc.code, ID: 42, Seq: 7}
		cases = append(cases, struct {
			name      string
			entry     api.Entry
			count     int
			typ, code uint8
		}{"icmp", e, 1, tc.typ, tc.code})
	}
	e := base
	e.Protocol = api.ProtocolICMP
	cases = append(cases, struct {
		name      string
		entry     api.Entry
		count     int
		typ, code uint8
	}{"legacy icmp", e, 0, 0, 0})
	for _, proto := range []api.Protocol{api.ProtocolCilium, api.ProtocolAMQP, api.ProtocolRedis, api.ProtocolMemcached, api.ProtocolHTTP} {
		e := base
		e.Protocol = proto
		e.OneWay = proto == api.ProtocolRedis || proto == api.ProtocolMemcached
		count := 1
		if proto == api.ProtocolCilium {
			count = 0
		}
		if proto == api.ProtocolHTTP {
			count = 2
		}
		cases = append(cases, struct {
			name      string
			entry     api.Entry
			count     int
			typ, code uint8
		}{string(proto), e, count, 0, 0})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := New(slog.Default(), Options{})
			s.store.add(&tc.entry)
			rec := httptest.NewRecorder()
			s.handlePcap(rec, httptest.NewRequest(http.MethodGet, "/api/pcap", nil))
			frames := readPcapPackets(t, rec.Body.Bytes())
			if len(frames) != tc.count {
				t.Fatalf("got %d packets, want %d", len(frames), tc.count)
			}
			if tc.entry.Protocol == api.ProtocolICMP && len(frames) > 0 {
				pkt := gopacket.NewPacket(frames[0], layers.LayerTypeEthernet, gopacket.Default)
				ip := pkt.Layer(layers.LayerTypeIPv4).(*layers.IPv4)
				icmp := pkt.Layer(layers.LayerTypeICMPv4).(*layers.ICMPv4)
				if ip.SrcIP.String() != "10.0.0.1" || icmp.TypeCode.Type() != tc.typ || icmp.TypeCode.Code() != tc.code || icmp.Id != 42 || icmp.Seq != 7 {
					t.Fatalf("unexpected ICMP frame: %v %v", ip, icmp)
				}
			}
		})
	}
}

func TestPcapRedisPushAndNodeName(t *testing.T) {
	base := api.Entry{ID: "node-push-a-1", Node: "node-push-a", Protocol: api.ProtocolRedis, Timestamp: time.Now(), Source: api.Endpoint{IP: "10.0.0.1"}, Destination: api.Endpoint{IP: "10.0.0.2"}, Request: api.Payload{Summary: "GET key"}, Response: api.Payload{Summary: "value"}}
	for _, legacy := range []bool{false, true} {
		s := New(slog.Default(), Options{})
		entry := base
		if legacy {
			entry.ID = "node-push-a-push-2"
			entry.Request = api.Payload{Command: "message channel", Summary: "message channel"}
			entry.Response.Summary = "hello"
		}
		s.store.add(&entry)
		rec := httptest.NewRecorder()
		s.handlePcap(rec, httptest.NewRequest(http.MethodGet, "/api/pcap", nil))
		packets := readPcapPackets(t, rec.Body.Bytes())
		want := 2
		if legacy {
			want = 1
		}
		if len(packets) != want {
			t.Fatalf("legacy=%v: got %d packets, want %d", legacy, len(packets), want)
		}
		if legacy {
			tcp := gopacket.NewPacket(packets[0], layers.LayerTypeEthernet, gopacket.Default).TransportLayer().(*layers.TCP)
			if string(tcp.Payload) != "message channel hello" {
				t.Fatalf("push payload = %q", tcp.Payload)
			}
		}
	}
}
