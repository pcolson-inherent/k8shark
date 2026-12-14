package hub

import (
	"bytes"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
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
			var b bytes.Buffer
			w := pcapgo.NewWriter(&b)
			if err := w.WriteFileHeader(pcapSnaplen, layers.LinkTypeEthernet); err != nil {
				t.Fatal(err)
			}
			var id uint16
			if err := writeEntryPackets(w, &tc.entry, &id); err != nil {
				t.Fatal(err)
			}
			frames := readPcapPackets(t, b.Bytes())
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
