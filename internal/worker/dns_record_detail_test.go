package worker

import (
	"encoding/hex"
	"encoding/json"
	"net"
	"testing"

	"github.com/pablocolson/k8shark/pkg/api"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// A wire response with MX, SRV, A, CNAME, SOA and EDNS records, including root targets.
func TestDNSRecordWireDetailsWithoutRaw(t *testing.T) {
	wire, err := hex.DecodeString("000781830000000600020001076578616d706c65047465737400000f0001000000000003000000076578616d706c65047465737400000f00010000003c0015000a046d61696c076578616d706c65047465737400076578616d706c65047465737400002100010000000a000700000000000000076578616d706c65047465737400002100010000000a00180001000201bb03737663076578616d706c65047465737400076578616d706c650474657374000001000100000000000401020304076578616d706c65047465737400000500010000001e001405616c696173076578616d706c65047465737400076578616d706c65047465737400000600010000001e003e026e73076578616d706c650474657374000a686f73746d6173746572076578616d706c650474657374000000000000000000ffffffff00000e100000001e076578616d706c65047465737400000600010000001e003e026e73076578616d706c650474657374000a686f73746d6173746572076578616d706c65047465737400ffffffff00000000ffffffff00000e100000001e00002904d0000080000000")
	if err != nil {
		t.Fatal(err)
	}
	s := newSink("", "", "n", discardLogger())
	p := newPipeline(s, "n", "1.2.3.4", discardLogger())
	p.rawCap = -1
	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.IPv4(10, 0, 0, 2), DstIP: net.IPv4(10, 0, 0, 1)}
	udp := &layers.UDP{SrcPort: 53, DstPort: 50000}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ip, udp, gopacket.Payload(wire)); err != nil {
		t.Fatal(err)
	}
	p.route(nil, gopacket.NewPacket(buf.Bytes(), layers.LayerTypeIPv4, gopacket.Default))
	entries := drain(s)
	if len(entries) != 1 {
		t.Fatalf("got %d entries", len(entries))
	}
	if entries[0].Response.Raw != nil {
		t.Fatal("raw capture was not disabled")
	}
	data, err := json.Marshal(entries[0].Response.DNS)
	if err != nil {
		t.Fatal(err)
	}
	var result struct {
		Answers    []map[string]interface{} `json:"answers"`
		Authority  []map[string]interface{} `json:"authority"`
		Additional []map[string]interface{} `json:"additional"`
	}
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatal(err)
	}
	want := []string{"0 .", "10 mail.example.test", "0 0 0 .", "1 2 443 svc.example.test", "1.2.3.4", "alias.example.test"}
	if len(result.Answers) != len(want) || len(result.Authority) != 2 || len(result.Additional) != 1 {
		t.Fatalf("records: %s", data)
	}
	for i, value := range want {
		if result.Answers[i]["data"] != value {
			t.Errorf("answer %d: %v, want %q", i, result.Answers[i]["data"], value)
		}
	}
	for i, value := range []string{"ns.example.test hostmaster.example.test 0 0 4294967295 3600 30", "ns.example.test hostmaster.example.test 4294967295 0 4294967295 3600 30"} {
		if result.Authority[i]["data"] != value {
			t.Errorf("authority %d: %v, want %q", i, result.Authority[i]["data"], value)
		}
	}
	if result.Answers[0]["ttl"] != float64(0) || result.Answers[1]["ttl"] != float64(60) {
		t.Errorf("TTLs: %s", data)
	}
	if _, ok := result.Additional[0]["ttl"]; ok {
		t.Errorf("OPT has cache TTL: %s", data)
	}
}

func TestDNSRecordTTLPresenceJSON(t *testing.T) {
	for _, tc := range []struct {
		record api.DNSRecord
		want   string
	}{
		{api.DNSRecord{Name: "legacy", Type: "A"}, `{"name":"legacy","type":"A","data":""}`},
		{api.DNSRecord{Name: "zero", Type: "A", TTL: 0, TTLPresent: true}, `{"name":"zero","type":"A","ttl":0,"data":""}`},
		{api.DNSRecord{Name: "positive", Type: "A", TTL: 60, TTLPresent: true}, `{"name":"positive","type":"A","ttl":60,"data":""}`},
	} {
		data, err := json.Marshal(tc.record)
		if err != nil {
			t.Fatal(err)
		}
		if string(data) != tc.want {
			t.Errorf("got %s, want %s", data, tc.want)
		}
		var decoded api.DNSRecord
		if err := json.Unmarshal(data, &decoded); err != nil {
			t.Fatal(err)
		}
		if decoded.TTLPresent != tc.record.TTLPresent || decoded.TTL != tc.record.TTL {
			t.Errorf("TTL presence lost: %s", data)
		}
	}
}

func TestDNSTXTWireBoundariesWithoutRaw(t *testing.T) {
	// DNS response with six TXT RRs. Each RDATA contains length-prefixed strings.
	wire := []byte{0, 7, 0x81, 0x80, 0, 0, 0, 6, 0, 0, 0, 0}
	for _, rdata := range [][]byte{
		{2, 'a', 'b', 2, 'c', 'd'},
		{5, 'a', 'b', ' ', 'c', 'd'},
		{0},
		{1, 'a', 0, 1, 'b'},
		{3, '"', '\\', 'x'},
		{3, 0, 0xff, 'a'},
	} {
		wire = append(wire, 0, 0, 16, 0, 1, 0, 0, 0, 1, 0, byte(len(rdata)))
		wire = append(wire, rdata...)
	}
	s := newSink("", "", "n", discardLogger())
	p := newPipeline(s, "n", "1.2.3.4", discardLogger())
	p.rawCap = -1
	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.IPv4(10, 0, 0, 2), DstIP: net.IPv4(10, 0, 0, 1)}
	udp := &layers.UDP{SrcPort: 53, DstPort: 50000}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ip, udp, gopacket.Payload(wire)); err != nil {
		t.Fatal(err)
	}
	p.route(nil, gopacket.NewPacket(buf.Bytes(), layers.LayerTypeIPv4, gopacket.Default))
	entries := drain(s)
	if len(entries) != 1 {
		t.Fatalf("got %d entries", len(entries))
	}
	if entries[0].Response.Raw != nil {
		t.Fatal("raw capture was not disabled")
	}
	data, err := json.Marshal(entries[0].Response.DNS)
	if err != nil {
		t.Fatal(err)
	}
	var result struct {
		Answers []struct {
			Data string `json:"data"`
		} `json:"answers"`
	}
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatal(err)
	}
	want := []string{`"ab" "cd"`, `ab cd`, `""`, `"a" "" "b"`, `"\"\\x"`, `"\x00\xffa"`}
	if len(result.Answers) != len(want) {
		t.Fatalf("answers: %s", data)
	}
	for i, value := range want {
		if result.Answers[i].Data != value {
			t.Errorf("answer %d: %q, want %q", i, result.Answers[i].Data, value)
		}
	}
}
