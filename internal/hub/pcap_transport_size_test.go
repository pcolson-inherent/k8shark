package hub

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/pablocolson/k8shark/pkg/api"
)

func roundTripPcapFrames(t *testing.T, entries ...*api.Entry) [][]byte {
	t.Helper()
	s := New(slog.Default(), Options{})
	for _, entry := range entries {
		s.store.add(entry)
	}
	rec := httptest.NewRecorder()
	s.handlePcap(rec, httptest.NewRequest(http.MethodGet, "/api/pcap", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	return readPcapPackets(t, rec.Body.Bytes())
}

func TestPcapDNSTransports(t *testing.T) {
	makePayload := func(transport string, flags byte) api.Payload {
		return api.Payload{
			DNS: &api.DNSDetail{Transport: transport},
			Raw: &api.RawView{Data: []byte{0x12, 0x34, flags, 0, 0, 0, 0, 0, 0, 0, 0, 0}, Bytes: 12},
		}
	}
	udp := pcapDNSEntry("udp", time.Now())
	udp.Request, udp.Response = makePayload("udp", 0), makePayload("udp", 0x82)
	tcp := pcapDNSEntry("retry", udp.Timestamp.Add(time.Second))
	tcp.Request, tcp.Response = makePayload("tcp", 0), makePayload("tcp", 0x80)
	tcp.L4 = &api.L4Info{SeqStart: 100}
	standalone := pcapDNSEntry("standalone", tcp.Timestamp.Add(time.Second))
	standalone.Request, standalone.Response = api.Payload{}, makePayload("tcp", 0x80)
	partial := pcapDNSEntry("partial", standalone.Timestamp.Add(time.Second))
	partial.Request, partial.Response = makePayload("tcp", 0), api.Payload{}
	partial.Request.Raw.Data = partial.Request.Raw.Data[:8]
	partial.Request.Raw.Truncated = true

	frames := roundTripPcapFrames(t, udp, tcp, standalone, partial)
	if len(frames) != 6 {
		t.Fatalf("got %d frames, want 6", len(frames))
	}
	wantPayloads := []*api.RawView{udp.Request.Raw, udp.Response.Raw, tcp.Request.Raw,
		tcp.Response.Raw, standalone.Response.Raw, partial.Request.Raw}
	for i, frame := range frames {
		packet := gopacket.NewPacket(frame, layers.LayerTypeEthernet, gopacket.Default)
		var payload []byte
		if i < 2 {
			layer, ok := packet.Layer(layers.LayerTypeUDP).(*layers.UDP)
			if !ok {
				t.Fatalf("frame %d has no UDP layer", i)
			}
			payload = layer.Payload
		} else {
			layer, ok := packet.Layer(layers.LayerTypeTCP).(*layers.TCP)
			if !ok {
				t.Fatalf("frame %d has no TCP layer", i)
			}
			payload = layer.Payload
			if i == 3 && layer.Ack != 114 {
				t.Fatalf("TCP retry ACK = %d, want 114", layer.Ack)
			}
			if i < 5 {
				if len(payload) < 2 || binary.BigEndian.Uint16(payload) != 12 {
					t.Fatalf("frame %d has invalid DNS length: %x", i, payload)
				}
				payload = payload[2:]
			}
		}
		if !bytes.Equal(payload, wantPayloads[i].Data) {
			t.Fatalf("frame %d payload = %x, want %x", i, payload, wantPayloads[i].Data)
		}
	}
}

func TestPcapFrameSizeLimits(t *testing.T) {
	for _, protocol := range []api.Protocol{api.ProtocolTCP, api.ProtocolUDP} {
		headerLen := 54
		if protocol == api.ProtocolUDP {
			headerLen = 42
		}
		maxPayload := 65535 - headerLen
		for _, size := range []int{maxPayload, 65536} {
			t.Run(fmt.Sprintf("%s/%d", protocol, size), func(t *testing.T) {
				entry := pcapHTTPEntry("large", "test", time.Now())
				entry.Protocol = protocol
				entry.DirectionalRaw = true
				request := []byte(strings.Repeat("x", size))
				entry.Request = api.Payload{Raw: &api.RawView{Data: request, Bytes: len(request)}}
				entry.Response = api.Payload{Raw: &api.RawView{Data: []byte("next"), Bytes: 4}}
				entry.L4 = &api.L4Info{SeqStart: 100}
				frames := roundTripPcapFrames(t, entry)
				if len(frames) != 2 {
					t.Fatalf("got %d frames, want 2", len(frames))
				}
				first, second := frames[0], frames[1]
				if len(first) != 65535 || binary.BigEndian.Uint16(first[16:]) != 65521 {
					t.Fatalf("frame size = %d, IPv4 size = %d", len(first), binary.BigEndian.Uint16(first[16:]))
				}
				if !bytes.Equal(first[headerLen:], request[:maxPayload]) ||
					string(second[headerLen:headerLen+4]) != "next" {
					t.Fatal("unexpected request or response payload")
				}
				if !bytes.Equal(second[26:30], []byte{10, 0, 0, 2}) || !bytes.Equal(second[30:34], []byte{10, 0, 0, 1}) {
					t.Fatal("unexpected response direction")
				}
				if protocol == api.ProtocolUDP {
					if got := binary.BigEndian.Uint16(first[38:]); got != 65501 {
						t.Fatalf("UDP length = %d, want 65501", got)
					}
				} else if got := binary.BigEndian.Uint32(second[42:]); got != uint32(100+maxPayload) {
					t.Fatalf("response ACK = %d, want %d", got, 100+maxPayload)
				}
			})
		}
	}
}
