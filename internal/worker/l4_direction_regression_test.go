package worker

import (
	"strings"
	"testing"
	"time"

	"github.com/google/gopacket/layers"
)

func TestGenericFlowDirectionalRaw(t *testing.T) {
	for _, udp := range []bool{false, true} {
		for _, capBytes := range []int{100, 8, -1} {
			s := newSink("", "", "n", discardLogger())
			p := newPipeline(s, "n", "", discardLogger())
			p.rawCap = capBytes
			n, tr, rn, rt := flows(42000, 8080)
			if udp {
				n, tr, rn, rt = udpFlows(42000, 8080)
			}
			now := time.Now()
			if udp {
				p.trackUDP(n, tr, 40, now, nil)
				p.trackUDP(rn, rt, 40, now, []byte("server"))
				p.trackUDP(n, tr, 40, now, []byte("client"))
			} else {
				p.trackTCP(n, tr, &layers.TCP{SYN: true}, 40, now, l4meta{})
				p.trackTCP(rn, rt, &layers.TCP{BaseLayer: layers.BaseLayer{Payload: []byte("server")}}, 40, now.Add(time.Second), l4meta{})
				p.trackTCP(n, tr, &layers.TCP{BaseLayer: layers.BaseLayer{Payload: []byte("client")}}, 40, now.Add(2*time.Second), l4meta{})
			}
			p.finalizeFlows()
			entries := drain(s)
			if len(entries) != 1 || !entries[0].DirectionalRaw {
				t.Fatalf("entry: %+v", entries)
			}
			req, resp := entries[0].Request.Raw, entries[0].Response.Raw
			if capBytes < 0 {
				if req != nil || resp != nil {
					t.Fatal("raw capture disabled")
				}
				continue
			}
			wantClient := "client"
			if capBytes == 8 {
				wantClient = "cl"
			}
			if req == nil || resp == nil || string(req.Data) != wantClient || string(resp.Data) != "server" || req.Bytes != 6 || req.Truncated != (capBytes == 8) {
				t.Fatalf("request=%+v response=%+v", req, resp)
			}
		}
	}
}

func TestGenericFlowScrubsBothDirections(t *testing.T) {
	s := newSink("", "", "n", discardLogger())
	p := newPipeline(s, "n", "", discardLogger())
	p.redactHeaders = true
	n, tr, rn, rt := udpFlows(42000, 8080)
	now := time.Now()
	p.trackUDP(n, tr, 40, now, []byte("Authorization: secret\r\n"))
	p.trackUDP(rn, rt, 40, now, []byte("Set-Cookie: private\r\n"))
	p.finalizeFlows()
	entries := drain(s)
	if len(entries) != 1 || entries[0].Request.Raw == nil || entries[0].Response.Raw == nil {
		t.Fatalf("missing samples: %+v", entries)
	}
	if strings.Contains(string(entries[0].Request.Raw.Data), "secret") || strings.Contains(string(entries[0].Response.Raw.Data), "private") {
		t.Fatal("credentials retained in raw samples")
	}
}
