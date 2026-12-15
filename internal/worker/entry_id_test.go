package worker

import (
	"math/rand"
	"strings"
	"testing"
	"time"

	"github.com/pablocolson/k8shark/pkg/api"
)

func TestEntryIDsAcrossWorkerLifetimes(t *testing.T) {
	const node, nodeIP = "worker-a", "192.0.2.1"
	now := time.Unix(12345, 0)
	seen := map[string]bool{node + "-1": true, node + "-ws-2": true}

	for range 2 {
		log := discardLogger()
		s := newSink("", "", node, log)
		p := newPipeline(s, node, nodeIP, log)
		rNet, rTr, sNet, sTr := flows(40400, 80)
		p.consumeHTTP(rNet, rTr, strings.NewReader("GET / HTTP/1.1\r\nHost: test\r\n\r\n"))
		p.consumeHTTP(sNet, sTr, strings.NewReader("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"))
		p.emitWSFrame(api.Endpoint{}, api.Endpoint{}, wsOpcodeText, []byte("hello"), 5)
		p.emitFlow(&flowState{proto: api.ProtocolTCP, firstSeen: now, lastSeen: now}, "idle")
		p.emitFlow(&flowState{proto: api.ProtocolUDP, firstSeen: now, lastSeen: now}, "idle")
		captured := drain(s)
		if len(captured) != 4 || captured[0].Protocol != api.ProtocolHTTP || captured[1].Protocol != api.ProtocolWS ||
			captured[2].Protocol != api.ProtocolTCP || captured[3].Protocol != api.ProtocolUDP {
			t.Fatalf("want HTTP, WebSocket, TCP and UDP entries, got %+v", captured)
		}

		demo := s.genEntry(rand.New(rand.NewSource(42)), node, nodeIP, 1)
		open := s.demoHTTPStream(node, nodeIP, now)
		final := finishDemoHTTPStream(open, now.Add(5*time.Second))
		if final.ID != open.ID || !final.HTTPStreamFinal {
			t.Fatalf("demo stream completion changed identity: open=%q final=%q", open.ID, final.ID)
		}
		for _, e := range append(captured, demo, open) {
			if e.ID == "" || seen[e.ID] {
				t.Fatalf("empty or duplicate entry ID %q for %s", e.ID, e.Protocol)
			}
			seen[e.ID] = true
			if e.Node != node || e.NodeIP != nodeIP {
				t.Fatalf("entry node = %q (%q), want %q (%q)", e.Node, e.NodeIP, node, nodeIP)
			}
		}
	}
}
