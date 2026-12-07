package worker

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/tcpassembly"
	"github.com/pablocolson/k8shark/pkg/api"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

type h2TestWire struct {
	frame      bytes.Buffer
	compressed bytes.Buffer
	fr         *http2.Framer
	hp         *hpack.Encoder
}

func newH2TestWire() *h2TestWire {
	w := new(h2TestWire)
	w.fr, w.hp = http2.NewFramer(&w.frame, nil), hpack.NewEncoder(&w.compressed)
	return w
}

func (w *h2TestWire) write(err error) string {
	if err != nil {
		panic(err)
	}
	b := w.frame.String()
	w.frame.Reset()
	return b
}

func (w *h2TestWire) headers(id uint32, end, split bool, fields ...string) string {
	w.compressed.Reset()
	for i := 0; i < len(fields); i += 2 {
		if err := w.hp.WriteField(hpack.HeaderField{Name: fields[i], Value: fields[i+1]}); err != nil {
			panic(err)
		}
	}
	fragment := w.compressed.Bytes()
	if split {
		fragment = fragment[:len(fragment)/2]
	}
	b := w.write(w.fr.WriteHeaders(http2.HeadersFrameParam{
		StreamID: id, EndStream: end, EndHeaders: !split, BlockFragment: fragment,
	}))
	if split {
		b += w.write(w.fr.WriteContinuation(id, true, w.compressed.Bytes()[len(fragment):]))
	}
	return b
}

type h2TestCapture struct {
	a                    *workerAssembler
	s                    *sink
	p                    *pipeline
	start                time.Time
	netFlow, transport   gopacket.Flow
	clientSeq, serverSeq uint32
}

func newH2TestCapture(t *testing.T) *h2TestCapture {
	t.Helper()
	log := slog.Default()
	s := newSink("", "", "h2test", log)
	p := newPipeline(s, "h2test", "", log)
	p.applyCaptureOpts(Options{CaptureBodies: true, RawBytes: 512, RedactHeaders: true})
	a := newWorkerAssembler(p, nil, nil)
	t.Cleanup(func() { a.FlushAll() })
	c := &h2TestCapture{
		a: a, s: s, p: p, start: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		netFlow:   gopacket.NewFlow(layers.EndpointIPv4, net.IPv4(10, 0, 0, 1), net.IPv4(10, 0, 0, 2)),
		transport: gopacket.NewFlow(layers.EndpointTCPPort, layers.NewTCPPortEndpoint(1234).Raw(), layers.NewTCPPortEndpoint(8080).Raw()),
		clientSeq: 11, serverSeq: 21,
	}
	assembleTestTCP(a, c.netFlow, c.transport, 1234, 8080, 10, true, false, "", c.start)
	assembleTestTCP(a, c.netFlow.Reverse(), c.transport.Reverse(), 8080, 1234, 20, true, false, "", c.start)
	return c
}

func (c *h2TestCapture) send(server bool, ms int, b string) {
	ts := c.start.Add(time.Duration(ms) * time.Millisecond)
	if server {
		assembleTestTCP(c.a, c.netFlow.Reverse(), c.transport.Reverse(), 8080, 1234, c.serverSeq, false, false, b, ts)
		c.serverSeq += uint32(len(b))
	} else {
		assembleTestTCP(c.a, c.netFlow, c.transport, 1234, 8080, c.clientSeq, false, false, b, ts)
		c.clientSeq += uint32(len(b))
	}
}

func (c *h2TestCapture) prefaces() (*h2TestWire, *h2TestWire) {
	cli, srv := newH2TestWire(), newH2TestWire()
	c.send(true, 1, srv.write(srv.fr.WriteSettings()))
	c.send(false, 2, http2.ClientPreface[:7])
	c.send(false, 3, http2.ClientPreface[7:]+cli.write(cli.fr.WriteSettings()))
	return cli, srv
}

func TestH2CInterleavedStreamsWithDirectionalHPACK(t *testing.T) {
	c := newH2TestCapture(t)
	cli, srv := c.prefaces()
	first := cli.headers(1, false, true, ":method", "POST", ":scheme", "http", ":authority", "backend.example:8080",
		":path", "/example.Widget/Get?unlisted=SECRET-query", "content-type", "application/grpc+json", "authorization", "SECRET-auth")
	c.send(false, 10, first[:12])
	c.send(false, 12, first[12:])
	c.send(false, 20, cli.headers(3, true, false, ":method", "POST", ":scheme", "http", ":authority", "backend.example:8080",
		":path", "/example.Widget/Update", "content-type", "application/grpc+json"))
	c.send(true, 25, srv.headers(1, false, false, ":status", "103"))
	c.send(true, 30, srv.headers(1, false, true, ":status", "200", "content-type", "application/grpc+proto", "set-cookie", "SECRET-cookie"))
	c.send(true, 35, srv.headers(3, true, true, ":status", "200", "content-type", "application/grpc+proto",
		"grpc-status", "7", "grpc-message", "SECRET-message"))
	c.send(false, 45, cli.write(cli.fr.WriteData(1, true, []byte("SECRET-upload"))))
	c.send(true, 50, srv.write(srv.fr.WriteData(1, false, []byte("SECRET-download"))))
	c.send(true, 60, srv.headers(1, true, true, "grpc-status", "0", "custom-bin", "SECRET-metadata"))

	entries := drain(c.s)
	if n := pendingBytesNow(c.p); n != 0 {
		t.Errorf("completed streams retained %d pending bytes", n)
	}
	if len(entries) != 2 || entries[0].HTTP2 == nil || entries[1].HTTP2 == nil {
		t.Fatalf("want two multiplexed HTTP/2 results, got %+v", entries)
	}
	early, later := entries[0], entries[1]
	assertH2GRPC(t, early, 3, "/example.Widget/Update", "Update", 7, "error")
	assertH2GRPC(t, later, 1, "/example.Widget/Get", "Get", 0, "success")
	if later.Source.Port != 1234 || later.Destination.Port != 8080 || later.Request.Host != "backend.example:8080" {
		t.Fatalf("bad direction or authority: %+v", later)
	}
	rq, rs := later.Request.HTTP, later.Response.HTTP
	if !later.Timestamp.Equal(c.start.Add(10*time.Millisecond)) || !later.HasLatency() || later.ElapsedMs != 50 || rs.TTFBMs != 20 ||
		rq.UploadMs == nil || *rq.UploadMs != 35 || rs.FinalTTFBMs == nil || *rs.FinalTTFBMs != 0 ||
		rs.UploadOverlapMs == nil || *rs.UploadOverlapMs != 15 || rs.DownloadMs == nil || *rs.DownloadMs != 30 {
		t.Fatalf("bad stream timing: %s (%d ms), req=%+v resp=%+v", later.Timestamp, later.ElapsedMs, rq, rs)
	}
	body, err := json.Marshal(entries)
	if err != nil {
		t.Fatal(err)
	}
	for _, private := range []string{"SECRET", "authorization", "set-cookie", "grpc-message", "custom-bin", `"raw"`, `"body"`, `"headers"`, `"query"`} {
		if strings.Contains(string(body), private) {
			t.Errorf("metadata-only entry retained %q: %s", private, body)
		}
	}
}

func assertH2GRPC(t *testing.T, e *api.Entry, id uint32, path, method string, code int, status string) {
	t.Helper()
	d := e.HTTP2
	if e.Protocol != api.ProtocolHTTP || e.StatusCode != 200 || e.Status != status ||
		e.Request.Method != "POST" || e.Request.Path != path || e.Request.ContentType != "application/grpc+json" ||
		e.Response.ContentType != "application/grpc+proto" || e.Request.HTTP.Version != h2Version ||
		d.StreamID != id || d.Outcome != "complete" || d.GRPC == nil || d.GRPC.Service != "example.Widget" ||
		d.GRPC.Method != method || d.GRPC.Status == nil || *d.GRPC.Status != code {
		t.Fatalf("wrong stream result: entry=%+v, detail=%+v", e, d)
	}
}

func TestH2CReportsUnknownAndReset(t *testing.T) {
	c := newH2TestCapture(t)
	cli, srv := c.prefaces()
	request := func(id uint32, path string) string {
		return cli.headers(id, true, false, ":method", "POST", ":scheme", "http", ":path", path, "content-type", "application/grpc")
	}
	c.send(false, 10, request(1, "/demo.Service/Missing")+request(3, "/demo.Service/Invalid")+request(5, "/demo.Service/Reset"))
	// A grpc-status in non-terminal initial headers is not a terminal status.
	c.send(true, 20, srv.headers(1, false, false, ":status", "200", "grpc-status", "0"))
	c.send(true, 21, srv.write(srv.fr.WriteData(1, true, nil)))
	c.send(true, 22, srv.headers(3, true, false, ":status", "200", "grpc-status", "0", "grpc-status", "7"))
	c.send(true, 23, srv.headers(5, false, false, ":status", "200")+srv.write(srv.fr.WriteRSTStream(5, http2.ErrCodeCancel)))
	entries := drain(c.s)
	if len(entries) != 3 {
		t.Fatalf("got %d entries, want 3", len(entries))
	}
	for i, want := range []string{"terminal grpc-status not observed", "invalid terminal grpc-status"} {
		e := entries[i]
		if e.Status != "" || e.HTTP2.Outcome != "unknown" || e.HTTP2.Reason != want || e.HTTP2.GRPC.Status != nil {
			t.Errorf("expected a neutral unknown outcome: %+v, detail=%+v", e, e.HTTP2)
		}
	}
	e := entries[2]
	if e.Status != "warning" || e.HTTP2.Outcome != "reset" || e.HTTP2.ResetCode == nil ||
		*e.HTTP2.ResetCode != uint32(http2.ErrCodeCancel) || e.HTTP2.GRPC.Status != nil || e.HasLatency() {
		t.Errorf("expected an explicit reset without a terminal status or elapsed time: %+v, detail=%+v", e, e.HTTP2)
	}
}

func TestH2CStopsAfterLossOrInvalidFraming(t *testing.T) {
	for _, tt := range []struct {
		name, reason string
		stop         func(*h2TestCapture, *h2TestWire, *h2TestWire)
	}{
		{"gap", "TCP reassembly gap", func(c *h2TestCapture, cli, _ *h2TestWire) {
			c.clientSeq++
			c.send(false, 30, cli.write(cli.fr.WriteData(1, true, nil)))
			c.a.FlushWithOptions(tcpassembly.FlushOptions{T: c.start.Add(time.Second)})
		}},
		{"interrupted continuation", "invalid HTTP/2 framing", func(c *h2TestCapture, _, srv *h2TestWire) {
			c.send(true, 30, srv.write(srv.fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1}))+
				srv.write(srv.fr.WriteData(1, true, nil)))
		}},
		{"frame budget", "HTTP/2 frame size limit exceeded", func(c *h2TestCapture, _, srv *h2TestWire) {
			c.send(true, 30, srv.write(srv.fr.WriteData(1, true, make([]byte, h2MaxFrame+1))))
		}},
		{"continuation budget", "HTTP/2 header block limit exceeded", func(c *h2TestCapture, _, srv *h2TestWire) {
			headers := srv.write(srv.fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1}))
			continuation := srv.write(srv.fr.WriteContinuation(1, false, nil))
			c.send(true, 30, headers+strings.Repeat(continuation, h2MaxFragments))
		}},
		{"HPACK table budget", "invalid or oversized HTTP/2 headers (HPACK or fields)", func(c *h2TestCapture, _, srv *h2TestWire) {
			srv.hp.SetMaxDynamicTableSizeLimit(h2MaxHPACKTable + 1)
			srv.hp.SetMaxDynamicTableSize(h2MaxHPACKTable + 1)
			c.send(true, 30, srv.headers(1, true, false, ":status", "200"))
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := newH2TestCapture(t)
			cli, srv := c.prefaces()
			c.send(false, 10, cli.headers(1, false, false, ":method", "GET", ":scheme", "http", ":path", "/started"))
			tt.stop(c, cli, srv)
			if len(c.p.h2Slots) != 0 {
				t.Fatal("abandoned decoder still holds a slot on a live TCP connection")
			}
			c.send(true, 40, srv.headers(1, true, false, ":status", "200"))
			got := drain(c.s)
			if n := pendingBytesNow(c.p); n != 0 {
				t.Errorf("quarantined connection retained %d bytes", n)
			}
			if tt.name == "gap" && c.s.tcpLossEvents.Load() != 1 {
				t.Error("HTTP/2 lost the common TCP gap counter")
			}
			if len(got) != 1 || got[0].HTTP2 == nil || got[0].HTTP2.Outcome != "incomplete" ||
				got[0].HTTP2.Reason != tt.reason || got[0].StatusCode != 0 ||
				got[0].Pairing != api.PairingUnpairedRequest || got[0].Request.Path != "/started" {
				t.Fatalf("loss/invalid frame did not quarantine the connection: %+v", got)
			}
		})
	}
}

func TestH2CStreamBudget(t *testing.T) {
	c := newH2TestCapture(t)
	cli, srv := c.prefaces()
	for i := range h2MaxStreams + 1 {
		c.send(false, 10+i, cli.headers(uint32(2*i+1), true, false, ":method", "GET", ":scheme", "http", ":path", "/waiting"))
	}
	c.send(true, 100, srv.headers(1, true, false, ":status", "200"))
	got := drain(c.s)
	if len(got) != h2MaxStreams {
		t.Fatalf("got %d outstanding entries at budget stop, want %d", len(got), h2MaxStreams)
	}
	for _, e := range got {
		if e.HTTP2.Outcome != "incomplete" || e.HTTP2.Reason != "HTTP/2 in-flight stream limit exceeded" || e.StatusCode != 0 {
			t.Fatalf("wrong outcome at in-flight stream cap: %+v", e)
		}
	}
}

func TestH2CSharesPendingBudgetWithOtherProtocols(t *testing.T) {
	c := newH2TestCapture(t)
	c.p.mu.Lock()
	c.p.pendingBudget = 3*pendingOverhead + 128
	c.p.mu.Unlock()
	cli, srv := c.prefaces()
	c.send(false, 10, cli.headers(1, true, false, ":method", "GET", ":scheme", "http", ":path", "/waiting"))
	if pendingBytesNow(c.p) == 0 {
		t.Fatal("HTTP/2 request was not charged while awaiting a response")
	}
	c.p.enqueueRequest(connTuple{}, api.ProtocolRedis, api.Payload{Summary: "PING"}, api.Endpoint{}, api.Endpoint{})
	c.send(true, 20, srv.headers(1, true, false, ":status", "200"))
	got := drain(c.s)
	if len(got) != 1 || got[0].HTTP2 == nil || got[0].HTTP2.Outcome != "incomplete" ||
		got[0].HTTP2.Reason != pairingBudget || got[0].StatusCode != 0 {
		t.Fatalf("shared budget pressure did not stop HTTP/2 pairing: %+v", got)
	}
	if n := pendingBytesNow(c.p); n != int64(pendingOverhead+len("PING")) {
		t.Fatalf("retirement left %d bytes (want only the Redis request)", n)
	}
	if s := c.s.stats(); s.PendingBudgetDrops != 1 || s.PendingBytesHighWater > uint64(c.p.pendingBudget) {
		t.Fatalf("unexpected accounting under pressure: %+v", s)
	}
}

func TestH2CReleasesResponseOnlyStateOnEOF(t *testing.T) {
	c := newH2TestCapture(t)
	_, srv := c.prefaces()
	c.send(true, 10, srv.headers(1, true, false, ":status", "200"))
	if pendingBytesNow(c.p) == 0 {
		t.Fatal("response-first state was not charged to the pending budget")
	}
	c.a.FlushAll()
	waitForBool(t, func() bool { return pendingBytesNow(c.p) == 0 }, true, "HTTP/2 response-only state released")
	if got := drain(c.s); len(got) != 0 {
		t.Fatalf("response-only state became a request/response pair: %+v", got)
	}
}

func TestH2CUpgradeRemainsHTTP1HandshakeOnly(t *testing.T) {
	c := newH2TestCapture(t)
	c.send(false, 10, "GET /upgrade HTTP/1.1\r\nHost: test\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n\r\n")
	cli, srv := newH2TestWire(), newH2TestWire()
	c.send(true, 20, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n"+
		srv.write(srv.fr.WriteSettings())+srv.write(srv.fr.WriteData(1, true, []byte("private-after-upgrade"))))
	c.send(false, 30, http2.ClientPreface+cli.write(cli.fr.WriteSettings())+
		cli.headers(3, true, false, ":method", "GET", ":scheme", "http", ":path", "/after-upgrade"))
	got := drain(c.s)
	if len(got) != 1 || got[0].HTTP2 != nil || got[0].StatusCode != 101 || got[0].Request.Path != "/upgrade" ||
		got[0].Request.Raw != nil || got[0].Response.Raw != nil {
		t.Fatalf("expected only the HTTP/1.1 handshake, got %+v", got)
	}
}

func TestH2CTupleReuseCannotJoinOldPeer(t *testing.T) {
	p := newPipeline(newSink("", "", "", slog.Default()), "", "", slog.Default())
	client := connID{srcIP: "192.0.2.1", dstIP: "192.0.2.2", srcPort: 1234, dstPort: 8080}
	server := connID{srcIP: client.dstIP, dstIP: client.srcIP, srcPort: client.dstPort, dstPort: client.srcPort}
	oldClient, oldServer := p.trackH2Direction(client), p.trackH2Direction(server)
	if oldClient.pair != oldServer.pair {
		t.Fatal("opposite TCP directions did not join")
	}
	oldClient.detach()
	newClient := p.trackH2Direction(client)
	oldServer.detach()
	newServer := p.trackH2Direction(server)
	if newClient.pair == oldServer.pair || newClient.pair != newServer.pair {
		t.Fatal("tuple reuse joined the old peer or detached the new binding")
	}
}
