package worker

import (
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/pablocolson/k8shark/pkg/api"
	"golang.org/x/net/http2"
)

func TestTargetedH2CUploadsOnlySelectedFlow(t *testing.T) {
	received := make(chan api.Envelope, 1)
	s := sinkTestHub(t, func(conn *websocket.Conn) {
		for range 2 {
			var env api.Envelope
			if err := conn.ReadJSON(&env); err != nil {
				t.Errorf("read worker frame: %v", err)
				return
			}
			if env.Type != api.MsgHello {
				received <- env
			}
		}
	})
	s.scope = &workerScope{}
	lease := func(generation, ip string) *scopeLease {
		return &scopeLease{
			generation: generation, expires: time.Now().Add(time.Minute),
			ips: map[netip.Addr]bool{netip.MustParseAddr(ip): true},
		}
	}
	p := configuredPipeline(s, discardLogger(), Options{Node: "n"})
	s.installScope(lease("selected", "10.0.0.1"))
	p.scopeEpoch = s.scope.lease.Load().epoch
	var readers atomic.Int64
	var streams atomic.Uint64
	a := newWorkerAssembler(p, &readers, &streams)
	defer func() { retireScopePipeline(p, a) }()
	exchange := func() {
		cli, srv := newH2TestWire(), newH2TestWire()
		p.route(a, drainRegressionTCPPacket(t, 41000, 80, 100, true, false, ""))
		p.route(a, drainRegressionTCPPacket(t, 80, 41000, 200, true, false, ""))
		p.route(a, drainRegressionTCPPacket(t, 41000, 80, 101, false, false,
			http2.ClientPreface+cli.write(cli.fr.WriteSettings())+
				cli.headers(1, true, false, ":method", "POST", ":scheme", "http", ":path", "/example.Service/Get", "content-type", "application/grpc")+
				cli.headers(3, true, false, ":method", "POST", ":scheme", "http", ":path", "/example.Service/Pending", "content-type", "application/grpc")))
		p.route(a, drainRegressionTCPPacket(t, 80, 41000, 201, false, false,
			srv.write(srv.fr.WriteSettings())+
				srv.headers(1, true, false, ":status", "200", "content-type", "application/grpc", "grpc-status", "0")))
	}
	exchange()
	if pendingBytesNow(p) == 0 {
		t.Fatal("expected the unfinished stream to hold a pending charge")
	}
	conn, err := s.connect(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	select {
	case e := <-s.ch:
		s.dequeued(e)
		if err := s.writeEntries(conn, e, time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatal("in-scope HTTP/2 did not reach the upload queue")
	}
	select {
	case env := <-received:
		if env.CaptureGeneration != "selected" || env.Entry == nil {
			t.Fatalf("want scoped worker envelope, got %+v", env)
		}
		e := env.Entry
		d := e.HTTP2
		if e.Request.Path != "/example.Service/Get" || e.Status != "success" || d == nil ||
			d.StreamID != 1 || d.Outcome != "complete" || d.GRPC == nil || d.GRPC.Status == nil || *d.GRPC.Status != 0 {
			t.Fatalf("want the completed scoped gRPC stream, got %+v, detail=%+v", e, d)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("in-scope HTTP/2 did not arrive over WebSocket")
	}

	s.installScope(lease("excluded", "10.0.0.3"))
	p = rotateScopePipeline(p, a, s.scope.lease.Load().epoch)
	a = newWorkerAssembler(p, &readers, &streams)
	exchange()
	if len(s.ch) != 0 || pendingBytesNow(p) != 0 || streams.Load() != 2 {
		t.Fatal("retired or excluded h2c reached the queue, pending state or reassembler")
	}
}
