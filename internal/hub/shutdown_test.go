package hub

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/pablocolson/k8shark/pkg/api"
)

func TestHubShutdownClosesWorkerSocketsAndDrainsExport(t *testing.T) {
	path := filepath.Join(t.TempDir(), "entries.jsonl")
	s := New(discardLogger(), Options{ExportFile: path})
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runDone := make(chan error, 1)
	go func() {
		runDone <- s.run(ctx, listener.Addr().String(), func(srv *http.Server) error {
			return srv.Serve(listener)
		})
	}()

	dial := func() *websocket.Conn {
		t.Helper()
		dialer := websocket.Dialer{HandshakeTimeout: 3 * time.Second}
		conn, resp, err := dialer.Dial("ws://"+listener.Addr().String()+"/ws/worker", nil)
		if err != nil {
			if resp != nil {
				_ = resp.Body.Close()
			}
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		return conn
	}
	beforeHello, afterHello := dial(), dial()
	write := func(env api.Envelope) {
		t.Helper()
		if err := afterHello.WriteJSON(env); err != nil {
			t.Fatal(err)
		}
	}
	write(api.Envelope{Type: api.MsgHello, Hello: &api.Hello{Node: "idle-worker"}})
	write(api.Envelope{Type: api.MsgEntryBatch, Entries: []*api.Entry{
		{ID: "final-entry", Protocol: api.ProtocolHTTP},
	}})
	write(api.Envelope{Type: api.MsgWorkerStats, WorkerStats: &api.WorkerStats{Dropped: 123}})
	waitFor(t, func() bool {
		s.wmu.Lock()
		defer s.wmu.Unlock()
		row := s.workers["idle-worker"]
		return len(s.workerSockets) == 2 && row != nil && row.info.Connected && row.info.Dropped == 123
	}, "both worker sockets and the post-batch stats report")

	cancel()
	select {
	case err := <-runDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(exportShutdownTimeout + time.Second):
		t.Fatal("hub shutdown exceeded its deadline")
	}

	for _, conn := range []*websocket.Conn{beforeHello, afterHello} {
		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		_, _, err := conn.ReadMessage()
		var timeout net.Error
		if err == nil || errors.As(err, &timeout) && timeout.Timeout() {
			t.Fatalf("worker socket still open after shutdown: %v", err)
		}
	}

	s.wmu.Lock()
	connected := s.workers["idle-worker"].info.Connected
	sockets, commands := len(s.workerSockets), len(s.workerConns)
	s.wmu.Unlock()
	if connected || sockets != 0 || commands != 0 {
		t.Fatalf("worker cleanup incomplete: connected=%v sockets=%d commands=%d", connected, sockets, commands)
	}
	raw, err := os.ReadFile(path)
	if err != nil || len(splitLines(raw)) != 1 || !strings.Contains(string(raw), "final-entry") || s.exporter.drops() != 0 {
		t.Fatalf("last accepted batch was not exported: data=%q drops=%d err=%v", raw, s.exporter.drops(), err)
	}

	s.exporter.export(rawEntry("after-shutdown"))
	if s.exporter.drops() != 1 || len(s.exporter.ch) != 0 {
		t.Fatal("export admission reopened after the final drain")
	}
}
