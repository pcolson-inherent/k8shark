package worker

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gorilla/websocket"
	"github.com/pablocolson/k8shark/pkg/api"
)

// TestSinkReaderPause exercises sink.reader() against a real WebSocket pair
// (a fake hub server + the sink's own client connection) since it needs an
// actual *websocket.Conn, not a fakeable interface: a MsgWorkerCommand frame
// sent from the "hub" side must flip s.paused(), and a resume must flip it
// back — the exact mechanism route()/consumeTLS/runDemo all gate on.
func TestSinkReaderPause(t *testing.T) {
	upgrader := websocket.Upgrader{}
	var hubConn *websocket.Conn
	connected := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			t.Errorf("hub-side upgrade: %v", err)
			return
		}
		hubConn = c
		close(connected)
	}))
	defer srv.Close()

	s := newSink("ws://"+srv.Listener.Addr().String(), "", "n", discardLogger())
	conn, err := s.connect(t.Context())
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer conn.Close()
	<-connected
	defer hubConn.Close()

	go s.reader(conn)

	if s.paused() {
		t.Fatal("sink starts paused, want capturing")
	}

	send := func(paused bool) {
		b, _ := json.Marshal(api.Envelope{Type: api.MsgWorkerCommand, WorkerCommand: &api.WorkerCommand{Paused: paused}})
		if err := hubConn.WriteMessage(websocket.TextMessage, b); err != nil {
			t.Fatalf("hub write: %v", err)
		}
	}
	waitFor := func(want bool) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if s.paused() == want {
				return
			}
			time.Sleep(time.Millisecond)
		}
		t.Fatalf("paused() = %v after deadline, want %v", s.paused(), want)
	}

	send(true)
	waitFor(true)

	send(false)
	waitFor(false)
}

// TestSinkReaderNotifiesPauseChangedOnlyOnRealTransitions checks the signal
// captureLoop relies on to actually close/reopen the AF_PACKET source: it
// must fire on a genuine flip, and must NOT fire when the hub resends the
// same state (which would otherwise make captureLoop redundantly close an
// already-closed source, or reopen an already-open one).
func TestSinkReaderNotifiesPauseChangedOnlyOnRealTransitions(t *testing.T) {
	upgrader := websocket.Upgrader{}
	var hubConn *websocket.Conn
	connected := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			t.Errorf("hub-side upgrade: %v", err)
			return
		}
		hubConn = c
		close(connected)
	}))
	defer srv.Close()

	s := newSink("ws://"+srv.Listener.Addr().String(), "", "n", discardLogger())
	conn, err := s.connect(t.Context())
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer conn.Close()
	<-connected
	defer hubConn.Close()

	go s.reader(conn)

	send := func(paused bool) {
		b, _ := json.Marshal(api.Envelope{Type: api.MsgWorkerCommand, WorkerCommand: &api.WorkerCommand{Paused: paused}})
		if err := hubConn.WriteMessage(websocket.TextMessage, b); err != nil {
			t.Fatalf("hub write: %v", err)
		}
	}
	drainNotify := func(want bool) {
		t.Helper()
		// Proving a real transition fires can need to wait out the reader
		// goroutine's scheduling; proving a no-op resend does NOT fire only
		// needs long enough to rule out a slow, wrongly-fired signal, so a
		// short bound there keeps the common (no-op) case fast.
		timeout := 100 * time.Millisecond
		if want {
			timeout = 2 * time.Second
		}
		select {
		case <-s.pauseChanged:
			if !want {
				t.Fatal("pauseChanged fired for a no-op resend")
			}
		case <-time.After(timeout):
			if want {
				t.Fatal("pauseChanged never fired for a real transition")
			}
		}
	}

	send(true) // false -> true: real transition
	drainNotify(true)

	send(true) // true -> true: resend, no transition
	drainNotify(false)

	send(false) // true -> false: real transition
	drainNotify(true)
}

// TestSetHubCA covers the SEC-7 CA loading paths: a bad path and a PEM
// without certificates must error; a valid CA installs a custom dialer.
func TestSetHubCA(t *testing.T) {
	s := newSink("wss://x", "", "n", discardLogger())
	if err := s.setHubCA("/no/such/file.pem"); err == nil {
		t.Error("missing file: want error")
	}
	junk := filepath.Join(t.TempDir(), "junk.pem")
	if err := os.WriteFile(junk, []byte("not a pem"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.setHubCA(junk); err == nil {
		t.Error("junk PEM: want error")
	}
	if s.dialer != websocket.DefaultDialer {
		t.Fatal("failed loads must leave the default dialer in place")
	}
}

// TestSinkConnectsWSSWithCustomCA dials a real TLS WebSocket server whose
// self-signed cert is trusted only via setHubCA — locking the worker's wss://
// path end to end: without the CA the dial must fail, with it it must succeed.
func TestSinkConnectsWSSWithCustomCA(t *testing.T) {
	upgrader := websocket.Upgrader{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		// Consume the hello frame so connect()'s write lands.
		_, _, _ = c.ReadMessage()
		c.Close()
	}))
	defer srv.Close()
	wssURL := "wss://" + srv.Listener.Addr().String()

	noCA := newSink(wssURL, "", "n", discardLogger())
	if conn, err := noCA.connect(t.Context()); err == nil {
		_ = conn.Close()
		t.Fatal("dial without the CA succeeded, want certificate verification failure")
	}

	caFile := filepath.Join(t.TempDir(), "ca.pem")
	pem := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(caFile, pem, 0o600); err != nil {
		t.Fatal(err)
	}
	s := newSink(wssURL, "", "n", discardLogger())
	if err := s.setHubCA(caFile); err != nil {
		t.Fatalf("setHubCA: %v", err)
	}
	conn, err := s.connect(t.Context())
	if err != nil {
		t.Fatalf("wss connect with custom CA: %v", err)
	}
	defer conn.Close()
}

// sinkTestHub runs handle on one real WebSocket connection. Waiting for the
// handler after closing the client keeps its assertions inside the test.
func sinkTestHub(t *testing.T, handle func(*websocket.Conn)) *sink {
	t.Helper()
	done := make(chan struct{})
	upgrader := websocket.Upgrader{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(done)
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			t.Errorf("upgrade: %v", err)
			return
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		handle(conn)
	}))
	t.Cleanup(func() {
		srv.Close()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("test hub did not return")
		}
	})
	return newSink("ws://"+srv.Listener.Addr().String(), "", "n", discardLogger())
}

func TestSinkDrainsBufferedEntriesOnShutdown(t *testing.T) {
	const entryCount = sinkBatchMaxEntries + 1
	received := make(chan []string, 1)
	s := sinkTestHub(t, func(conn *websocket.Conn) {
		if _, _, err := conn.ReadMessage(); err != nil { // hello
			t.Errorf("read hello: %v", err)
			return
		}
		var ids []string
		for {
			_, frame, err := conn.ReadMessage()
			if websocket.IsCloseError(err, websocket.CloseNormalClosure) {
				received <- ids
				return
			}
			if err != nil {
				t.Errorf("expected a batch or normal close: %v", err)
				return
			}
			var env api.Envelope
			if err := json.Unmarshal(frame, &env); err != nil {
				t.Errorf("decode entry frame: %v", err)
				return
			}
			if env.Entry != nil {
				ids = append(ids, env.Entry.ID)
			}
			for _, e := range env.Entries {
				ids = append(ids, e.ID)
			}
		}
	})
	conn, err := s.connect(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for i := range entryCount {
		s.emit(batchEntry(fmt.Sprint(i), 0))
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	s.pump(ctx, conn)
	select {
	case ids := <-received:
		if len(ids) != entryCount || len(s.ch) != 0 || s.sent.Load() != entryCount {
			t.Fatalf("received %d entries, buffered %d and counted %d sent, want %d delivered", len(ids), len(s.ch), s.sent.Load(), entryCount)
		}
		for i, id := range ids {
			if id != fmt.Sprint(i) {
				t.Fatalf("entry at %d has ID %q", i, id)
			}
		}
	case <-time.After(3 * time.Second):
		t.Fatal("hub did not receive normal close")
	}
}

func TestSinkShutdownInterruptsBlockedWrite(t *testing.T) {
	writing := make(chan struct{})
	release := make(chan struct{})
	s := sinkTestHub(t, func(conn *websocket.Conn) {
		if !readSinkEntryStart(t, conn) {
			return
		}
		close(writing)
		<-release
	})
	defer close(release)
	conn := connectSinkForLargeWrite(t, s)
	defer conn.Close()
	s.emit(batchEntry("in-flight", 2<<20))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	pumpDone := make(chan struct{})
	go func() { defer close(pumpDone); s.pump(ctx, conn) }()

	select {
	case <-writing:
	case <-time.After(5 * time.Second):
		t.Fatal("the hub never saw the start of the write")
	}
	cancel()
	select {
	case <-pumpDone:
	case <-time.After(sinkDrainTimeout + 2*time.Second):
		t.Fatal("blocked write outlived the shutdown budget")
	}
	if s.sent.Load() != 0 {
		t.Fatal("expected the in-flight write to be interrupted")
	}
}

func readSinkEntryStart(t *testing.T, conn *websocket.Conn) bool {
	t.Helper()
	if err := conn.UnderlyingConn().(*net.TCPConn).SetReadBuffer(1024); err != nil {
		t.Errorf("set receive buffer: %v", err)
		return false
	}
	if _, _, err := conn.ReadMessage(); err != nil { // hello
		t.Errorf("read hello: %v", err)
		return false
	}
	_, r, err := conn.NextReader()
	if err != nil {
		t.Errorf("read entry header: %v", err)
		return false
	}
	if _, err := io.ReadFull(r, make([]byte, 1)); err != nil {
		t.Errorf("read entry byte: %v", err)
		return false
	}
	return true
}

func connectSinkForLargeWrite(t *testing.T, s *sink) *websocket.Conn {
	t.Helper()
	conn, err := s.connect(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	// Force large frames to need multiple socket writes.
	if err := conn.UnderlyingConn().(*net.TCPConn).SetWriteBuffer(1024); err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	return conn
}

func TestSinkEmitDropsNewestOnFullBuffer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newSink("", "", "n", discardLogger())
		queued := batchEntry("already-buffered", 0)
		for range cap(s.ch) {
			s.emit(queued)
		}
		s.emit(batchEntry("newest", 0))
		if s.dropped.Load() != 1 || len(s.ch) != cap(s.ch) {
			t.Fatalf("dropped = %d, buffered = %d, want one drop and a full buffer", s.dropped.Load(), len(s.ch))
		}
		for range cap(s.ch) {
			if got := <-s.ch; got != queued {
				t.Fatalf("buffered entry replaced by %q", got.ID)
			}
		}
	})
}

func TestSinkPumpRequeuesEntryAfterWriteFailure(t *testing.T) {
	s := sinkTestHub(t, func(conn *websocket.Conn) {
		if !readSinkEntryStart(t, conn) {
			return
		}
		// Abort TCP mid-frame so the sender sees a real socket write error.
		if err := conn.UnderlyingConn().(*net.TCPConn).SetLinger(0); err != nil {
			t.Errorf("set linger: %v", err)
		}
	})
	conn := connectSinkForLargeWrite(t, s)
	defer conn.Close()
	entry := batchEntry("retry", 2<<20)
	s.emit(entry)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	s.pump(ctx, conn)
	if ctx.Err() != nil {
		t.Fatalf("pump did not exit after write failure: %v", ctx.Err())
	}
	batch := s.retry.Load()
	if batch == nil || len(batch.entries) != 1 || batch.entries[0] != entry {
		t.Fatal("pump did not retain the in-flight entry")
	}
	if len(s.ch) != 0 || s.sent.Load() != 0 || s.dropped.Load() != 0 || s.queuedBytes.Load() != entryBytes(entry) {
		t.Fatal("incorrect accounting after write failure")
	}
}

func TestSinkRunReconnectsWithBackoff(t *testing.T) {
	var calls atomic.Int32
	attempts := make(chan time.Time, 3)
	received := make(chan []byte, 1)
	upgrader := websocket.Upgrader{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempt := calls.Add(1)
		if attempt <= 3 {
			attempts <- time.Now()
		}
		if attempt == 2 || attempt > 3 {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			t.Errorf("upgrade attempt %d: %v", attempt, err)
			return
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, _, err := conn.ReadMessage(); err != nil { // hello
			t.Errorf("read hello on attempt %d: %v", attempt, err)
			return
		}
		if attempt == 1 {
			return // disconnect an idle client without waiting for its stats write
		}
		_, frame, err := conn.ReadMessage()
		if err != nil {
			t.Errorf("read entry after reconnect: %v", err)
			return
		}
		received <- frame
		_, _, _ = conn.ReadMessage() // wait for the worker's close frame
	}))
	defer srv.Close()

	s := newSink("ws://"+srv.Listener.Addr().String(), "", "n", discardLogger())
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); s.run(ctx) }()
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("sink did not stop after cancellation")
		}
	}()

	deadline := time.NewTimer(8 * time.Second)
	defer deadline.Stop()
	var previous time.Time
	for i, delay := range []time.Duration{0, time.Second, 2 * time.Second} {
		select {
		case at := <-attempts:
			if i > 0 && at.Sub(previous) < delay {
				t.Fatalf("attempt %d arrived after %v, want at least %v", i+1, at.Sub(previous), delay)
			}
			previous = at
		case <-deadline.C:
			t.Fatalf("timed out waiting for connection attempt %d", i+1)
		}
	}
	s.emit(batchEntry("after-reconnect", 0))
	select {
	case frame := <-received:
		env := decodeFrame(t, frame)
		if env.Type != api.MsgEntry || env.Entry == nil || env.Entry.ID != "after-reconnect" {
			t.Fatalf("unexpected frame after reconnect: %s", frame)
		}
	case <-deadline.C:
		t.Fatal("reconnected sink did not deliver an entry")
	}
}

func TestRunWaitsForWebSocketShutdown(t *testing.T) {
	upgrading := make(chan struct{})
	releaseUpgrade := make(chan struct{})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	closed := make(chan error, 1)
	upgrader := websocket.Upgrader{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(upgrading)
		<-releaseUpgrade
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			closed <- err
			return
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		for {
			if _, _, err := conn.ReadMessage(); err != nil {
				closed <- err
				return
			}
		}
	}))
	defer srv.Close()
	defer func() {
		select {
		case <-releaseUpgrade:
		default:
			close(releaseUpgrade)
		}
	}()

	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, discardLogger(), Options{HubURL: "ws://" + srv.Listener.Addr().String(), Demo: true})
	}()
	select {
	case <-upgrading:
	case <-time.After(3 * time.Second):
		t.Fatal("worker did not attempt the WebSocket handshake")
	}
	cancel()
	select {
	case err := <-done:
		t.Fatalf("worker returned before the sink could finish shutting down: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	close(releaseUpgrade)
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("worker did not finish shutting down")
	}
	select {
	case err := <-closed:
		if !websocket.IsCloseError(err, websocket.CloseNormalClosure) {
			t.Fatalf("hub did not receive normal close: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("worker exited without closing the hub connection")
	}
}

// --- WRK-BATCH: worker -> hub entry batching --------------------------------

// Keep this test fixture in sync with workerReadLimit in internal/hub/server.go.
const workerReadLimitMirror = 4 << 20

// batchEntry builds an entry whose marshaled size is roughly padBytes, so the
// byte-budget cases below can be expressed in entry counts. The padding is
// printable ASCII on purpose: NUL bytes JSON-escape to a 6-character \u0000
// sequence, which would make the marshaled size 6x the padding and the budget
// assertions meaningless.
func batchEntry(id string, padBytes int) *api.Entry {
	e := &api.Entry{
		ID: id, Protocol: api.ProtocolHTTP, Timestamp: time.Unix(0, 0).UTC(),
		Status: "success",
	}
	if padBytes > 0 {
		e.Request.Body = strings.Repeat("x", padBytes)
	}
	return e
}

// decodeFrame unmarshals a frame assembled by assembleBatch. The frames are
// hand-spliced rather than produced by json.Marshal(Envelope{...}), so this
// also proves the splice yields valid JSON in the shape the hub expects.
func decodeFrame(t *testing.T, frame []byte) api.Envelope {
	t.Helper()
	var env api.Envelope
	if err := json.Unmarshal(frame, &env); err != nil {
		t.Fatalf("assembled frame is not valid JSON: %v\nframe: %s", err, frame)
	}
	return env
}

// TestAssembleBatchSingleEntryStaysMsgEntry pins the version-skew guarantee: a
// lone entry must go out as a plain MsgEntry frame, exactly as it did before
// batching existed, so a worker newer than its hub still delivers.
func TestAssembleBatchSingleEntryStaysMsgEntry(t *testing.T) {
	s := newSink("", "", "n", discardLogger())
	frame, batched := s.assembleBatch(batchEntry("a", 0))
	if len(batched) != 1 || batched[0].ID != "a" {
		t.Fatalf("batched = %+v, want exactly entry a", batched)
	}
	env := decodeFrame(t, frame)
	if env.Type != api.MsgEntry {
		t.Errorf("type = %q, want %q", env.Type, api.MsgEntry)
	}
	if env.Entry == nil || env.Entry.ID != "a" {
		t.Errorf("entry = %+v, want a", env.Entry)
	}
	if len(env.Entries) != 0 {
		t.Errorf("entries = %+v, want empty on a single-entry frame", env.Entries)
	}
}

// TestAssembleBatchCoalescesQueued covers the actual win: everything already
// sitting on the channel goes out in one frame, oldest first.
func TestAssembleBatchCoalescesQueued(t *testing.T) {
	s := newSink("", "", "n", discardLogger())
	first := batchEntry("a", 0)
	for _, id := range []string{"b", "c", "d"} {
		s.emit(batchEntry(id, 0))
	}
	frame, batched := s.assembleBatch(first)
	if len(batched) != 4 {
		t.Fatalf("batched %d entries, want 4", len(batched))
	}
	env := decodeFrame(t, frame)
	if env.Type != api.MsgEntryBatch {
		t.Fatalf("type = %q, want %q", env.Type, api.MsgEntryBatch)
	}
	var ids []string
	for _, e := range env.Entries {
		ids = append(ids, e.ID)
	}
	want := []string{"a", "b", "c", "d"}
	for i := range want {
		if i >= len(ids) || ids[i] != want[i] {
			t.Fatalf("entry IDs = %v, want %v (oldest first)", ids, want)
		}
	}
	if len(s.ch) != 0 {
		t.Errorf("%d entries left queued, want the batch to have drained them", len(s.ch))
	}
}

func TestHTTPStreamCompletionUsesSeparateBatchField(t *testing.T) {
	s := newSink("", "", "n", discardLogger())
	open := batchEntry("stream", 0)
	final := *open
	final.HTTPStreamFinal = true
	s.emit(&final)
	frame, _ := s.assembleBatch(open)
	env := decodeFrame(t, frame)
	if len(env.Entries) != 1 || len(env.HTTPUpdates) != 1 || env.HTTPUpdates[0].ID != open.ID {
		t.Fatalf("want one initial entry and one separate completion, got %+v", env)
	}
}

// TestAssembleBatchStopsAtEntryCap keeps the frame bounded by count even when
// the channel is deeper than one batch, and leaves the remainder queued for the
// next iteration rather than dropping it.
func TestAssembleBatchStopsAtEntryCap(t *testing.T) {
	s := newSink("", "", "n", discardLogger())
	const extra = 10
	for i := 0; i < sinkBatchMaxEntries+extra; i++ {
		s.emit(batchEntry("q", 0))
	}
	_, batched := s.assembleBatch(batchEntry("first", 0))
	if len(batched) != sinkBatchMaxEntries {
		t.Errorf("batched %d entries, want the %d cap", len(batched), sinkBatchMaxEntries)
	}
	// first + cap-1 drained from the channel, so the remainder stays queued.
	if got, want := len(s.ch), extra+1; got != want {
		t.Errorf("%d entries left queued, want %d", got, want)
	}
}

// TestAssembleBatchStopsAtByteBudget is the one that keeps the hub connection
// alive: an oversized frame is not truncated by gorilla, it fails the read and
// kills the connection, so the budget must bind before workerReadLimit does.
func TestAssembleBatchStopsAtByteBudget(t *testing.T) {
	s := newSink("", "", "n", discardLogger())
	const pad = 64 << 10 // 8 of these exceed the 512 KiB budget
	for i := 0; i < 32; i++ {
		s.emit(batchEntry("q", pad))
	}
	frame, batched := s.assembleBatch(batchEntry("first", pad))
	if len(batched) >= 32 {
		t.Errorf("batched %d entries — the byte budget never bound", len(batched))
	}
	// The budget is checked before appending, so the frame can overshoot by at
	// most one entry plus the envelope wrapper.
	if max := sinkBatchMaxBytes + 2*pad; len(frame) > max {
		t.Errorf("frame is %d bytes, want <= %d", len(frame), max)
	}
	if len(frame) > workerReadLimitMirror {
		t.Errorf("frame is %d bytes, over the hub's %d read limit", len(frame), workerReadLimitMirror)
	}
}

// TestAssembleBatchAlwaysIncludesFirst: a single entry larger than the whole
// byte budget must still be sent. Dropping it would lose captured traffic
// purely to make a frame smaller.
func TestAssembleBatchAlwaysIncludesFirst(t *testing.T) {
	s := newSink("", "", "n", discardLogger())
	frame, batched := s.assembleBatch(batchEntry("huge", sinkBatchMaxBytes*2))
	if len(batched) != 1 || batched[0].ID != "huge" {
		t.Fatalf("batched = %+v, want the oversized entry kept", batched)
	}
	if env := decodeFrame(t, frame); env.Entry == nil || env.Entry.ID != "huge" {
		t.Errorf("frame did not carry the oversized entry")
	}
}

func TestAssembleBatchSplitsAtWireLimitAndKeepsGeneration(t *testing.T) {
	s := newSink("", "", "n", discardLogger())
	s.scope = &workerScope{}
	gen := strings.Repeat("<", 20) // JSON escaping counts against the actual frame limit.
	s.installScope(&scopeLease{generation: gen, expires: time.Now().Add(time.Minute)})
	first := batchEntry("small", 2<<10)
	large := batchEntry("large", workerReadLimitMirror-512)
	large.HTTPStreamFinal = true
	first.CaptureEpoch = s.scope.lease.Load().epoch
	large.CaptureEpoch = first.CaptureEpoch
	s.emit(large)

	frame, entries := s.assembleBatch(first)
	if env := decodeFrame(t, frame); len(entries) != 1 || env.Entry.ID != first.ID || env.CaptureGeneration != gen {
		t.Fatalf("first frame has wrong order or generation: %v", env.Type)
	}
	if s.queuedBytes.Load() != entryBytes(large) || s.takeCarry() != large {
		t.Fatal("wire limit lost or uncharged the following entry")
	}
	s.dequeued(large)
	frame, entries = s.assembleBatch(large)
	if len(frame) > workerReadLimitMirror || len(entries) != 1 {
		t.Fatalf("large completion should fit alone: %d bytes, %d entries", len(frame), len(entries))
	}
	if env := decodeFrame(t, frame); len(env.HTTPUpdates) != 1 || env.HTTPUpdates[0].ID != large.ID || env.CaptureGeneration != gen {
		t.Fatal("completion and generation did not survive the split")
	}
}

func TestOversizedEntryDoesNotCloseWorkerConnection(t *testing.T) {
	received := make(chan api.Envelope, 1)
	s := sinkTestHub(t, func(conn *websocket.Conn) {
		conn.SetReadLimit(workerReadLimitMirror)
		if _, _, err := conn.ReadMessage(); err != nil {
			t.Errorf("read hello: %v", err)
			return
		}
		var env api.Envelope
		if err := conn.ReadJSON(&env); err != nil {
			t.Errorf("read worker frame: %v", err)
			return
		}
		received <- env
	})
	conn, err := s.connect(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	s.emit(batchEntry("over-limit", workerReadLimitMirror))
	s.emit(batchEntry("normal", 0))
	s.pump(t.Context(), conn)
	select {
	case env := <-received:
		if env.Entry == nil || env.Entry.ID != "normal" || s.dropped.Load() != 1 {
			t.Fatalf("wanted only the normal frame and one reported drop, got type %v and %d drops", env.Type, s.dropped.Load())
		}
	default:
		t.Fatal("hub received no valid frame")
	}
}

func TestSinkRejectsOversizedHubCommand(t *testing.T) {
	s := sinkTestHub(t, func(conn *websocket.Conn) {
		if _, _, err := conn.ReadMessage(); err != nil {
			t.Errorf("read hello: %v", err)
			return
		}
		payload := `{"type":"workerCommand","workerCommand":{"paused":true}}` + strings.Repeat(" ", sinkCommandLimit)
		if err := conn.WriteMessage(websocket.TextMessage, []byte(payload)); err != nil {
			t.Errorf("write hub command: %v", err)
		}
	})
	conn, err := s.connect(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	s.reader(conn)
	if s.paused() {
		t.Fatal("oversized control message reached command handling")
	}
}

func TestSinkRetryPrecedesNewerCompletionOnShutdown(t *testing.T) {
	received := make(chan []api.Envelope, 1)
	s := sinkTestHub(t, func(conn *websocket.Conn) {
		_, _, _ = conn.ReadMessage() // hello
		var frames []api.Envelope
		for {
			_, data, err := conn.ReadMessage()
			if err != nil {
				received <- frames
				return
			}
			var env api.Envelope
			if err := json.Unmarshal(data, &env); err != nil {
				t.Errorf("decode frame: %v", err)
				return
			}
			frames = append(frames, env)
		}
	})
	badSink := sinkTestHub(t, func(conn *websocket.Conn) {
		_, _, _ = conn.ReadMessage()
		_, _, _ = conn.ReadMessage()
	})
	bad, err := badSink.connect(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	open := batchEntry("stream", 0)
	final := *open
	final.HTTPStreamFinal = true
	// A closed connection gives a deterministic write failure before the
	// completion arrives, without depending on socket buffer timing.
	_ = bad.Close()
	if err := s.writeEntries(bad, open, time.Now().Add(time.Second)); err == nil {
		t.Fatal("expected write failure")
	}
	s.emit(&final)
	s.stopEnqueue.Store(true)
	// Use a fresh connection for the shutdown drain.
	conn, err := s.connect(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	s.drain(conn, time.Now().Add(time.Second))
	_ = conn.Close()
	frames := <-received
	if len(frames) != 2 || frames[0].Entry == nil || frames[0].Entry.ID != open.ID || len(frames[1].HTTPUpdates) != 1 {
		t.Fatalf("unexpected frame order: %+v", frames)
	}
	if s.queuedBytes.Load() != 0 || s.retry.Load() != nil || s.sent.Load() != 2 {
		t.Fatal("retry accounting was not released")
	}
}

func TestSinkScopeRotationDiscardsRetainedRetry(t *testing.T) {
	s := newSink("", "", "n", discardLogger())
	s.scope = &workerScope{}
	s.installScope(&scopeLease{generation: "old", expires: time.Now().Add(time.Minute)})
	e := batchEntry("old", 0)
	e.CaptureEpoch = s.scope.lease.Load().epoch
	batch := &sinkRetry{entries: []*api.Entry{e}}
	s.queuedBytes.Add(entryBytes(e))
	s.retry.Store(batch)
	s.installScope(&scopeLease{generation: "new", expires: time.Now().Add(time.Minute)})
	if s.retry.Load() != nil || s.queuedBytes.Load() != 0 {
		t.Fatal("scope rotation did not release retained retry")
	}
}
