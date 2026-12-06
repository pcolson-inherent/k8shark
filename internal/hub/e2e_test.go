package hub

// TST-2: an end-to-end test over real WebSockets exercising the product's
// central path — a worker connects (/ws/worker, MsgHello), pushes entries, and
// a front client (/ws) receives them live, server-side filtered, plus the
// hub->worker command round-trip (pause capture). server_test.go covers each
// REST handler in isolation via httptest.NewRecorder; nothing else drives the
// WS fan-out, the live filter, or the Envelope contract between the three
// components. This locks that contract before Phase 3 refactors it.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/gorilla/websocket"
	"github.com/pablocolson/k8shark/internal/worker"
	"github.com/pablocolson/k8shark/pkg/api"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// wsURL rewrites an httptest http:// base into a ws:// URL for a given path.
func wsURL(base, path string) string {
	return strings.Replace(base, "http://", "ws://", 1) + path
}

// dialWS opens a WebSocket to url with optional headers, failing the test on
// error.
func dialWS(t *testing.T, url string, hdr http.Header) *websocket.Conn {
	t.Helper()
	c, _, err := websocket.DefaultDialer.Dial(url, hdr)
	if err != nil {
		t.Fatalf("dial %s: %v", url, err)
	}
	return c
}

// readEnvelope reads one frame with a deadline and decodes it.
func readEnvelope(t *testing.T, c *websocket.Conn) api.Envelope {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, data, err := c.ReadMessage()
	if err != nil {
		t.Fatalf("read frame: %v", err)
	}
	var env api.Envelope
	if err := json.Unmarshal(data, &env); err != nil {
		t.Fatalf("decode frame %q: %v", data, err)
	}
	return env
}

func writeEnvelope(t *testing.T, c *websocket.Conn, env api.Envelope) {
	t.Helper()
	b, err := json.Marshal(env)
	if err != nil {
		t.Fatalf("marshal envelope: %v", err)
	}
	if err := c.WriteMessage(websocket.TextMessage, b); err != nil {
		t.Fatalf("write envelope: %v", err)
	}
}

func httpEntry(id string) *api.Entry {
	return &api.Entry{
		ID:        id,
		Protocol:  api.ProtocolHTTP,
		Timestamp: time.Now(),
		Status:    "success",
		Request:   api.Payload{Method: "GET", Path: "/" + id, Summary: "GET /" + id},
		Response:  api.Payload{StatusCode: 200, Summary: "200 OK"},
	}
}

func TestE2EH2CReplayToHub(t *testing.T) {
	path := filepath.Join(t.TempDir(), "h2c.pcap")
	writeH2CTestPCAP(t, path)
	log := discardLogger()
	s := New(log, Options{})
	ts := httptest.NewServer(s.handler())
	defer ts.Close()
	compact := dialWS(t, wsURL(ts.URL, "/ws?view=compact"), nil)
	defer compact.Close()
	waitFronts(t, s, 1)

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- worker.Run(ctx, log, worker.Options{
			HubURL: wsURL(ts.URL, "/ws/worker"), PcapFile: path, Node: "pcap-test",
		})
	}()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("replay worker: %v", err)
		}
	}()

	read := func(filter string) []api.Entry {
		t.Helper()
		u := ts.URL + "/api/entries?filter=" + url.QueryEscape(filter)
		res, err := ts.Client().Get(u)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var entries []api.Entry
		if err := json.NewDecoder(res.Body).Decode(&entries); err != nil {
			t.Fatalf("read %s: %v", u, err)
		}
		return entries
	}
	waitFor(t, func() bool {
		return len(read(`http.version == "HTTP/2.0"`)) == 2
	}, "the completed stream and the pcap-EOF stream from the replay worker")
	ok := read(`grpc.service == "test.Store" and grpc.status == 0`)
	missing := read(`http2.outcome == incomplete`)
	if len(ok) != 1 || ok[0].Request.Path != "/test.Store/Get" || ok[0].Status != "success" ||
		ok[0].ElapsedMs != 15 || ok[0].HTTP2.StreamID != 1 {
		t.Fatalf("gRPC success not preserved by ingest and IFL: %+v", ok)
	}
	if len(missing) != 1 || missing[0].Request.Path != "/test.Store/Next" || missing[0].Status != "" ||
		missing[0].HTTP2.GRPC.Status != nil || missing[0].HTTP2.StreamID != 3 {
		t.Fatalf("pcap EOF must not invent a response or status: %+v", missing)
	}
	rows := make(map[string]*api.Entry)
	for len(rows) < 2 {
		batch, _ := readBatch(t, compact)
		for _, row := range batch.Entries {
			rows[row.ID] = row
		}
	}
	if row := rows[missing[0].ID]; row == nil || !row.Compact || !row.LatencyUnknown ||
		row.HTTP2 == nil || row.HTTP2.GRPC == nil || row.HTTP2.GRPC.Status != nil {
		t.Fatalf("compact cursor should keep unknown latency and omit unobserved terminal status: %+v", row)
	}
	if row := rows[ok[0].ID]; row == nil || row.LatencyUnknown || row.ElapsedMs != 15 {
		t.Fatalf("compact cursor lost measured latency: %+v", row)
	}
}

func writeH2CTestPCAP(t *testing.T, path string) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	pcap := pcapgo.NewWriter(f)
	if err := pcap.WriteFileHeader(65536, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	var seq = [2]uint32{100, 200}
	start := time.Now().Truncate(time.Millisecond)
	send := func(side, ms int, syn bool, payload []byte) {
		t.Helper()
		var macs = [2][]byte{{2, 0, 0, 0, 0, 1}, {2, 0, 0, 0, 0, 2}}
		var ips = [2][]byte{{192, 0, 2, 1}, {192, 0, 2, 2}}
		var ports = [2]layers.TCPPort{41000, 8080}
		eth := &layers.Ethernet{SrcMAC: macs[side], DstMAC: macs[1-side], EthernetType: layers.EthernetTypeIPv4}
		ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: ips[side], DstIP: ips[1-side]}
		tcp := &layers.TCP{SrcPort: ports[side], DstPort: ports[1-side], Seq: seq[side], SYN: syn, ACK: !syn || side == 1}
		seq[side] += uint32(len(payload))
		if syn {
			seq[side]++
		}
		if err := tcp.SetNetworkLayerForChecksum(ip); err != nil {
			t.Fatal(err)
		}
		buf := gopacket.NewSerializeBuffer()
		opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
		if err := gopacket.SerializeLayers(buf, opts, eth, ip, tcp, gopacket.Payload(payload)); err != nil {
			t.Fatal(err)
		}
		data := buf.Bytes()
		if err := pcap.WritePacket(gopacket.CaptureInfo{
			Timestamp: start.Add(time.Duration(ms) * time.Millisecond), CaptureLength: len(data), Length: len(data),
		}, data); err != nil {
			t.Fatal(err)
		}
	}
	var wire, block bytes.Buffer
	fr := http2.NewFramer(&wire, nil)
	write := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	head := func(id uint32, pairs ...string) {
		t.Helper()
		block.Reset()
		enc := hpack.NewEncoder(&block)
		for i := 0; i < len(pairs); i += 2 {
			write(enc.WriteField(hpack.HeaderField{Name: pairs[i], Value: pairs[i+1]}))
		}
		write(fr.WriteHeaders(http2.HeadersFrameParam{StreamID: id, EndHeaders: true, EndStream: true, BlockFragment: block.Bytes()}))
	}
	send(0, 0, true, nil)
	send(1, 1, true, nil)
	wire.WriteString(http2.ClientPreface)
	write(fr.WriteSettings())
	head(1, ":method", "POST", ":scheme", "http", ":path", "/test.Store/Get?ignored=private", "content-type", "application/grpc")
	send(0, 5, false, wire.Bytes())
	wire.Reset()
	head(3, ":method", "POST", ":scheme", "http", ":path", "/test.Store/Next", "content-type", "application/grpc")
	send(0, 6, false, wire.Bytes())
	wire.Reset()
	write(fr.WriteSettings())
	head(1, ":status", "200", "content-type", "application/grpc", "grpc-status", "0")
	send(1, 20, false, wire.Bytes())
}

func TestE2EHTTPStreamCompletionReplacesRowAndUpdatesLiveFilters(t *testing.T) {
	s := New(discardLogger(), Options{})
	ts := httptest.NewServer(s.handler())
	defer ts.Close()
	worker := dialWS(t, wsURL(ts.URL, "/ws/worker"), nil)
	defer worker.Close()
	all := dialWS(t, wsURL(ts.URL, "/ws"), nil)
	defer all.Close()
	openOnly := dialWS(t, wsURL(ts.URL, "/ws?filter="+url.QueryEscape(`http.response.bodyState == open`)), nil)
	defer openOnly.Close()
	compact := dialWS(t, wsURL(ts.URL, "/ws?view=compact"), nil)
	defer compact.Close()
	compactOpenOnly := dialWS(t, wsURL(ts.URL, "/ws?view=compact&filter="+url.QueryEscape(`http.response.bodyState == open`)), nil)
	defer compactOpenOnly.Close()
	waitFronts(t, s, 4)

	writeEnvelope(t, worker, api.Envelope{Type: api.MsgHello, Hello: &api.Hello{Node: "node-a"}})
	open := httpEntry("stream")
	open.Node, open.StatusCode = "node-a", 200
	open.Response.HTTP = &api.HTTPDetail{BodyState: api.HTTPBodyOpen, TTFBMs: 42, ObservedBytes: new(int64(0))}
	writeEnvelope(t, worker, api.Envelope{Type: api.MsgEntry, Entry: open})
	originalBatch, _ := readBatch(t, all)
	filteredBatch, _ := readBatch(t, openOnly)
	original, filtered := originalBatch.Entries, filteredBatch.Entries
	if len(original) != 1 || len(filtered) != 1 || !original[0].HTTPResponseOpen() || filtered[0].ID != open.ID {
		t.Fatalf("want the open row in both feeds, got %+v and %+v", original, filtered)
	}
	for _, viewer := range []*websocket.Conn{compact, compactOpenOnly} {
		batch, _ := readBatch(t, viewer)
		if batch.Count != 1 || len(batch.Entries) != 1 || !batch.Entries[0].HTTPResponseOpen() ||
			batch.Entries[0].Response.HTTP.TTFBMs != 42 || batch.Entries[0].Response.HTTP.ObservedBytes != nil {
			t.Fatalf("want only open-state and TTFB on the compact row, got %+v", batch)
		}
		assertRow(t, batch.Entries[0])
	}
	final := *open
	final.ElapsedMs = 1234
	final.Response.Body = "event captured"
	final.Response.HTTP = &api.HTTPDetail{BodyState: api.HTTPBodyComplete, TTFBMs: 42, ObservedBytes: new(int64(14))}
	writeEnvelope(t, worker, api.Envelope{Type: api.MsgEntryBatch, HTTPUpdates: []*api.Entry{&final, &final}})
	updatedBatch, _ := readBatch(t, all)
	updated := updatedBatch.Entries
	if len(updated) != 1 || updated[0].ID != open.ID || updated[0].Seq != original[0].Seq ||
		updated[0].Rev != 1 || updated[0].HTTPResponseOpen() || !updated[0].HTTPStreamRevision || updated[0].ElapsedMs != 1234 {
		t.Fatalf("want one same-sequence correction, got %+v", updated)
	}
	ref := api.EntryRef{ID: open.ID, Seq: original[0].Seq, Rev: 1}
	if batch, _ := readBatch(t, openOnly); len(batch.Entries) != 0 || len(batch.RemovedIDs) != 1 ||
		batch.RemovedIDs[0] != open.ID || len(batch.Retracted) != 1 || batch.Retracted[0] != ref {
		t.Fatalf("open-only subscriber should remove the completed entry, got %+v", batch)
	}
	batch, _ := readBatch(t, compact)
	if batch.Count != 1 || batch.Captures == nil || *batch.Captures != 0 || len(batch.Entries) != 1 ||
		batch.Entries[0].Rev != 1 || !batch.Entries[0].HTTPStreamRevision ||
		batch.Entries[0].Seq != original[0].Seq || batch.Entries[0].ElapsedMs != 1234 ||
		batch.Entries[0].Response.HTTP.BodyState != api.HTTPBodyComplete || batch.Entries[0].Response.HTTP.TTFBMs != 42 {
		t.Fatalf("want a same-sequence compact completion, got %+v", batch)
	}
	assertRow(t, batch.Entries[0])
	if batch, _ := readBatch(t, compactOpenOnly); batch.Count != 0 || len(batch.Entries) != 0 ||
		len(batch.RemovedIDs) != 1 || batch.RemovedIDs[0] != open.ID || len(batch.Retracted) != 1 || batch.Retracted[0] != ref {
		t.Fatalf("compact open-only subscriber should retract the completed entry, got %+v", batch)
	}
	replayed := dialWS(t, wsURL(ts.URL, "/ws?view=compact"), nil)
	defer replayed.Close()
	if replay, _ := readBatch(t, replayed); replay.Captures == nil || *replay.Captures != 0 ||
		len(replay.Entries) != 1 || !replay.Entries[0].HTTPStreamRevision ||
		replay.Entries[0].Response.HTTP.BodyState != api.HTTPBodyComplete || replay.Entries[0].Response.Body != "" {
		t.Fatalf("compact replay did not use the completed revision, got %+v", replay)
	}
	readAPI := func(path string, value any) {
		t.Helper()
		res, err := ts.Client().Get(ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if err := json.NewDecoder(res.Body).Decode(value); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
	}
	var stats api.Stats
	readAPI("/api/stats", &stats)
	if stats.TotalEntries != 1 {
		t.Errorf("stream was counted %d times in stats", stats.TotalEntries)
	}
	var summary summaryResponse
	readAPI("/api/summary?groupBy=protocol", &summary)
	if len(summary.Groups) != 1 || summary.Groups[0].Count != 1 {
		t.Errorf("want one call in summary, got %+v", summary.Groups)
	}
	var entries []api.Entry
	readAPI("/api/entries?filter="+url.QueryEscape(`http.response.bodyState == complete`), &entries)
	if len(entries) != 1 || entries[0].Response.Body != final.Response.Body {
		t.Errorf("REST needs the final body only: %+v", entries)
	}
	var detail api.Entry
	readAPI("/api/entry/"+open.ID, &detail)
	if detail.Compact || !detail.HTTPStreamRevision || detail.Response.Body != final.Response.Body ||
		detail.Seq != original[0].Seq || detail.Response.HTTP.ObservedBytes == nil || *detail.Response.HTTP.ObservedBytes != 14 {
		t.Fatalf("full detail lost the completed body or its metadata: %+v", detail)
	}
}

func TestWorkerHandshakeRejectsInvalidSequence(t *testing.T) {
	tests := map[string][]api.Envelope{
		"missing node":       {{Type: api.MsgHello, Hello: &api.Hello{}}},
		"entry before hello": {{Type: api.MsgEntry, Entry: httpEntry("fixture")}},
		"stats before hello": {{Type: api.MsgWorkerStats, WorkerStats: &api.WorkerStats{Node: "node-a"}}},
		"repeated hello": {
			{Type: api.MsgHello, Hello: &api.Hello{Node: "node-a"}},
			{Type: api.MsgHello, Hello: &api.Hello{Node: "node-a"}},
		},
	}
	for name, frames := range tests {
		t.Run(name, func(t *testing.T) {
			s := New(discardLogger(), Options{})
			ts := httptest.NewServer(s.handler())
			defer ts.Close()
			c := dialWS(t, wsURL(ts.URL, "/ws/worker"), nil)
			defer c.Close()
			for _, frame := range frames {
				writeEnvelope(t, c, frame)
			}
			_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
			if _, _, err := c.ReadMessage(); !websocket.IsCloseError(err, websocket.ClosePolicyViolation) {
				t.Fatalf("read = %v, want WebSocket policy violation", err)
			}
			waitFor(t, func() bool { return atomic.LoadInt32(&s.workerCount) == 0 }, "worker handler to unregister")
			for _, row := range s.workerSnapshot() {
				if row.Connected {
					t.Errorf("worker %q still connected after rejection", row.Node)
				}
			}
		})
	}
}

func TestWorkerReconnectKeepsReplacementConnected(t *testing.T) {
	s := New(discardLogger(), Options{})
	ts := httptest.NewServer(s.handler())
	defer ts.Close()

	connect := func(version string) *websocket.Conn {
		c := dialWS(t, wsURL(ts.URL, "/ws/worker"), nil)
		t.Cleanup(func() { _ = c.Close() })
		writeEnvelope(t, c, api.Envelope{Type: api.MsgHello, Hello: &api.Hello{Node: "node-a", Version: version}})
		waitFor(t, func() bool {
			rows := s.workerSnapshot()
			return len(rows) == 1 && rows[0].Connected && rows[0].Version == version
		}, "worker "+version+" to register")
		return c
	}
	closeWorker := func(c *websocket.Conn) {
		t.Helper()
		if err := c.Close(); err != nil {
			t.Fatal(err)
		}
	}

	old, current := connect("old"), connect("current")
	closeWorker(old)
	waitFor(t, func() bool { return atomic.LoadInt32(&s.workerCount) == 1 }, "old worker handler to return")
	if rows := s.workerSnapshot(); len(rows) != 1 || !rows[0].Connected || rows[0].Version != "current" {
		t.Fatalf("worker registry after stale disconnect = %+v, want current worker connected", rows)
	}

	closeWorker(current)
	waitFor(t, func() bool { return atomic.LoadInt32(&s.workerCount) == 0 }, "current worker handler to return")
	if rows := s.workerSnapshot(); len(rows) != 1 || rows[0].Connected {
		t.Fatalf("worker registry after current disconnect = %+v, want worker disconnected", rows)
	}
}

func TestE2EWorkerCaptureLiveMetric(t *testing.T) {
	s := New(discardLogger(), Options{})
	ts := httptest.NewServer(s.handler())
	defer ts.Close()
	worker := dialWS(t, wsURL(ts.URL, "/ws/worker"), nil)
	defer worker.Close()
	writeEnvelope(t, worker, api.Envelope{Type: api.MsgHello, Hello: &api.Hello{Node: "node-a"}})

	wantMetrics := func(connected, captureLive int) {
		t.Helper()
		waitFor(t, func() bool {
			res, err := ts.Client().Get(ts.URL + "/metrics")
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			data, err := io.ReadAll(res.Body)
			if err != nil {
				t.Fatal(err)
			}
			return res.StatusCode == http.StatusOK &&
				strings.Contains(string(data), fmt.Sprintf("k8shark_worker_connected{node=%q} %d\n", "node-a", connected)) &&
				strings.Contains(string(data), fmt.Sprintf("k8shark_worker_capture_live{node=%q} %d\n", "node-a", captureLive))
		}, fmt.Sprintf("worker metrics connected=%d capture_live=%d", connected, captureLive))
	}
	report := func(live bool) {
		writeEnvelope(t, worker, api.Envelope{Type: api.MsgWorkerStats, WorkerStats: &api.WorkerStats{
			Node: "node-a", CaptureLive: live, CapturePaused: !live,
		}})
	}
	report(true)
	wantMetrics(1, 1)
	report(false)
	wantMetrics(1, 0)
	report(true)
	wantMetrics(1, 1)
	_ = worker.Close()
	wantMetrics(0, 0)
}

// TestE2EWorkerToFrontRoundTrip drives worker -> hub -> front over real
// WebSockets: the front, subscribed with a server-side filter, must receive
// only the matching entries; the REST snapshot must show all of them; the
// registry must show the worker; and a POST /api/workers/capture command must
// reach the worker. Auth is enabled to also cover both token paths (Bearer
// header for the worker, ?token= for the browser-style front WS).
func TestE2EWorkerToFrontRoundTrip(t *testing.T) {
	const token = "e2e-secret"
	s := New(discardLogger(), Options{APIToken: token})
	ts := httptest.NewServer(s.handler())
	defer ts.Close()

	bearer := http.Header{"Authorization": {"Bearer " + token}}

	// --- worker connects and identifies itself ---
	worker := dialWS(t, wsURL(ts.URL, "/ws/worker"), bearer)
	defer worker.Close()
	writeEnvelope(t, worker, api.Envelope{Type: api.MsgHello, Hello: &api.Hello{Node: "node-a", Version: "test"}})

	// The registry row is written on the hub's read goroutine; poll briefly.
	waitFor(t, func() bool {
		for _, wi := range s.workerSnapshot() {
			if wi.Node == "node-a" && wi.Connected {
				return true
			}
		}
		return false
	}, "worker to register as connected")

	// --- front subscribes with a server-side filter (http only) ---
	frontQ := url.Values{"filter": {`protocol == "http"`}, "token": {token}}
	front := dialWS(t, wsURL(ts.URL, "/ws?"+frontQ.Encode()), nil)
	defer front.Close()
	// On connect the front is sent a stats frame (history is empty here).
	if env := readEnvelope(t, front); env.Type != api.MsgStats {
		t.Fatalf("first front frame type = %q, want %q", env.Type, api.MsgStats)
	}

	// --- worker pushes three entries: two http (match), one redis (filtered) ---
	writeEnvelope(t, worker, api.Envelope{Type: api.MsgEntry, Entry: httpEntry("h1")})
	writeEnvelope(t, worker, api.Envelope{Type: api.MsgEntry, Entry: &api.Entry{
		ID: "r1", Protocol: api.ProtocolRedis, Timestamp: time.Now(), Status: "success",
		Request: api.Payload{Command: "GET k"},
	}})
	writeEnvelope(t, worker, api.Envelope{Type: api.MsgEntry, Entry: httpEntry("h2")})

	// The front must receive exactly the two http entries, in order, and never
	// the redis one (server-side filtered out before fan-out). Live entries
	// arrive as MsgEntryBatch frames (HUB-4 coalesces the fan-out); how the
	// two entries split across batches depends on timing, so collect until
	// both are seen.
	var got []string
	for len(got) < 2 {
		env := readEnvelope(t, front)
		if env.Type != api.MsgEntryBatch { // stats frames may interleave; ignore
			continue
		}
		for _, e := range env.Entries {
			if e.Protocol != api.ProtocolHTTP {
				t.Fatalf("front received a non-http entry despite the filter: %+v", e)
			}
			got = append(got, e.ID)
		}
	}
	if got[0] != "h1" || got[1] != "h2" {
		t.Errorf("front entry IDs = %v, want [h1 h2]", got)
	}

	// --- REST snapshot sees all three (unfiltered), newest first ---
	all := getEntries(t, ts.URL, token, "")
	if len(all) != 3 {
		t.Fatalf("/api/entries returned %d entries, want 3", len(all))
	}
	// A filtered REST query must match the live filter's behavior.
	httpOnly := getEntries(t, ts.URL, token, `protocol == "http"`)
	if len(httpOnly) != 2 {
		t.Errorf("/api/entries?filter=http returned %d, want 2", len(httpOnly))
	}

	// --- hub -> worker command round-trip: pause capture ---
	body := strings.NewReader(`{"node":"node-a","paused":true}`)
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/workers/capture", body)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST /api/workers/capture: %v", err)
	}
	var sent struct {
		Sent int `json:"sent"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&sent)
	resp.Body.Close()
	if sent.Sent != 1 {
		t.Errorf("capture command reached %d workers, want 1", sent.Sent)
	}
	// The worker must actually receive the command frame.
	cmd := readEnvelope(t, worker)
	if cmd.Type != api.MsgWorkerCommand || cmd.WorkerCommand == nil || !cmd.WorkerCommand.Paused {
		t.Errorf("worker command = %+v, want MsgWorkerCommand paused=true", cmd)
	}
}

// TestE2EBadTokenRejected confirms the WS endpoints enforce the API token: a
// wrong token fails the upgrade rather than silently exposing captured traffic.
func TestE2EBadTokenRejected(t *testing.T) {
	s := New(discardLogger(), Options{APIToken: "right"})
	ts := httptest.NewServer(s.handler())
	defer ts.Close()

	_, resp, err := websocket.DefaultDialer.Dial(wsURL(ts.URL, "/ws/worker"),
		http.Header{"Authorization": {"Bearer wrong"}})
	if err == nil {
		t.Fatal("dial with a wrong token succeeded, want rejection")
	}
	if resp == nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong-token upgrade status = %v, want 401", resp)
	}
}

// getEntries GETs /api/entries with an optional filter and decodes the array.
func getEntries(t *testing.T, base, token, filter string) []api.Entry {
	t.Helper()
	u := base + "/api/entries"
	if filter != "" {
		u += "?filter=" + url.QueryEscape(filter)
	}
	req, _ := http.NewRequest(http.MethodGet, u, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", u, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s: status %d", u, resp.StatusCode)
	}
	var entries []api.Entry
	if err := json.NewDecoder(resp.Body).Decode(&entries); err != nil {
		t.Fatalf("decode entries: %v", err)
	}
	return entries
}

// waitFor polls cond up to ~2s, failing the test with what if it never holds.
func waitFor(t *testing.T, cond func() bool, what string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// TestReplayHistoryChunksChronological: HUB-4 replays history as chunked
// MsgEntryBatch frames assembled from the store's cached JSON. 250 entries
// must arrive as 3 frames (100+100+50) whose concatenated entries are in
// strict chronological order.
func TestReplayHistoryChunksChronological(t *testing.T) {
	s := New(discardLogger(), Options{})
	for i := 0; i < 250; i++ {
		s.store.add(httpEntry(fmt.Sprintf("e%03d", i)))
	}
	c := &frontClient{send: make(chan []byte, 16)}
	s.replayHistory(c, nil)
	close(c.send)

	var ids []string
	frames := 0
	for b := range c.send {
		var env api.Envelope
		if err := json.Unmarshal(b, &env); err != nil {
			t.Fatalf("frame %d is not valid JSON: %v", frames, err)
		}
		if env.Type != api.MsgEntryBatch {
			t.Fatalf("frame type = %q, want %q", env.Type, api.MsgEntryBatch)
		}
		frames++
		for _, e := range env.Entries {
			ids = append(ids, e.ID)
		}
	}
	if frames != 3 {
		t.Errorf("frames = %d, want 3 (250 entries chunked by %d)", frames, replayBatchSize)
	}
	if len(ids) != 250 || ids[0] != "e000" || ids[len(ids)-1] != "e249" {
		t.Fatalf("got %d ids, first %q last %q; want 250, e000..e249", len(ids), ids[0], ids[len(ids)-1])
	}
	for i := 1; i < len(ids); i++ {
		if ids[i-1] >= ids[i] {
			t.Fatalf("chronological order breaks at %d: %s >= %s", i, ids[i-1], ids[i])
		}
	}
}

// TestConnectSnapshotBeforeRegisterAvoidsDuplicate is a regression test for a
// hub-side race that showed up in the UI as duplicate ("ghost") rows right
// after a page reload: store.add() always runs before broadcast() (see the
// MsgEntry handler in server.go), so a client that gets registered into
// s.frontClients *before* its history snapshot is taken can have an entry
// land in the gap and be delivered twice — once in the snapshot, once again
// via the live broadcast flush now that it's registered. handleFront and
// frontReader's filter-swap handler now snapshot first and register/switch
// c.pred after, closing that window. This drives the same primitives by hand
// (flushing on demand instead of waiting out the real 30ms timer) to place an
// entry's broadcast() call exactly in that gap and assert it isn't
// duplicated, plus that ordinary post-registration live delivery still
// works.
func TestConnectSnapshotBeforeRegisterAvoidsDuplicate(t *testing.T) {
	s := New(discardLogger(), Options{})
	c := &frontClient{send: make(chan []byte, 16)}

	// e1 is already in the store by the time the snapshot is taken.
	e1 := httpEntry("e1")
	raw1 := s.store.add(e1)
	s.replayHistory(c, nil) // mirrors handleFront: snapshot before registering

	// Its broadcast() call (made by the worker-ingest goroutine, independent
	// of handleFront's timing) lands in the gap between the snapshot above
	// and registration below — the exact window this fix narrows.
	s.broadcast(e1, raw1)

	s.mu.Lock()
	s.frontClients[c] = struct{}{}
	s.mu.Unlock()

	s.flushBroadcast() // simulate the 30ms timer firing

	// e2 arrives normally, after c is registered: ordinary live delivery.
	e2 := httpEntry("e2")
	raw2 := s.store.add(e2)
	s.broadcast(e2, raw2)
	s.flushBroadcast()

	close(c.send)
	var ids []string
	for b := range c.send {
		var env api.Envelope
		if err := json.Unmarshal(b, &env); err != nil {
			t.Fatalf("decode frame: %v", err)
		}
		for _, e := range env.Entries {
			ids = append(ids, e.ID)
		}
	}
	if len(ids) != 2 || ids[0] != "e1" || ids[1] != "e2" {
		t.Fatalf("got ids %v, want exactly one delivery each of [e1 e2]", ids)
	}
}

// TestE2EReplayArrivesAsBatches: a front connecting after traffic exists gets
// the history over the real WebSocket as MsgEntryBatch frames.
func TestE2EReplayArrivesAsBatches(t *testing.T) {
	s := New(discardLogger(), Options{})
	ts := httptest.NewServer(s.handler())
	defer ts.Close()

	for i := 0; i < 5; i++ {
		e := httpEntry(fmt.Sprintf("h%d", i))
		raw := s.store.add(e)
		s.broadcast(e, raw) // no front clients yet: fast-path no-op
	}

	front := dialWS(t, wsURL(ts.URL, "/ws"), nil)
	defer front.Close()

	var ids []string
	for len(ids) < 5 {
		env := readEnvelope(t, front)
		if env.Type != api.MsgEntryBatch { // the initial stats frame interleaves
			continue
		}
		for _, e := range env.Entries {
			ids = append(ids, e.ID)
		}
	}
	for i, id := range ids {
		if want := fmt.Sprintf("h%d", i); id != want {
			t.Fatalf("replay ids = %v, want chronological h0..h4", ids)
		}
	}
}

func TestE2EHubStartStats(t *testing.T) {
	first := New(discardLogger(), Options{})
	first.ingest(httpEntry("replayed"))
	firstServer := httptest.NewServer(first.handler())
	defer firstServer.Close()

	readStart := func(serverURL string, wantReplay bool) time.Time {
		t.Helper()
		front := dialWS(t, wsURL(serverURL, "/ws"), nil)
		defer front.Close()
		env := readEnvelope(t, front)
		if env.Type != api.MsgStats || env.Stats == nil || env.Stats.HubStartedAt == nil || env.Stats.HubStartedAt.IsZero() {
			t.Fatalf("first front frame did not identify this hub instance: %+v", env)
		}
		if wantReplay {
			replay := readEnvelope(t, front)
			if replay.Type != api.MsgEntryBatch || len(replay.Entries) != 1 || replay.Entries[0].ID != "replayed" {
				t.Fatalf("expected the retained row after the startup boundary, got %+v", replay)
			}
		}
		return *env.Stats.HubStartedAt
	}

	start := readStart(firstServer.URL, true)
	if reconnect := readStart(firstServer.URL, true); !reconnect.Equal(start) {
		t.Fatalf("same hub changed its start time from %s to %s", start, reconnect)
	}
	replacement := New(discardLogger(), Options{})
	replacementServer := httptest.NewServer(replacement.handler())
	defer replacementServer.Close()
	if restarted := readStart(replacementServer.URL, false); restarted.Equal(start) {
		t.Fatalf("different hub reused the start time %s", start)
	}

	w := httptest.NewRecorder()
	first.handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/stats", nil))
	var stats api.Stats
	if err := json.Unmarshal(w.Body.Bytes(), &stats); err != nil {
		t.Fatalf("decode stats response: %v", err)
	}
	if w.Code != http.StatusOK || stats.HubStartedAt == nil || !stats.HubStartedAt.Equal(start) {
		t.Fatalf("REST stats did not identify the same hub: HTTP %d, %s", w.Code, w.Body)
	}
}

func TestE2EFrontRetriesWhenInitialStatsCannotBeQueued(t *testing.T) {
	s := New(discardLogger(), Options{})
	s.ingest(httpEntry("replayed"))
	s.frontBytes.Store(frontSharedQueueBytes)
	ts := httptest.NewServer(s.handler())
	defer ts.Close()

	front := dialWS(t, wsURL(ts.URL, "/ws"), nil)
	defer front.Close()
	if err := front.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := front.ReadMessage(); !websocket.IsCloseError(err, websocket.CloseTryAgainLater) {
		t.Fatalf("expected retryable close instead of replay without initial stats, got %v", err)
	}
}

// TestE2EWorkerEntryBatchIngest covers the worker->hub batching hop: a single
// MsgEntryBatch frame must be indistinguishable from the same entries arriving
// as individual MsgEntry frames — every entry enriched, stored, sequenced and
// fanned out, and the worker's registry row credited for all of them.
func TestE2EWorkerEntryBatchIngest(t *testing.T) {
	s := New(discardLogger(), Options{})
	ts := httptest.NewServer(s.handler())
	defer ts.Close()

	worker := dialWS(t, wsURL(ts.URL, "/ws/worker"), nil)
	defer worker.Close()
	writeEnvelope(t, worker, api.Envelope{Type: api.MsgHello, Hello: &api.Hello{Node: "node-b", Version: "test"}})
	waitFor(t, func() bool {
		for _, wi := range s.workerSnapshot() {
			if wi.Node == "node-b" && wi.Connected {
				return true
			}
		}
		return false
	}, "worker to register as connected")

	front := dialWS(t, wsURL(ts.URL, "/ws"), nil)
	defer front.Close()
	if env := readEnvelope(t, front); env.Type != api.MsgStats {
		t.Fatalf("first front frame type = %q, want %q", env.Type, api.MsgStats)
	}

	batch := []*api.Entry{httpEntry("b1"), httpEntry("b2"), httpEntry("b3")}
	batch[0].Node = "different-node"
	writeEnvelope(t, worker, api.Envelope{Type: api.MsgEntryBatch, Entries: batch})

	// All three must reach the front, oldest first.
	var got []string
	for len(got) < 3 {
		env := readEnvelope(t, front)
		if env.Type != api.MsgEntryBatch {
			continue // stats frames may interleave
		}
		for _, e := range env.Entries {
			got = append(got, e.ID)
		}
	}
	if got[0] != "b1" || got[1] != "b2" || got[2] != "b3" {
		t.Errorf("front entry IDs = %v, want [b1 b2 b3]", got)
	}

	// All three must be in the store, and Seq must have been assigned per
	// entry (the batch is not one unit as far as the ring buffer is concerned).
	all := getEntries(t, ts.URL, "", "")
	if len(all) != 3 {
		t.Fatalf("/api/entries returned %d entries, want 3", len(all))
	}
	seqs := map[int64]bool{}
	for _, e := range all {
		if e.Node != "node-b" {
			t.Errorf("entry %s attributed to %q, want node-b from hello", e.ID, e.Node)
		}
		if e.Seq == 0 {
			t.Errorf("entry %s has no Seq assigned", e.ID)
		}
		if seqs[e.Seq] {
			t.Errorf("duplicate Seq %d across batched entries", e.Seq)
		}
		seqs[e.Seq] = true
	}

	// The registry row is credited once per entry, not once per frame — this
	// is the bookkeeping that was hoisted out of the ingest loop.
	waitFor(t, func() bool {
		for _, wi := range s.workerSnapshot() {
			if wi.Node == "node-b" {
				return wi.Entries == 3
			}
		}
		return false
	}, "node-b to be credited with all 3 batched entries")
}
