package worker

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/gorilla/websocket"
	"github.com/pablocolson/k8shark/internal/capturescope"
	"github.com/pablocolson/k8shark/pkg/api"
)

func TestTargetedWorkerRenewsOnlyCachedScope(t *testing.T) {
	ip := netip.MustParseAddr("10.1.0.1")
	var badReply atomic.Bool
	hub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(capturescope.GenerationHeader) != "current" {
			_ = json.NewEncoder(w).Encode(capturescope.Snapshot{Generation: "current", ValidMillis: 10000, IPs: []netip.Addr{ip}})
			return
		}
		generation := "current"
		if badReply.Load() {
			generation = "unexpected"
		}
		w.Header().Set(capturescope.GenerationHeader, generation)
		w.Header().Set(capturescope.LeaseMillisHeader, "14000")
		w.WriteHeader(http.StatusNoContent)
	}))
	defer hub.Close()
	c := &workerScope{url: hub.URL, client: hub.Client()}
	old, err := c.poll(t.Context(), "")
	if err != nil || old.generation != "current" || !old.ips[ip] {
		t.Fatalf("full lease: %+v, %v", old, err)
	}
	c.lease.Store(old)
	renewed, err := c.poll(t.Context(), "")
	if err != nil || !renewed.ips[ip] || renewed.generation != old.generation || !renewed.expires.After(old.expires) {
		t.Fatalf("renewal: %+v, %v", renewed, err)
	}
	badReply.Store(true)
	if lease, err := c.poll(t.Context(), ""); err == nil || lease != nil {
		t.Fatalf("mismatched renewal was accepted: %+v, %v", lease, err)
	}
}

func scopePacket(t *testing.T, src, dst string) gopacket.Packet {
	t.Helper()
	var network gopacket.SerializableLayer
	var decoder gopacket.Decoder
	if netip.MustParseAddr(src).Is4() {
		network = &layers.IPv4{Version: 4, TTL: 64, SrcIP: net.ParseIP(src), DstIP: net.ParseIP(dst), Protocol: layers.IPProtocolUDP}
		decoder = layers.LayerTypeIPv4
	} else {
		network = &layers.IPv6{Version: 6, HopLimit: 64, SrcIP: net.ParseIP(src), DstIP: net.ParseIP(dst), NextHeader: layers.IPProtocolUDP}
		decoder = layers.LayerTypeIPv6
	}
	buf := gopacket.NewSerializeBuffer()
	udp := &layers.UDP{SrcPort: 40000, DstPort: 40001}
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true}, network, udp, gopacket.Payload("local test")); err != nil {
		t.Fatal(err)
	}
	pkt := gopacket.NewPacket(buf.Bytes(), decoder, gopacket.Default)
	pkt.Metadata().Timestamp = time.Now()
	return pkt
}

func TestTargetedPacketGate(t *testing.T) {
	for _, tc := range []struct {
		name, src, dst, selected string
		targeted                 bool
		want                     int
	}{
		{"default", "10.0.0.1", "10.0.0.2", "", false, 1},
		{"initial", "10.0.0.1", "10.0.0.2", "", true, 0},
		{"empty", "10.0.0.1", "10.0.0.2", "", true, 0},
		{"IPv4 source", "10.0.0.1", "10.0.0.2", "10.0.0.1", true, 1},
		{"IPv6 destination", "fd00::1", "fd00::2", "fd00::2", true, 1},
		{"unmatched", "10.0.0.1", "10.0.0.2", "10.0.0.3", true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newSink("", "", "n", discardLogger())
			p := newPipeline(s, "n", "", discardLogger())
			if tc.targeted {
				s.scope = &workerScope{}
			}
			if tc.name != "initial" && tc.targeted {
				ips := make(map[netip.Addr]bool)
				if tc.selected != "" {
					ips[netip.MustParseAddr(tc.selected)] = true
				}
				s.installScope(&scopeLease{generation: "a", expires: time.Now().Add(time.Second), ips: ips})
				p.scopeEpoch = s.scope.lease.Load().epoch
			}
			p.route(nil, scopePacket(t, tc.src, tc.dst))
			p.flushFlows(0)
			if got := len(s.ch); got != tc.want {
				t.Fatalf("got %d entries, want %d", got, tc.want)
			}
		})
	}
}

func TestTargetedScopeInvalidatesQueuedEntries(t *testing.T) {
	s := newSink("", "", "n", discardLogger())
	s.scope = &workerScope{}
	s.installScope(&scopeLease{generation: "first", expires: time.Now().Add(time.Second)})
	p := newPipeline(s, "n", "", discardLogger())
	p.scopeEpoch = s.scope.lease.Load().epoch
	p.emit(&api.Entry{})
	first := <-s.ch
	s.dequeued(first)
	p.emit(&api.Entry{})
	// The same endpoint IP may be captured again under a new pod UID.
	s.installScope(&scopeLease{generation: "reused", expires: time.Now().Add(time.Second)})
	p.emit(&api.Entry{})
	if len(s.ch) != 0 || s.queuedBytes.Load() != 0 {
		t.Fatal("rotation left stale entries or a stale byte charge")
	}
	if _, entries := s.assembleBatch(first); len(entries) != 0 {
		t.Fatal("retired first entry was batched")
	}
	p.scopeEpoch = s.scope.lease.Load().epoch
	p.emit(&api.Entry{})
	next := <-s.ch
	if !s.entryInScope(next) {
		t.Fatal("fresh entry was rejected")
	}
	s.installScope(nil)
	if s.entryInScope(next) {
		t.Fatal("entry remained eligible after inventory failure")
	}
}

func TestTargetedScopeLeaseExpiry(t *testing.T) {
	s := newSink("", "", "n", discardLogger())
	c := &workerScope{}
	s.scope = c
	now := time.Now()
	c.lease.Store(&scopeLease{generation: "a", epoch: 1, expires: now.Add(-time.Millisecond)})
	if c.lease.Load().allows(1, now) {
		t.Fatal("expired scope admitted entries")
	}
	s.installScope(&scopeLease{generation: "a", expires: now.Add(time.Second)})
	if c.lease.Load().allows(1, now) {
		t.Fatal("revision renewal after expiry reused stale flow state")
	}
}

func TestTargetedShutdownRevokesScopeAndRejectsLateRefresh(t *testing.T) {
	s := newSink("", "", "n", discardLogger())
	s.scope = &workerScope{}
	lease := func(generation string) *scopeLease {
		return &scopeLease{generation: generation, expires: time.Now().Add(time.Minute)}
	}
	s.installScope(lease("before"))
	entry := batchEntry("pending", 0)
	entry.CaptureEpoch = s.scope.lease.Load().epoch
	s.emit(entry)
	if e, ok := s.takeBatchEntry(entry); !ok {
		t.Fatal("expected queued entry to defer")
	} else {
		s.stashCarry(e)
	}
	s.emit(entry)

	s.closeScope()
	if s.installScope(lease("late-refresh")) {
		t.Fatal("late scope refresh reopened capture during shutdown")
	}
	if s.entryInScope(entry) || len(s.ch) != 0 || s.carry.Load() != nil || s.queuedBytes.Load() != 0 {
		t.Fatal("shutdown left stale entries or a usable lease")
	}
}

func TestTargetedScopeRefreshAndRouteDuringStalledWrite(t *testing.T) {
	writing, release := make(chan struct{}), make(chan struct{})
	s := sinkTestHub(t, func(conn *websocket.Conn) {
		if readSinkEntryStart(t, conn) {
			close(writing)
			<-release
		}
	})
	defer close(release)
	s.scope = &workerScope{}
	ip := netip.MustParseAddr("10.0.0.1")
	install := func(gen string) bool {
		return s.installScope(&scopeLease{generation: gen, expires: time.Now().Add(time.Minute), ips: map[netip.Addr]bool{ip: true}})
	}
	install("old")
	p := configuredPipeline(s, discardLogger(), Options{Node: "n"})
	p.scopeEpoch = s.scope.lease.Load().epoch
	conn := connectSinkForLargeWrite(t, s)
	defer conn.Close()
	e := batchEntry("in-flight", 2<<20)
	e.CaptureEpoch = p.scopeEpoch
	writeDone := make(chan error, 1)
	go func() { writeDone <- s.writeEntries(conn, e, time.Now().Add(sinkWriteTimeout)) }()
	select {
	case <-writing:
	case <-time.After(5 * time.Second):
		t.Fatal("hub did not receive the start of the write")
	}
	pkt := scopePacket(t, "10.0.0.1", "10.0.0.2")
	refreshed := make(chan int, 1)
	go func() {
		if install("old") {
			refreshed <- -1
			return
		}
		p.route(nil, pkt)
		p.flushFlows(0)
		refreshed <- len(s.ch)
	}()
	select {
	case n := <-refreshed:
		if n != 1 {
			t.Fatalf("same-generation refresh and route left %d queued entries", n)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("stalled write blocked scope refresh or packet routing")
	}
	select {
	case err := <-writeDone:
		t.Fatalf("same-generation refresh interrupted the write: %v", err)
	default:
	}
	install("new")
	select {
	case err := <-writeDone:
		if err == nil {
			t.Fatal("revoked frame completed its stalled write")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("scope rotation did not interrupt the stalled write")
	}
	if len(s.ch) != 0 || s.queuedBytes.Load() != 0 {
		t.Fatal("stale entries survived or were requeued after the failed write")
	}
}

func TestTargetedScopeRetiresReadersBeforeReusingBudget(t *testing.T) {
	s := newSink("", "", "n", discardLogger())
	s.scope = &workerScope{}
	s.installScope(&scopeLease{generation: "a", expires: time.Now().Add(time.Minute)})
	p := configuredPipeline(s, discardLogger(), Options{Node: "n", PendingBudgetBytes: 2 * pendingOverhead})
	p.scopeEpoch = s.scope.lease.Load().epoch
	a := newWorkerAssembler(p, &atomic.Int64{}, &atomic.Uint64{})
	entered, release := make(chan struct{}), make(chan struct{})
	p.scopeReaders.Go(func() {
		p.enqueueRequest(connTuple{}, api.ProtocolHTTP, api.Payload{Path: "/retired"}, api.Endpoint{}, api.Endpoint{})
		close(entered)
		<-release
	})
	<-entered
	if pendingBytesNow(p) == 0 {
		t.Fatal("test reader did not charge pending bytes")
	}
	s.installScope(&scopeLease{generation: "b", expires: time.Now().Add(time.Minute)})
	epoch := s.scope.lease.Load().epoch
	rotated := make(chan *pipeline, 1)
	go func() { rotated <- rotateScopePipeline(p, a, epoch) }()
	select {
	case <-rotated:
		close(release)
		t.Fatal("new pipeline started before the old reader finished")
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	select {
	case next := <-rotated:
		if pendingBytesNow(p) != 0 || next.pendingBudget != 2*pendingOverhead {
			t.Fatal("cutover retained old charges or changed the configured budget")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("retirement did not finish")
	}
}

func TestTargetedScopeKeepsEntryIDsAcrossGenerations(t *testing.T) {
	received := make(chan api.Envelope, 2)
	s := sinkTestHub(t, func(conn *websocket.Conn) {
		for i := 0; i < 3; i++ {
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
	c, err := s.connect(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	p := configuredPipeline(s, discardLogger(), Options{Node: "n"})
	ip := netip.MustParseAddr("10.0.0.1")
	retained := make(map[string]*api.Entry)
	for _, gen := range []string{"a", "b"} {
		s.installScope(&scopeLease{generation: gen, expires: time.Now().Add(time.Minute), ips: map[netip.Addr]bool{ip: true}})
		a := newWorkerAssembler(p, &atomic.Int64{}, &atomic.Uint64{})
		p = rotateScopePipeline(p, a, s.scope.lease.Load().epoch)
		p.route(nil, scopePacket(t, "10.0.0.1", "10.0.0.2"))
		p.flushFlows(0)
		select {
		case e := <-s.ch:
			s.dequeued(e)
			if err := s.writeEntries(c, e, time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
		default:
			t.Fatal("no entry from current pipeline")
		}
		select {
		case env := <-received:
			if env.CaptureGeneration != gen || env.Entry == nil || env.Entry.ID == "" {
				raw, _ := json.Marshal(env)
				t.Fatalf("unexpected worker frame: %s", raw)
			}
			retained[env.Entry.ID] = env.Entry
		case <-time.After(2 * time.Second):
			t.Fatal("hub did not receive frame")
		}
	}
	if len(retained) != 2 {
		t.Fatal("new generation reused a retained entry ID")
	}
}

func TestTargetedCaptureRejectsAlternateInputs(t *testing.T) {
	for _, opts := range []Options{{Demo: true}, {PcapFile: "test.pcap"}, {EnableTLS: true}, {EnableGoTLS: true}} {
		t.Run(fmt.Sprintf("%+v", opts), func(t *testing.T) {
			opts.Targeted = true
			if err := Run(t.Context(), discardLogger(), opts); err == nil {
				t.Fatal("accepted unsupported targeted capture input")
			}
		})
	}
}
