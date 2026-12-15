package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/gopacket/layers"
	"github.com/gorilla/websocket"
	"github.com/pablocolson/k8shark/internal/config"
	"github.com/pablocolson/k8shark/pkg/api"
)

func budgetPipeline(limit int64) (*pipeline, *sink) {
	s := newSink("", "", "n", discardLogger())
	p := newPipeline(s, "n", "", discardLogger())
	p.pendingBudget = limit
	return p, s
}

func pendingBytesNow(p *pipeline) int64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.pendingBytes
}

func budgetConn(port int) connID {
	return connID{srcIP: "10.0.0.1", dstIP: "10.0.0.2", srcPort: port, dstPort: 80}
}

func budgetRequest(p *pipeline, c connID, path string, body int) {
	src, dst := c.endpoints()
	p.enqueueRequest(c.key(), api.ProtocolHTTP,
		api.Payload{Summary: path, Body: strings.Repeat("x", body)}, src, dst)
}

func budgetReply(p *pipeline, c connID, summary string) {
	p.completeResponse(c.responseFlow(api.ProtocolHTTP), api.Payload{Summary: summary}, 200, "success", time.Time{})
}

// A request that does not fit unpairs its whole connection: pairing the later
// replies against what was queued would shift them onto the wrong requests.
func TestPendingBudgetQuarantinesConnection(t *testing.T) {
	p, s := budgetPipeline(3 * (pendingOverhead + 1100))
	a, b := budgetConn(40000), budgetConn(40001)
	p.addPairingStream(a.key(), true)
	p.addPairingStream(b.key(), true)

	budgetRequest(p, a, "/a1", 1000)
	budgetRequest(p, a, "/a2", 1000)
	budgetRequest(p, b, "/b1", 1000)
	if got := drain(s); len(got) != 0 {
		t.Fatalf("emitted %d entries within budget", len(got))
	}
	budgetRequest(p, a, "/a3", 1000)

	got := drain(s)
	if len(got) != 3 {
		t.Fatalf("got %d entries, want the connection's three requests unpaired", len(got))
	}
	for i, e := range got {
		if want := []string{"/a1", "/a2", "/a3"}[i]; e.Request.Summary != want ||
			e.Pairing != api.PairingUnpairedRequest || e.PairingReason != pairingBudget {
			t.Errorf("entry %d = %q %q %q", i, e.Request.Summary, e.Pairing, e.PairingReason)
		}
	}
	if drops := s.pendingBudgetDrops.Load(); drops != 1 {
		t.Errorf("pendingBudgetDrops = %d, want 1", drops)
	}

	// The connection stays unpaired even though bytes are free again.
	budgetRequest(p, a, "/a4", 0)
	budgetReply(p, a, "reply")
	got = drain(s)
	if len(got) != 2 || got[0].Pairing != api.PairingUnpairedRequest ||
		got[1].Pairing != api.PairingUnpairedResponse || got[1].PairingReason != pairingBudget {
		t.Fatalf("after quarantine = %+v, want one unpaired request and one unpaired response", got)
	}

	// The other connection is untouched and releases its charge when paired.
	budgetReply(p, b, "b-reply")
	got = drain(s)
	if len(got) != 1 || got[0].Pairing != "" || got[0].Request.Summary != "/b1" {
		t.Fatalf("unaffected connection = %+v, want /b1 paired", got)
	}
	if n := pendingBytesNow(p); n != 0 {
		t.Errorf("pendingBytes = %d after everything left the queues, want 0", n)
	}
	if hw := s.pendingHighWater.Load(); hw == 0 || hw > uint64(p.pendingBudget) {
		t.Errorf("high water = %d, want within (0, %d]", hw, p.pendingBudget)
	}
}

// HTTP reserves its slot before reading the body, so the budget can also run
// out when the body arrives.
func TestPendingBudgetExceededByHTTPBody(t *testing.T) {
	p, s := budgetPipeline(2048)
	p.rawCap = -1
	rNet, rTr, sNet, sTr := flows(40000, 80)
	key := connKey(rNet, rTr)
	p.addPairingStream(key, true)

	body := strings.Repeat("x", 4000)
	p.consumeHTTP(rNet, rTr, strings.NewReader("POST /big HTTP/1.1\r\nHost: h\r\nContent-Length: 4000\r\n\r\n"+body))
	p.consumeHTTP(sNet, sTr, strings.NewReader("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"))

	got := drain(s)
	if len(got) != 2 {
		t.Fatalf("got %d entries, want the request and the response apart", len(got))
	}
	if got[0].Request.Path != "/big" || got[0].Request.Body != body ||
		got[0].Pairing != api.PairingUnpairedRequest || got[0].PairingReason != pairingBudget {
		t.Errorf("request = %q %q %q", got[0].Request.Path, got[0].Pairing, got[0].PairingReason)
	}
	if got[1].Pairing != api.PairingUnpairedResponse || got[1].PairingReason != pairingBudget {
		t.Errorf("response = %q %q, want unpaired for the budget", got[1].Pairing, got[1].PairingReason)
	}
	if n := pendingBytesNow(p); n != 0 {
		t.Errorf("pendingBytes = %d, want 0", n)
	}
}

// Every way a request can leave a pairing map must give its bytes back, or the
// budget would shrink for the life of the process.
func TestPendingBudgetReleasedOnEveryExit(t *testing.T) {
	question := layers.DNSQuestion{Name: []byte("a.local"), Type: layers.DNSTypeA, Class: layers.DNSClassIN}
	client, server := api.Endpoint{IP: "10.0.0.1", Port: 5000}, api.Endpoint{IP: "10.0.0.53", Port: 53}
	query := func(p *pipeline, id uint16) {
		p.dnsQuery(client, server, "udp", &layers.DNS{ID: id, Questions: []layers.DNSQuestion{question}}, []byte("raw"), time.Now())
	}
	answer := func(p *pipeline, id uint16) {
		p.dnsResponse(client, server, "udp", &layers.DNS{ID: id, QR: true, Questions: []layers.DNSQuestion{question}}, []byte("raw"), time.Now())
	}
	key := budgetConn(40000).key()
	mongo := func(p *pipeline, id int32) {
		p.mongoStore(key, id, mongoPendingFor("find", "users", "shop", client, server, nil, time.Now()))
	}
	kafka := func(p *pipeline, id int32) {
		p.kafkaStore(key, id, &kafkaPending{topic: "orders", ts: time.Now()})
	}
	age := func(p *pipeline) {
		old := time.Now().Add(-time.Hour)
		p.mu.Lock()
		defer p.mu.Unlock()
		for _, cs := range p.conns {
			for _, r := range cs.reqs {
				r.ts = old
			}
		}
		for _, d := range p.dns {
			d.ts = old
		}
		for _, m := range p.mongo {
			m.ts = old
		}
		for _, k := range p.kafka {
			k.ts = old
		}
	}

	for name, run := range map[string]func(*pipeline){
		"fifo paired": func(p *pipeline) {
			budgetRequest(p, budgetConn(40000), "/", 100)
			budgetReply(p, budgetConn(40000), "ok")
		},
		"mysql reply": func(p *pipeline) {
			reqNet, reqTr, respNet, respTr := flows(40000, mysqlPort)
			p.consumeStream(reqNet, reqTr, bytes.NewReader(comQueryPacket("UPDATE t SET x=1")))
			p.consumeStream(respNet, respTr, bytes.NewReader(mysqlReplies([]byte{0, 3, 0, 2, 0, 0, 0})))
		},
		"postgres failed cycle": func(p *pipeline) {
			reqNet, reqTr, respNet, respTr := flows(40000, pgPort)
			req := bytes.Join([][]byte{
				pgMsg('B', pgBindPayload("bad", "missing", nil)),
				pgMsg('E', []byte("bad\x00\x00\x00\x00\x00")),
				pgMsg('S', nil),
			}, nil)
			resp := append(pgMsg('E', []byte("SERROR\x00C26000\x00Mmissing statement\x00\x00")), pgMsg('Z', []byte("I"))...)
			p.consumePostgres(reqNet, reqTr, bytes.NewReader(req), true)
			p.consumePostgres(respNet, respTr, bytes.NewReader(resp), false)
		},
		"fifo lost segment": func(p *pipeline) { budgetRequest(p, budgetConn(40000), "/", 100); p.purgePending(key) },
		"fifo expired":      func(p *pipeline) { budgetRequest(p, budgetConn(40000), "/", 100); age(p); p.gc() },
		"fifo map eviction": func(p *pipeline) { p.maxPending = 0; budgetRequest(p, budgetConn(40000), "/", 100) },
		"dns answered":      func(p *pipeline) { query(p, 1); answer(p, 1) },
		"dns expired":       func(p *pipeline) { query(p, 1); age(p); p.gc() },
		"dns evicted":       func(p *pipeline) { p.maxPending = 0; query(p, 1) },
		"mongo answered":    func(p *pipeline) { mongo(p, 1); p.mongoComplete(key, 1, true, "", nil, time.Now()) },
		"mongo id reused":   func(p *pipeline) { mongo(p, 1); mongo(p, 1); p.mongoComplete(key, 1, true, "", nil, time.Now()) },
		"mongo expired":     func(p *pipeline) { mongo(p, 1); age(p); p.gc() },
		"mongo evicted":     func(p *pipeline) { p.maxPending = 0; mongo(p, 1) },
		"kafka answered":    func(p *pipeline) { kafka(p, 1); p.kafkaComplete(key, 1, nil, nil, time.Now()) },
		"kafka id reused":   func(p *pipeline) { kafka(p, 1); kafka(p, 1); p.kafkaComplete(key, 1, nil, nil, time.Now()) },
		"kafka expired":     func(p *pipeline) { kafka(p, 1); age(p); p.gc() },
		"kafka evicted":     func(p *pipeline) { p.maxPending = 0; kafka(p, 1) },
	} {
		t.Run(name, func(t *testing.T) {
			p, _ := budgetPipeline(config.DefaultPendingBudgetBytes)
			run(p)
			if n := pendingBytesNow(p); n != 0 {
				t.Errorf("pendingBytes = %d, want 0", n)
			}
		})
	}
}

// DNS pairs by transaction id. A refused query is reported as unpaired, never
// as "no reply", and no reply may then attach to another query with its id.
func TestPendingBudgetRefusesDNSQuery(t *testing.T) {
	p, s := budgetPipeline(config.DefaultPendingBudgetBytes)
	question := func(name string) []layers.DNSQuestion {
		return []layers.DNSQuestion{{Name: []byte(name), Type: layers.DNSTypeA, Class: layers.DNSClassIN}}
	}
	client, server := api.Endpoint{IP: "10.0.0.1", Port: 5000}, api.Endpoint{IP: "10.0.0.53", Port: 53}
	query := func(name string) {
		p.dnsQuery(client, server, "udp", &layers.DNS{ID: 7, Questions: question(name)}, nil, time.Now())
	}

	query("first.local")
	p.pendingBudget = 1 // nothing else fits
	query("second.local")
	got := drain(s)
	if len(got) != 2 || got[0].Request.Question != "first.local" || got[1].Request.Question != "second.local" {
		t.Fatalf("got %+v, want the replaced query then the refused one", got)
	}
	if e := got[1]; e.Pairing != api.PairingUnpairedRequest || e.PairingReason != pairingBudget || e.Request.DNS.Outcome != "" {
		t.Errorf("refused query = %q %q outcome %q", e.Pairing, e.PairingReason, e.Request.DNS.Outcome)
	}

	// A third query with the same id is admitted; an unechoed reply could
	// belong to either, so it must not pair.
	p.pendingBudget = config.DefaultPendingBudgetBytes
	query("third.local")
	p.dnsResponse(client, server, "udp", &layers.DNS{ID: 7, QR: true, ResponseCode: layers.DNSResponseCodeServFail}, nil, time.Now())
	got = drain(s)
	if len(got) != 1 || got[0].Pairing != api.PairingUnpairedResponse {
		t.Fatalf("unechoed reply = %+v, want it unpaired", got)
	}
}

func TestPendingBudgetRefusesMongoAndKafka(t *testing.T) {
	p, s := budgetPipeline(config.DefaultPendingBudgetBytes)
	key := budgetConn(40000).key()
	client, server := api.Endpoint{IP: "10.0.0.1", Port: 5000}, api.Endpoint{IP: "10.0.0.2", Port: mongoPort}
	p.mongoStore(key, 1, mongoPendingFor("find", "old", "db", client, server, nil, time.Now()))
	p.kafkaStore(key, 1, &kafkaPending{topic: "old", src: client, dst: server, ts: time.Now()})
	p.pendingBudget = 1
	p.mongoStore(key, 1, mongoPendingFor("find", "new", "db", client, server, nil, time.Now()))
	p.kafkaStore(key, 1, &kafkaPending{topic: "new", src: client, dst: server, ts: time.Now()})

	got := drain(s)
	if len(got) != 2 || got[0].Request.Mongo.Collection != "new" || got[1].Request.Kafka.Topic != "new" {
		t.Fatalf("got %+v, want the two refused requests", got)
	}
	for _, e := range got {
		if e.Pairing != api.PairingUnpairedRequest || e.PairingReason != pairingBudget || e.Status != "warning" {
			t.Errorf("%s = %q %q %q", e.Protocol, e.Pairing, e.PairingReason, e.Status)
		}
	}
	// The older requests under the reused ids are gone: no wrong pairing.
	p.mongoComplete(key, 1, true, "", nil, time.Now())
	p.kafkaComplete(key, 1, nil, nil, time.Now())
	if got := drain(s); len(got) != 0 {
		t.Fatalf("replies paired with a superseded request: %+v", got)
	}
	if drops := s.pendingBudgetDrops.Load(); drops != 2 {
		t.Errorf("pendingBudgetDrops = %d, want 2", drops)
	}
}

// Concurrent connections must not push the retained bytes past the budget, nor
// leak or double-release them (run with -race).
func TestPendingBudgetConcurrent(t *testing.T) {
	p, s := budgetPipeline(64 << 10)
	s.ch = make(chan *api.Entry, 8192)
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := budgetConn(41000 + i)
			p.addPairingStream(c.key(), true)
			for range 40 {
				budgetRequest(p, c, "/", 1000)
				if i%2 == 0 {
					budgetReply(p, c, "ok")
				}
			}
			p.purgePending(c.key())
			p.removePairingStream(c.key(), true)
		}()
	}
	wg.Wait()
	if n := pendingBytesNow(p); n != 0 {
		t.Errorf("pendingBytes = %d, want 0", n)
	}
	if hw := s.pendingHighWater.Load(); hw > 64<<10 {
		t.Errorf("high water %d exceeds the budget", hw)
	}
}

func TestSinkByteBudgetDropsNewest(t *testing.T) {
	s := newSink("", "", "n", discardLogger())
	size := entryBytes(batchEntry("a", 4000))
	s.queueBudget = 2 * size

	for _, id := range []string{"a", "b", "c"} {
		s.emit(batchEntry(id, 4000))
	}
	if s.queueBudgetDrops.Load() != 1 || s.dropped.Load() != 1 {
		t.Fatalf("budget drops = %d, dropped = %d, want 1 and 1", s.queueBudgetDrops.Load(), s.dropped.Load())
	}
	if hw := s.queueHighWater.Load(); hw != uint64(2*size) {
		t.Errorf("high water = %d, want %d", hw, 2*size)
	}
	got := drain(s)
	if len(got) != 2 || got[0].ID != "a" || got[1].ID != "b" {
		t.Fatalf("queued = %+v, want the two oldest", got)
	}
	if n := s.queuedBytes.Load(); n != 0 {
		t.Fatalf("queuedBytes = %d after draining, want 0", n)
	}
	s.emit(batchEntry("d", 4000))
	if len(drain(s)) != 1 {
		t.Fatal("space freed by dequeueing was not reusable")
	}
}

// A count-full queue must not keep the bytes of the entry it rejected.
func TestSinkFullQueueReturnsBytes(t *testing.T) {
	s := newSink("", "", "n", discardLogger())
	s.ch = make(chan *api.Entry, 1)
	s.emit(batchEntry("a", 10))
	before := s.queuedBytes.Load()
	s.emit(batchEntry("b", 10))
	if got := s.queuedBytes.Load(); got != before || s.queueBudgetDrops.Load() != 0 || s.dropped.Load() != 1 {
		t.Fatalf("queuedBytes %d -> %d, budget drops %d, dropped %d", before, got, s.queueBudgetDrops.Load(), s.dropped.Load())
	}
}

// The pump releases what it takes off the queue, batched or not.
func TestSinkPumpReleasesQueueBytes(t *testing.T) {
	received := make(chan struct{})
	s := sinkTestHub(t, func(conn *websocket.Conn) {
		defer close(received)
		for {
			if _, _, err := conn.ReadMessage(); err != nil {
				return
			}
		}
	})
	for _, id := range []string{"a", "b", "c"} {
		s.emit(batchEntry(id, 1000))
	}
	conn, err := s.connect(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	s.pump(ctx, conn) // drains, then closes
	<-received
	if n := s.queuedBytes.Load(); n != 0 || s.sent.Load() != 3 {
		t.Fatalf("queuedBytes = %d, sent = %d, want 0 and 3", n, s.sent.Load())
	}
}

func TestWorkerStatsReportsBudgets(t *testing.T) {
	s := newSink("", "", "n", discardLogger())
	s.pendingHighWater.Store(11)
	s.pendingBudgetDrops.Store(2)
	s.queueHighWater.Store(33)
	s.queueBudgetDrops.Store(4)
	b, err := json.Marshal(s.stats())
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"pendingBytesHighWater":11`, `"pendingBudgetDrops":2`, `"queueBytesHighWater":33`, `"queueBudgetDrops":4`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("self-report is missing %s: %s", want, b)
		}
	}
}
