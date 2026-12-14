package worker

import (
	"fmt"
	"math/rand"
	"strconv"
	"strings"
	"time"

	"github.com/pablocolson/k8shark/pkg/api"
)

// service is a fake workload used by the demo traffic generator.
type service struct {
	name string
	ns   string
	ip   string
}

var demoServices = []service{
	{"frontend", "shop", "10.0.1.10"},
	{"checkout", "shop", "10.0.1.11"},
	{"cart", "shop", "10.0.1.12"},
	{"catalog", "shop", "10.0.1.13"},
	{"payment", "shop", "10.0.1.14"},
	{"auth", "platform", "10.0.2.20"},
	{"redis", "platform", "10.0.2.21"},
	{"postgres", "platform", "10.0.2.22"},
	{"rabbitmq", "platform", "10.0.2.25"},
	{"coredns", "kube-system", "10.0.0.10"},
}

// amqpOps is the synthetic AMQP method set the demo cycles through. corrID and
// replyTo are the Basic content-header properties (DIS-9), set on the RPC-style
// publish/deliver so those filter fields are exercised in demo mode.
var amqpOps = []struct {
	class, method, summary, exchange, rk, queue, body, status string
	tag                                                       uint64
	corrID, replyTo                                           string
}{
	{"Basic", "Publish", "PUBLISH orders/new (512 B)", "orders", "new", "", `{"order":4821,"total":39.9}`, "success", 0, "req-4821", "amq.rabbitmq.reply-to"},
	{"Basic", "Deliver", "DELIVER orders/new tag=42", "orders", "new", "", `{"order":4821}`, "success", 42, "req-4821", ""},
	{"Queue", "Declare", "QUEUE.DECLARE payments", "", "", "payments", "", "success", 0, "", ""},
	{"Basic", "Ack", "ACK tag=42", "", "", "", "", "success", 42, "", ""},
	{"Basic", "Reject", "REJECT tag=42", "", "", "", "", "error", 42, "", ""},
	{"Basic", "Return", "RETURN 312 orders/lost", "orders", "lost", "", "", "error", 0, "", ""},
	{"Connection", "Close", "CONNECTION.CLOSE 320 CONNECTION_FORCED", "", "", "", "", "error", 0, "", ""},
}

var httpPaths = []string{
	"/", "/api/products", "/api/products/42", "/api/cart", "/api/checkout",
	"/api/orders", "/healthz", "/metrics", "/api/user/profile", "/api/pay",
}
var httpMethods = []string{"GET", "GET", "GET", "POST", "PUT", "DELETE"}
var dnsNames = []string{
	"catalog.shop.svc.cluster.local", "redis.platform.svc.cluster.local",
	"payment.shop.svc.cluster.local", "api.stripe.com", "auth.platform.svc.cluster.local",
}
var redisCmds = []string{"GET session:9a2f", "SET cart:42 ...", "INCR views", "EXPIRE lock:job 30", "HGETALL user:7"}
var pgQueries = []string{
	"SELECT * FROM orders WHERE id = $1",
	"INSERT INTO carts (user_id, sku) VALUES ($1, $2)",
	"UPDATE inventory SET qty = qty - 1 WHERE sku = $1",
	"SELECT u.id, u.email FROM users u JOIN sessions s ON s.user_id = u.id WHERE s.token = $1",
	"DELETE FROM sessions WHERE expires_at < now()",
	"SELECT count(*) FROM products",
}
var mysqlQueriesDemo = []string{
	"SELECT * FROM orders WHERE id = 4821",
	"INSERT INTO carts (user_id, sku) VALUES (7, 'A1')",
	"UPDATE inventory SET qty = qty - 1 WHERE sku = 'A1'",
	"SELECT id, email FROM users WHERE active = 1",
	"DELETE FROM sessions WHERE expires_at < NOW()",
}
var mongoOpsDemo = []struct{ command, collection string }{
	{"find", "orders"},
	{"insert", "carts"},
	{"update", "inventory"},
	{"aggregate", "products"},
	{"delete", "sessions"},
}
var kafkaOpsDemo = []struct {
	apiKey     string
	apiVersion int
	topic      string
	groupID    string
}{
	{"Produce", 9, "orders", ""},
	{"Fetch", 12, "", ""},
	{"Produce", 9, "payments", ""},
	{"Metadata", 9, "", ""},
	{"ApiVersions", 3, "", ""},
	{"Heartbeat", 4, "", "shop-orders"},
}

// runDemo emits synthetic entries to the sink at roughly rps until stopped.
func runDemo(s *sink, node, nodeIP string, rps int, stop <-chan struct{}) {
	rnd := rand.New(rand.NewSource(time.Now().UnixNano()))
	interval := time.Second / time.Duration(max(rps, 1))
	t := time.NewTicker(interval)
	defer t.Stop()
	var seq int64
	var openStream *api.Entry
	var nextStream time.Time
	for {
		select {
		case <-stop:
			return
		case now := <-t.C:
			if s.paused() {
				// A demo worker is still a worker: the hub's pause/resume
				// control (see sink.reader) can't tell it apart from a real
				// one, so it stops "capturing" (generating) the same way.
				continue
			}
			seq++
			if openStream != nil && now.Sub(openStream.Timestamp) >= 5*time.Second {
				s.emit(finishDemoHTTPStream(openStream, now))
				openStream = nil
			}
			if openStream == nil && !now.Before(nextStream) {
				openStream = demoHTTPStream(node, nodeIP, now)
				nextStream = now.Add(15 * time.Second)
				s.emit(openStream)
			}
			s.emit(genEntry(rnd, node, nodeIP, seq))
		}
	}
}

func demoHTTPStream(node, nodeIP string, now time.Time) *api.Entry {
	const path = "/api/events"
	return &api.Entry{
		ID: node + "-sse-" + strconv.FormatInt(now.UnixNano(), 36), Protocol: api.ProtocolHTTP,
		Timestamp: now, Node: node, NodeIP: nodeIP, StatusCode: 200, Status: "success",
		Source:      api.Endpoint{IP: "10.0.1.10", Port: 42424, Name: "frontend", Namespace: "shop"},
		Destination: api.Endpoint{IP: "10.0.1.12", Port: 8080, Name: "cart", Namespace: "shop"},
		Request: api.Payload{Method: "GET", Path: path, Summary: "GET " + path, HTTP: &api.HTTPDetail{
			Version: "HTTP/1.1", TimingSource: "demo", UploadMs: new(int64(0)), BodyState: api.HTTPBodyComplete, ObservedBytes: new(int64(0)),
		}},
		Response: api.Payload{StatusCode: 200, Summary: "200 OK", ContentType: "text/event-stream", HTTP: &api.HTTPDetail{
			Version: "HTTP/1.1", ContentType: "text/event-stream", TimingSource: "demo", FinalTTFBMs: new(int64(30)), TTFBMs: 30,
			BodyState: api.HTTPBodyOpen, ObservedBytes: new(int64(0)), TransferEncoding: []string{"chunked"},
		}},
	}
}

func finishDemoHTTPStream(open *api.Entry, now time.Time) *api.Entry {
	const event = "event: cart-updated\ndata: {\"items\":3}\n\n"
	payload := open.Response
	h := *payload.HTTP
	h.DownloadMs = new(wireMilliseconds(open.Timestamp, now) - h.TTFBMs)
	payload.HTTP = &h
	httpBody{preview: event, state: api.HTTPBodyComplete, observed: int64(len(event))}.apply(&payload, nil)
	return finalizeHTTPStream(open, pendingResp{payload: payload, finished: now})
}

func genEntry(rnd *rand.Rand, node, nodeIP string, seq int64) *api.Entry {
	src := demoServices[rnd.Intn(len(demoServices))]
	dst := demoServices[rnd.Intn(len(demoServices))]
	for dst.name == src.name {
		dst = demoServices[rnd.Intn(len(demoServices))]
	}
	kind := rnd.Intn(13)
	hairpin := false
	switch seq % 20 {
	case 0:
		src, dst, kind = demoServices[0], demoServices[5], 11
	case 1:
		src, dst, kind = demoServices[5], demoServices[1], 11
	case 2:
		src, dst, kind, hairpin = demoServices[0], service{ip: "192.0.2.10"}, 11, true
	case 3:
		kind = 13
	}
	now := time.Now()
	id := node + "-" + strconv.FormatInt(now.UnixNano(), 36) + "-" + strconv.FormatInt(seq, 36)
	elapsed := int64(rnd.Intn(180) + 1)

	e := &api.Entry{
		ID:        id,
		Timestamp: now,
		ElapsedMs: elapsed,
		Node:      node,
		NodeIP:    nodeIP,
		Source:    api.Endpoint{IP: src.ip, Port: 30000 + rnd.Intn(20000), Name: src.name, Namespace: src.ns},
	}

	switch kind {
	case 0, 1: // DNS
		q := dnsNames[rnd.Intn(len(dnsNames))]
		e.Protocol = api.ProtocolDNS
		e.Destination = api.Endpoint{IP: "10.0.0.10", Port: 53, Name: "coredns", Namespace: "kube-system"}
		id := rnd.Intn(65535)
		e.Request = api.Payload{
			Question: q, Summary: "A? " + q,
			DNS: &api.DNSDetail{ID: id, Transport: "udp", Questions: []api.DNSQuestion{{Name: q, Type: "A", Class: "IN"}}},
		}
		switch rnd.Intn(12) {
		case 0:
			e.Response = api.Payload{Summary: "NXDOMAIN", DNS: &api.DNSDetail{
				ID: id, Rcode: "NXDOMAIN", Transport: "udp", Outcome: "nxdomain", RecursionAvl: true,
				Authority: []api.DNSRecord{{Name: "cluster.local", Type: "SOA", TTL: dnsTTL(30), Data: "ns.dns.svc.cluster.local. hostmaster. 1 3600 600 86400 30"}},
			}}
			e.Status, e.StatusCode = "error", 0
		case 1:
			e.Request.DNS.Outcome = "no-reply"
			e.Pairing, e.PairingReason = api.PairingUnpairedRequest, "no reply observed"
			e.Status, e.ElapsedMs = "warning", 0
		default:
			answer := fmt.Sprintf("10.0.%d.%d", rnd.Intn(4), rnd.Intn(255))
			e.Response = api.Payload{Answer: answer, Summary: "answer", DNS: &api.DNSDetail{
				ID: id, Rcode: "NOERROR", Transport: "udp", Outcome: "answer", RecursionAvl: true,
				Answers: []api.DNSRecord{{Name: q, Type: "A", TTL: dnsTTL(uint32(30 + rnd.Intn(300))), Data: answer}},
			}}
			e.Status, e.StatusCode = "success", 0
		}
	case 2: // Redis / Valkey (same RESP wire protocol; label is config-driven,
		// see pipeline.respPorts — the demo generator just picks one for variety).
		cmd := redisCmds[rnd.Intn(len(redisCmds))]
		if rnd.Intn(6) == 0 {
			// Small chance of a Valkey-labelled entry, targeting a distinct fake
			// destination so it's visually distinguishable from Redis in the demo.
			e.Protocol = api.ProtocolValkey
			e.Destination = api.Endpoint{IP: "10.0.2.23", Port: 6379, Name: "valkey", Namespace: "platform"}
		} else {
			e.Protocol = api.ProtocolRedis
			e.Destination = api.Endpoint{IP: "10.0.2.21", Port: 6379, Name: "redis", Namespace: "platform"}
		}
		args := strings.Fields(cmd)
		e.Request = api.Payload{
			Command: cmd, Summary: cmd,
			Redis: &api.RedisDetail{Args: args, DBIndex: rnd.Intn(4), PipelineDepth: rnd.Intn(3)},
			Raw:   demoRaw(demoRESP(args)),
		}
		e.Response = api.Payload{
			Summary: "OK", Body: "+OK",
			Redis: &api.RedisDetail{Reply: "OK", ReplyType: "string"},
			Raw:   demoRaw("+OK\r\n"),
		}
		e.Status, e.StatusCode = "success", 0
		if rnd.Intn(5) == 0 {
			kind := "MOVED"
			if rnd.Intn(2) == 0 {
				kind = "ASK"
			}
			slot, target := rnd.Intn(16384), "10.0.2.24:6379"
			reply := fmt.Sprintf("%s %d %s", kind, slot, target)
			e.Response = api.Payload{
				Summary: reply, Body: "-" + reply, Raw: demoRaw("-" + reply + "\r\n"),
				Redis: &api.RedisDetail{
					Reply: "-" + reply, ReplyType: "error", ErrorKind: strings.ToLower(kind),
					Slot: &slot, RedirectTarget: target,
				},
			}
			e.Status = "error"
		}
	case 3: // Postgres
		q := pgQueries[rnd.Intn(len(pgQueries))]
		e.Protocol = api.ProtocolPostgres
		e.Destination = api.Endpoint{IP: "10.0.2.22", Port: 5432, Name: "postgres", Namespace: "platform"}
		if rnd.Intn(5) == 0 {
			e.Request = api.Payload{Query: "BEGIN; UPDATE users SET active = true WHERE id = 42", Summary: "BEGIN; UPDATE users SET active = true WHERE id = 42"}
			e.Response = api.Payload{Summary: "BEGIN; UPDATE 1", Postgres: &api.PGDetail{
				Tag: "BEGIN; UPDATE 1", TxStatus: "T", RowsAffected: 1, ResultCount: 2,
				Results: []api.PGResult{{Tag: "BEGIN"}, {Tag: "UPDATE 1", RowsAffected: 1}},
			}}
			e.Status = "success"
			break
		}
		e.Request = api.Payload{
			Query: q, Summary: q,
			Postgres: &api.PGDetail{Operation: pgExecute, StatementName: "s" + strconv.Itoa(rnd.Intn(5)), Params: demoPGParams(q)},
			Raw:      demoRaw("Q\x00\x00\x00" + string(rune(len(q)+5)) + q + "\x00"),
		}
		if rnd.Intn(20) == 0 {
			e.Response = api.Payload{
				Summary: "ERROR: deadlock detected (40P01)",
				Postgres: &api.PGDetail{
					Error:    &api.PGError{Severity: "ERROR", Code: "40P01", Message: "deadlock detected", Hint: "See server log for query details."},
					TxStatus: "E",
				},
			}
			e.Status, e.StatusCode = "error", 0
		} else {
			rows := rnd.Intn(50)
			tag := pgDemoTag(q, rows)
			affected := pgAffectedRows(tag)
			if affected > 0 {
				rows = 0
			}
			e.Response = api.Payload{
				Summary: tag, RowCount: rows,
				Postgres: &api.PGDetail{Tag: tag, TxStatus: "I", Columns: demoPGColumns(q), RowsAffected: affected},
			}
			e.Status, e.StatusCode = "success", 0
		}
	case 4: // L4 flows: generic tcp/udp/icmp
		genL4(rnd, e)
	case 6: // MySQL
		genMySQL(rnd, e)
	case 7: // MongoDB
		genMongo(rnd, e)
	case 8: // Kafka
		genKafka(rnd, e)
	case 12: // Memcached
		e.Protocol = api.ProtocolMemcached
		e.Destination = api.Endpoint{IP: "10.0.2.26", Port: memcachedPort, Name: "memcached", Namespace: "platform"}
		keys := rnd.Intn(4) + 1
		hits := rnd.Intn(keys + 1)
		outcome := "miss"
		if hits > 0 {
			outcome = "hit"
		}
		e.Request = api.Payload{Command: "gets", Summary: fmt.Sprintf("gets (%d keys)", keys),
			Memcached: &api.MemcachedDetail{Command: "gets", Keys: keys}}
		e.Response = api.Payload{Summary: fmt.Sprintf("%s (%d hits)", outcome, hits),
			Memcached: &api.MemcachedDetail{Outcome: outcome, Hits: &hits, ValueBytes: new(int64(hits * 64))}}
		e.Status = "success"
	case 5: // AMQP (RabbitMQ 0-9-1)
		op := amqpOps[rnd.Intn(len(amqpOps))]
		e.Protocol = api.ProtocolAMQP
		e.LatencyUnknown = true
		e.Destination = api.Endpoint{IP: "10.0.2.25", Port: 5672, Name: "rabbitmq", Namespace: "platform"}
		detail := &api.AMQPDetail{Channel: new(uint16(1))}
		switch op.method {
		case "Deliver":
			detail.Redelivered = new(true)
			e.Source, e.Destination = e.Destination, e.Source
		case "Ack":
			detail.Multiple = new(true)
		case "Reject":
			detail.Requeue = new(false)
		case "Return":
			e.Source, e.Destination = e.Destination, e.Source
		case "Close":
			detail.Channel = new(uint16(0))
			e.Source, e.Destination = e.Destination, e.Source
		}
		if op.tag != 0 {
			detail.DeliveryTag = strconv.FormatUint(op.tag, 10)
		}
		e.Request = api.Payload{
			Class: op.class, Method: op.method,
			Exchange: op.exchange, RoutingKey: op.rk, Queue: op.queue, DeliveryTag: op.tag,
			CorrelationID: op.corrID, ReplyTo: op.replyTo,
			AMQP:    detail,
			Summary: op.summary,
		}
		if op.body != "" {
			e.Request.Body = op.body
			e.Request.Size = len(op.body)
			e.Request.ContentType = "application/json"
		}
		e.Response = api.Payload{Summary: op.summary}
		e.Status, e.StatusCode = op.status, 0
		e.ElapsedMs = 0
	case 13: // h2c gRPC
		const mediaType = "application/grpc"
		e.Protocol = api.ProtocolHTTP
		e.Destination = api.Endpoint{IP: dst.ip, Port: 8080, Name: dst.name, Namespace: dst.ns}
		e.Request = api.Payload{
			Method: "POST", Path: "/demo.Catalog/GetItem", Host: dst.name + "." + dst.ns,
			Summary: "POST /demo.Catalog/GetItem", ContentType: mediaType,
			HTTP: &api.HTTPDetail{Version: h2Version, ContentType: mediaType, TimingSource: "demo"},
		}
		e.Response = api.Payload{
			StatusCode: 200, Summary: "200 OK", ContentType: mediaType,
			HTTP: &api.HTTPDetail{Version: h2Version, ContentType: mediaType, TimingSource: "demo", TTFBMs: elapsed},
		}
		e.HTTP2 = &api.HTTP2Detail{
			StreamID: 1, Outcome: "complete",
			GRPC: &api.GRPCDetail{Service: "demo.Catalog", Method: "GetItem", Status: new(0)},
		}
		e.StatusCode, e.Status = 200, classifyHTTP(200)
	default: // HTTP
		method := httpMethods[rnd.Intn(len(httpMethods))]
		path := httpPaths[rnd.Intn(len(httpPaths))]
		code := weightedStatus(rnd)
		e.Protocol = api.ProtocolHTTP
		e.Destination = api.Endpoint{IP: dst.ip, Port: 8080, Name: dst.name, Namespace: dst.ns}
		reqCT := ""
		if method == "POST" || method == "PUT" {
			reqCT = "application/json"
		}
		host := dst.name + "." + dst.ns
		if hairpin {
			e.Destination.Port, host = 80, "auth.demo.example"
		}
		upload := int64(0)
		if reqCT != "" {
			upload = elapsed / 5
		}
		e.Request = api.Payload{
			Method:      method,
			Path:        path,
			Host:        host,
			Summary:     method + " " + path,
			ContentType: reqCT,
			Headers:     map[string]string{"user-agent": "k8shark-demo/1.0", "accept": "application/json"},
			HTTP: &api.HTTPDetail{
				Version: "HTTP/1.1", ContentType: reqCT, Query: demoQuery(rnd), TimingSource: "demo", UploadMs: new(upload),
				BodyState: api.HTTPBodyComplete, ObservedBytes: new(int64(0)),
			},
			Raw: demoRaw(method + " " + path + " HTTP/1.1\r\nHost: " + host + "\r\nUser-Agent: k8shark-demo/1.0\r\nAccept: application/json\r\n\r\n"),
		}
		body := demoJSONBody(code)
		// The phase split models a small upload and a longer wait for headers.
		ttfb := elapsed/2 + int64(rnd.Intn(int(elapsed/2)+1))
		e.Response = api.Payload{
			StatusCode:  code,
			Summary:     strconv.Itoa(code) + " " + statusText(code),
			Headers:     map[string]string{"content-type": "application/json"},
			ContentType: "application/json",
			Body:        body,
			Size:        len(body),
			HTTP: &api.HTTPDetail{
				Version: "HTTP/1.1", ContentType: "application/json", TimingSource: "demo", TTFBMs: ttfb,
				FinalTTFBMs: new(ttfb - upload), DownloadMs: new(elapsed - ttfb),
				BodyState: api.HTTPBodyComplete, ObservedBytes: new(int64(len(body))),
			},
			Raw: demoRaw("HTTP/1.1 " + strconv.Itoa(code) + " " + statusText(code) + "\r\nContent-Type: application/json\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n" + body),
		}
		e.StatusCode = code
		e.Status = classifyHTTP(code)
	}
	attachDemoL4(rnd, e)
	return e
}

// synthetic MACs — the 02:… locally-administered prefix marks these as demo data,
// never mistaken for a real captured address.
const (
	demoSrcMAC = "02:00:00:00:00:01"
	demoDstMAC = "02:00:00:00:00:02"
)

// attachDemoL4 hangs a plausible-but-synthetic L4Info off a demo entry so the
// dashboard's L4 tab is populated without a live capture. ICMP gets none.
func attachDemoL4(rnd *rand.Rand, e *api.Entry) {
	switch e.Protocol {
	case api.ProtocolICMP:
		return
	case api.ProtocolDNS, api.ProtocolUDP:
		info := &api.L4Info{
			SrcMAC: demoSrcMAC, DstMAC: demoDstMAC, IPVersion: 4, TTL: 64,
			HeaderHex:     demoHeaderHex(),
			ClientBytes:   int64(40 + rnd.Intn(80)),
			ServerBytes:   int64(60 + rnd.Intn(200)),
			ClientPackets: 1, ServerPackets: 1,
			DurationMs: e.ElapsedMs,
		}
		if e.Protocol == api.ProtocolUDP && e.Request.Bytes > 0 {
			info.ClientBytes, info.ClientPackets = e.Request.Bytes, e.Request.Packets
		}
		e.L4 = info
	default: // TCP-based: http / redis / valkey / postgres / tcp
		cb := int64(120 + rnd.Intn(600))
		sb := int64(200 + rnd.Intn(4000))
		if e.Request.Bytes > 0 { // generic tcp flow already has a byte total
			cb = e.Request.Bytes / 2
			sb = e.Request.Bytes - cb
		}
		info := &api.L4Info{
			SrcMAC: demoSrcMAC, DstMAC: demoDstMAC, IPVersion: 4, TTL: 64, IPFlags: "DF",
			ClientTCPFlags: "SYN,ACK,PSH,FIN", ServerTCPFlags: "SYN,ACK,PSH,FIN",
			SeqStart: rnd.Uint32(), AckStart: rnd.Uint32(),
			Window: 64240, MSS: 1460,
			RTTMs:         float64(rnd.Intn(3000)+100) / 1000.0,
			DurationMs:    e.ElapsedMs,
			ClientBytes:   cb,
			ServerBytes:   sb,
			ClientPackets: int64(2 + rnd.Intn(10)),
			ServerPackets: int64(2 + rnd.Intn(20)),
			HeaderHex:     demoHeaderHex(),
		}
		if rnd.Intn(15) == 0 {
			info.Retransmits = 1 + rnd.Intn(3)
		}
		e.L4 = info
	}
}

// demoRaw builds a bounded RawView from synthetic wire bytes so the Raw tab is
// populated in demo mode (live capture fills this from the actual stream).
func demoRaw(s string) *api.RawView {
	b := []byte(s)
	if len(b) > 512 {
		b = b[:512]
	}
	return &api.RawView{Data: b, Bytes: len(s), Truncated: len(s) > len(b)}
}

// demoRESP renders a command as a RESP array, for the Redis Raw view.
func demoRESP(args []string) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "*%d\r\n", len(args))
	for _, a := range args {
		fmt.Fprintf(&sb, "$%d\r\n%s\r\n", len(a), a)
	}
	return sb.String()
}

// demoHeaderHex returns a fixed bounded hexdump of a plausible Ethernet+IPv4+TCP
// header, so the L4 tab's header view is populated in demo mode.
func demoHeaderHex() string {
	hdr := []byte{
		0x02, 0x00, 0x00, 0x00, 0x00, 0x02, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x08, 0x00, // eth
		0x45, 0x00, 0x00, 0x3c, 0x1c, 0x46, 0x40, 0x00, 0x40, 0x06, 0xb1, 0xe6, 0x0a, 0x00, 0x01, 0x0a, 0x0a, 0x00, 0x02, 0x15, // ipv4
		0x9c, 0x40, 0x1f, 0x90, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x50, 0x18, 0xfa, 0xf0, 0x00, 0x00, 0x00, 0x00, // tcp
	}
	return hexDump(hdr, 128)
}

// demoQuery occasionally returns a parsed query-param map for the HTTP request tab.
func demoQuery(rnd *rand.Rand) map[string]string {
	if rnd.Intn(3) != 0 {
		return nil
	}
	return map[string]string{"page": strconv.Itoa(1 + rnd.Intn(9)), "limit": "20"}
}

// demoJSONBody returns a small plausible JSON response body for the Body tab.
func demoJSONBody(code int) string {
	if code >= 400 {
		return `{"error":"` + statusText(code) + `","code":` + strconv.Itoa(code) + `}`
	}
	return `{"ok":true,"data":{"id":42,"items":3}}`
}

// demoPGParams fabricates bind-parameter values matching the $N placeholders in q.
func demoPGParams(q string) []string {
	n := strings.Count(q, "$")
	if n == 0 {
		return nil
	}
	vals := []string{"42", "'a1b2c3'", "17", "true", "'2026-07-09'"}
	out := make([]string, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, vals[i%len(vals)])
	}
	return out
}

// demoPGColumns fabricates a RowDescription for SELECT demo queries.
func demoPGColumns(q string) []api.PGColumn {
	if !strings.HasPrefix(strings.ToUpper(strings.TrimSpace(q)), "SELECT") {
		return nil
	}
	return []api.PGColumn{
		{Name: "id", TypeOID: 23, Type: "int4"},
		{Name: "email", TypeOID: 1043, Type: "varchar"},
	}
}

func weightedStatus(rnd *rand.Rand) int {
	switch n := rnd.Intn(100); {
	case n < 80:
		return []int{200, 201, 204}[rnd.Intn(3)]
	case n < 90:
		return []int{301, 304}[rnd.Intn(2)]
	case n < 97:
		return []int{400, 401, 403, 404}[rnd.Intn(4)]
	default:
		return []int{500, 502, 503}[rnd.Intn(3)]
	}
}

var l4Targets = []struct {
	name, ns, ip string
	port         int
	proto        api.Protocol
}{
	// mysql (3306), mongodb (27017) and kafka (9092) are now emitted as dissected
	// ProtocolMySQL/ProtocolMongo/ProtocolKafka entries (see genMySQL/genMongo/
	// genKafka) rather than generic flows.
	{"gateway", "platform", "10.0.2.1", 443, api.ProtocolTCP},
	{"statsd", "platform", "10.0.2.33", 8125, api.ProtocolUDP},
	{"ntp", "kube-system", "10.0.0.5", 123, api.ProtocolUDP},
}

// genL4 fills e with a synthetic generic L4 flow (tcp/udp) or an ICMP event.
func genL4(rnd *rand.Rand, e *api.Entry) {
	if rnd.Intn(5) == 0 { // ICMP
		e.Protocol = api.ProtocolICMP
		e.LatencyUnknown = true
		e.ElapsedMs = 0
		e.Destination = api.Endpoint{IP: "10.0.2.9"}
		if rnd.Intn(4) != 0 {
			e.Request = api.Payload{Summary: "EchoRequest"}
			e.Response = api.Payload{Summary: "EchoReply"}
			e.Status = "success"
		} else {
			e.Request = api.Payload{Summary: "DestinationUnreachable(Host)"}
			e.Response = api.Payload{Summary: "DestinationUnreachable(Host)"}
			e.Status = "error"
		}
		return
	}
	t := l4Targets[rnd.Intn(len(l4Targets))]
	pkts := int64(rnd.Intn(400) + 4)
	bytes := pkts * int64(rnd.Intn(600)+60)
	label := string(t.proto) + "/" + strconv.Itoa(t.port)
	if name := wellKnownPorts[t.port]; name != "" {
		label = string(t.proto) + " " + name
	}
	reason, flags := "FIN", "SYN,FIN"
	e.Status = "success"
	switch {
	case t.proto == api.ProtocolUDP:
		reason, flags = "idle", ""
	case rnd.Intn(12) == 0:
		reason, flags, e.Status = "RST", "SYN,RST", "error"
	}
	e.Protocol = t.proto
	e.Destination = api.Endpoint{IP: t.ip, Port: t.port, Name: t.name, Namespace: t.ns}
	e.Request = api.Payload{Summary: label, Packets: pkts, Bytes: bytes, Flags: flags}
	e.Response = api.Payload{Summary: reason + " · " + humanBytes(bytes) + " · " + strconv.FormatInt(pkts, 10) + " pkts"}
}

// genMySQL fills e with a synthetic MySQL query interaction (DIS-11).
func genMySQL(rnd *rand.Rand, e *api.Entry) {
	q := mysqlQueriesDemo[rnd.Intn(len(mysqlQueriesDemo))]
	e.Protocol = api.ProtocolMySQL
	e.Destination = api.Endpoint{IP: "10.0.2.30", Port: 3306, Name: "mysql", Namespace: "platform"}
	e.Request = api.Payload{
		Query: q, Summary: q,
		MySQL: &api.MySQLDetail{Command: "COM_QUERY"},
	}
	if rnd.Intn(5) == 0 {
		e.Request.Query, e.Request.Summary = "CALL report()", "CALL report()"
		e.Response = api.Payload{Summary: "2 results (3 rows returned, 1 affected)", RowCount: 3, MySQL: &api.MySQLDetail{
			ResultState: mysqlResultComplete, ResultCount: 2, RowsReturned: 3, RowsAffected: 1,
			Results: []api.MySQLResult{
				{Kind: "rows", RowsReturned: 3, ColumnCount: 1, Columns: []api.MySQLColumn{{Name: "id", Type: "LONG"}}},
				{Kind: "ok", RowsAffected: 1},
			},
		}}
		e.Status = "success"
		return
	}
	if rnd.Intn(20) == 0 {
		e.Response = api.Payload{
			Summary: "ERROR 1146: Table 'shop.nope' doesn't exist",
			MySQL: &api.MySQLDetail{
				ErrorCode: 1146, ErrorMessage: "Table 'shop.nope' doesn't exist",
				SQLState: "42S02", ResultState: mysqlResultError,
			},
		}
		e.Status, e.StatusCode = "error", 0
		return
	}
	rows := rnd.Intn(50)
	e.Response = api.Payload{Summary: strconv.Itoa(rows) + " rows", RowCount: rows,
		MySQL: &api.MySQLDetail{ResultState: mysqlResultComplete, ResultCount: 1, RowsReturned: rows}}
	e.Status, e.StatusCode = "success", 0
}

// genMongo fills e with a synthetic MongoDB command interaction (DIS-11).
func genMongo(rnd *rand.Rand, e *api.Entry) {
	op := mongoOpsDemo[rnd.Intn(len(mongoOpsDemo))]
	summary := op.command + " " + op.collection
	e.Protocol = api.ProtocolMongo
	e.Destination = api.Endpoint{IP: "10.0.2.32", Port: 27017, Name: "mongodb", Namespace: "platform"}
	e.Request = api.Payload{
		Query: summary, Summary: summary,
		Mongo: &api.MongoDetail{Command: op.command, Collection: op.collection, Database: "shop"},
	}
	if rnd.Intn(20) == 0 {
		e.Response = api.Payload{
			Summary: "not authorized on shop to execute command",
			Mongo:   &api.MongoDetail{ErrMsg: "not authorized on shop to execute command"},
		}
		e.Status, e.StatusCode = "error", 0
		return
	}
	e.Response = api.Payload{Summary: "ok", Mongo: &api.MongoDetail{OK: true}}
	e.Status, e.StatusCode = "success", 0
}

// genKafka fills e with a synthetic Kafka request/response interaction (DIS-8).
func genKafka(rnd *rand.Rand, e *api.Entry) {
	op := kafkaOpsDemo[rnd.Intn(len(kafkaOpsDemo))]
	corrID := int32(rnd.Intn(1 << 20))
	e.Protocol = api.ProtocolKafka
	e.Destination = api.Endpoint{IP: "10.0.2.31", Port: 9092, Name: "kafka", Namespace: "platform"}
	e.Request = api.Payload{
		Summary: kafkaSummary(op.apiKey, op.apiVersion, op.topic),
		Kafka: &api.KafkaDetail{
			APIKey: op.apiKey, APIVersion: op.apiVersion, Topic: op.topic,
			ClientID: "demo-client", CorrelationID: corrID, GroupID: op.groupID,
		},
	}
	detail := &api.KafkaDetail{DecodeState: api.KafkaDecoded}
	switch {
	case op.apiKey == "Fetch" || op.apiKey == "Metadata":
		detail.DecodeState = api.KafkaUnknown
		e.Response = api.Payload{Summary: "outcome unknown", Kafka: detail}
		e.Status, e.StatusCode = "", 0
	case op.apiKey == "Produce" && rnd.Intn(20) == 0:
		// UNKNOWN_TOPIC_OR_PARTITION (3)
		detail.ErrorCode, detail.ErrorTopic, detail.ErrorPartition = 3, op.topic, new(int32(1))
		e.Response = api.Payload{Summary: "error 3", Kafka: detail}
		e.Status, e.StatusCode = "error", 0
	case op.apiKey == "Produce" && rnd.Intn(20) == 0:
		detail.DecodeState = api.KafkaPartial
		e.Response = api.Payload{Summary: "outcome partially decoded", Kafka: detail}
		e.Status, e.StatusCode = "", 0
	default:
		e.Response = api.Payload{Summary: "ok", Kafka: detail}
		e.Status, e.StatusCode = "success", 0
	}
}

// pgDemoTag builds a plausible CommandComplete tag from a demo SQL statement.
func pgDemoTag(q string, rows int) string {
	verb := ""
	if f := strings.Fields(q); len(f) > 0 {
		verb = strings.ToUpper(f[0])
	}
	switch verb {
	case "SELECT":
		return "SELECT " + strconv.Itoa(rows) + " rows"
	case "INSERT":
		return "INSERT 0 1"
	case "UPDATE":
		return "UPDATE " + strconv.Itoa(rows)
	case "DELETE":
		return "DELETE " + strconv.Itoa(rows)
	default:
		return verb
	}
}

func classifyHTTP(code int) string {
	switch {
	case code >= 500:
		return "error"
	case code >= 400:
		return "warning"
	default:
		return "success"
	}
}

func statusText(code int) string {
	m := map[int]string{
		200: "OK", 201: "Created", 204: "No Content", 301: "Moved Permanently",
		304: "Not Modified", 400: "Bad Request", 401: "Unauthorized", 403: "Forbidden",
		404: "Not Found", 500: "Internal Server Error", 502: "Bad Gateway", 503: "Service Unavailable",
	}
	if t, ok := m[code]; ok {
		return t
	}
	return ""
}

func dnsTTL(ttl uint32) *uint32 { return &ttl }
