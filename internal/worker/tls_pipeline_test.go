package worker

import (
	"bufio"
	"context"
	"errors"
	"io"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pablocolson/k8shark/internal/worker/ebpf"
	"github.com/pablocolson/k8shark/pkg/api"
	"golang.org/x/net/http2"
)

// fakeTLSSource is a canned ebpf.Source: the test pushes TLSRecords directly.
// Like the production source, sending a record transfers ownership of Data;
// the sender must never mutate or reuse its backing buffer afterward.
type fakeTLSSource struct {
	ch     chan ebpf.TLSRecord
	closed chan struct{}
}

func newFakeTLSSource() *fakeTLSSource {
	return &fakeTLSSource{ch: make(chan ebpf.TLSRecord, 8), closed: make(chan struct{})}
}

func TestTLSFeedTakesOwnershipWithoutCopy(t *testing.T) {
	st := &tlsStream{write: newChanPipe(1), read: newChanPipe(1)}
	data := []byte("hello")
	st.feed(ebpf.TLSRecord{Direction: ebpf.TLSDirWrite, Data: data})
	queued := <-st.write.ch
	if &queued[0] != &data[0] {
		t.Fatal("feed copied transferred Data")
	}
	if string(queued) != "hello" {
		t.Fatalf("queued data = %q, want hello", queued)
	}
}

func BenchmarkTLSStreamFeed(b *testing.B) {
	st := &tlsStream{write: newChanPipe(1), read: newChanPipe(1)}
	data := make([]byte, 1024)
	b.ResetTimer()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		st.feed(ebpf.TLSRecord{Direction: ebpf.TLSDirWrite, Data: data})
		<-st.write.ch
	}
}

func (f *fakeTLSSource) Records() <-chan ebpf.TLSRecord { return f.ch }
func (f *fakeTLSSource) LossDetected() bool             { return false }
func (f *fakeTLSSource) Attach() error                  { return nil }
func (f *fakeTLSSource) Close() error {
	select {
	case <-f.closed:
	default:
		close(f.closed)
		close(f.ch)
	}
	return nil
}

func TestConsumeTLSHTTP2GRPCTrailers(t *testing.T) {
	for _, localServer := range []bool{false, true} {
		name := "client-side"
		if localServer {
			name = "server-side"
		}
		t.Run(name, func(t *testing.T) {
			log := discardLogger()
			s := newSink("", "", "n", log)
			p := newPipeline(s, "n", "", log)
			src := newFakeTLSSource()

			clientDir, serverDir := ebpf.TLSDirWrite, ebpf.TLSDirRead
			if localServer {
				clientDir, serverDir = serverDir, clientDir
			}
			send := func(dir ebpf.TLSDirection, data string) {
				src.ch <- ebpf.TLSRecord{PID: 1, ConnID: 9, Direction: dir, Data: []byte(data)}
			}
			client, server := newH2TestWire(), newH2TestWire()
			send(serverDir, server.write(server.fr.WriteSettings()))
			send(clientDir, http2.ClientPreface[:7])
			send(clientDir, http2.ClientPreface[7:]+client.write(client.fr.WriteSettings()))
			send(clientDir, client.headers(1, true, true, ":method", "POST", ":scheme", "https",
				":path", "/example.Widget/Get", "content-type", "application/grpc"))
			send(serverDir, server.headers(1, false, false, ":status", "200", "content-type", "application/grpc"))
			send(serverDir, server.headers(1, true, false, "grpc-status", "7"))
			_ = src.Close()
			p.consumeTLS(t.Context(), src)

			select {
			case e := <-s.ch:
				if e.HTTP2 == nil || e.HTTP2.Outcome != "complete" || e.HTTP2.StreamID != 1 ||
					e.HTTP2.GRPC == nil || e.HTTP2.GRPC.Service != "example.Widget" || e.HTTP2.GRPC.Method != "Get" ||
					e.HTTP2.GRPC.Status == nil || *e.HTTP2.GRPC.Status != 7 || e.Status != "error" {
					t.Fatalf("unexpected gRPC entry: %+v", e)
				}
				if !e.LatencyUnknown {
					t.Fatal("TLS HTTP/2 capture without wire timestamps must leave latency unknown")
				}
			default:
				t.Fatal("no entry for decrypted HTTP/2 stream")
			}
			if len(s.ch) != 0 || len(p.h2Slots) != 0 {
				t.Fatal("extra entries or leaked HTTP/2 decoder slot")
			}
		})
	}
}

func TestConsumeTLSOrientsAMQPByRecordDirection(t *testing.T) {
	for _, localBroker := range []bool{false, true} {
		name := "client-side"
		if localBroker {
			name = "broker-side"
		}
		t.Run(name, func(t *testing.T) {
			s := newSink("", "", "n", discardLogger())
			p := newPipeline(s, "n", "1.2.3.4", discardLogger())
			src := newFakeTLSSource()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			go p.consumeTLS(ctx, src)

			// Broker stream starts with Connection.Start, then confirms a publish.
			start := amqpFrame(amqpFrameMethod, 0, amqpMethod(amqpClassConnection, 10, []byte("\x00\x09\x00\x00\x00\x00\x00\x00\x00\x05PLAIN\x00\x00\x00\x05en_US")))
			ack := amqpFrame(amqpFrameMethod, 9, amqpMethod(amqpClassBasic, 80, []byte("\x00\x00\x00\x00\x00\x00\x00\x01\x00")))
			rec := ebpf.TLSRecord{PID: 1, TID: 2, ConnID: 9, SrcIP: "10.1.2.3", DstIP: "10.4.5.6", SrcPort: 44000, DstPort: 5671, Direction: ebpf.TLSDirRead}
			if localBroker {
				rec.SrcIP, rec.DstIP = rec.DstIP, rec.SrcIP
				rec.SrcPort, rec.DstPort = rec.DstPort, rec.SrcPort
				rec.Direction = ebpf.TLSDirWrite
			}
			rec.Data = append(start, ack...)
			src.ch <- rec
			select {
			case entry := <-s.ch:
				if entry.Protocol != api.ProtocolAMQP || entry.Request.Method != "Ack" || entry.Source.IP != "10.4.5.6" || entry.Source.Port != 5671 || entry.Destination.IP != "10.1.2.3" || entry.Destination.Port != 44000 {
					t.Errorf("unexpected broker confirm: %+v", entry)
				}
			case <-time.After(time.Second):
				t.Fatal("no entry for decrypted broker confirm")
			}
		})
	}
}

// TestConsumeTLSPairsDecryptedHTTP is the core acceptance case for the eBPF
// TLS layer: a fake Source streams canned HTTP (one SSL_write
// carrying the request, one SSL_read carrying the response, same ConnID) and
// consumeTLS must produce exactly one paired api.Entry — proving decrypted
// TLS records reach the same dissector plaintext AF_PACKET traffic uses.
func TestConsumeTLSPairsDecryptedHTTP(t *testing.T) {
	s := newSink("", "", "n", discardLogger())
	p := newPipeline(s, "n", "1.2.3.4", discardLogger())
	src := newFakeTLSSource()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go p.consumeTLS(ctx, src)

	req := "GET /hello HTTP/1.1\r\nHost: example.com\r\n\r\n"
	resp := "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi"

	src.ch <- ebpf.TLSRecord{PID: 1, TID: 7, ConnID: 42, Direction: ebpf.TLSDirWrite, Data: []byte(req)}
	src.ch <- ebpf.TLSRecord{PID: 1, TID: 7, ConnID: 42, Direction: ebpf.TLSDirRead, Data: []byte(resp)}

	var entries []*api.Entry
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		entries = drain(s)
		if len(entries) > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(entries) != 1 {
		t.Fatalf("got %d entries, want 1 (entries=%+v)", len(entries), entries)
	}

	e := entries[0]
	if e.Protocol != api.ProtocolHTTP {
		t.Errorf("protocol = %q, want %q", e.Protocol, api.ProtocolHTTP)
	}
	if e.Request.Path != "/hello" {
		t.Errorf("request path = %q, want /hello", e.Request.Path)
	}
	if e.Response.StatusCode != 200 {
		t.Errorf("response status = %d, want 200", e.Response.StatusCode)
	}
	if e.Response.Body != "hi" {
		t.Errorf("response body = %q, want %q", e.Response.Body, "hi")
	}
}

// TestConsumeTLSDispatchesDecryptedPostgres proves the content-sniff dispatch
// (Phase 2a.1): a decrypted Postgres exchange with the synthetic port-less
// eBPF connID must reach the Postgres dissector (not the HTTP default) and
// produce a paired protocol=postgres entry.
func TestConsumeTLSDispatchesDecryptedPostgres(t *testing.T) {
	s := newSink("", "", "n", discardLogger())
	p := newPipeline(s, "n", "1.2.3.4", discardLogger())
	src := newFakeTLSSource()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go p.consumeTLS(ctx, src)

	// Request side (SSL_write): StartupMessage (skipped) + Simple Query.
	req := append([]byte{}, startupMessage()...)
	req = append(req, pgMsg('Q', []byte("SELECT id FROM t\x00"))...)
	// Response side (SSL_read): CommandComplete + ReadyForQuery end the
	// simple-query cycle and pair with the query.
	resp := append(pgMsg('C', []byte("SELECT 1\x00")), pgMsg('Z', []byte("I"))...)

	src.ch <- ebpf.TLSRecord{PID: 5, TID: 9, ConnID: 77, Direction: ebpf.TLSDirWrite, Data: req}
	src.ch <- ebpf.TLSRecord{PID: 5, TID: 9, ConnID: 77, Direction: ebpf.TLSDirRead, Data: resp}

	var entries []*api.Entry
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		entries = drain(s)
		if len(entries) > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(entries) != 1 {
		t.Fatalf("got %d entries, want 1 (%+v)", len(entries), entries)
	}
	if entries[0].Protocol != api.ProtocolPostgres {
		t.Errorf("protocol = %q, want postgres (sniff dispatched to the wrong dissector)", entries[0].Protocol)
	}
	if entries[0].Request.Query != "SELECT id FROM t" {
		t.Errorf("query = %q, want %q", entries[0].Request.Query, "SELECT id FROM t")
	}
}

// TestConsumeTLSRealTupleEndpoints: when the eBPF record carries a resolved
// 4-tuple (Phase 2b kprobe), the emitted entry shows the real IPs/ports, not
// the synthetic pid:<n> endpoint.
func TestConsumeTLSRealTupleEndpoints(t *testing.T) {
	s := newSink("", "", "n", discardLogger())
	p := newPipeline(s, "n", "1.2.3.4", discardLogger())
	src := newFakeTLSSource()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go p.consumeTLS(ctx, src)

	req := "GET /health HTTP/1.1\r\nHost: x\r\n\r\n"
	resp := "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
	tuple := ebpf.TLSRecord{PID: 1, TID: 2, ConnID: 9, SrcIP: "10.1.2.3", DstIP: "10.4.5.6", SrcPort: 44000, DstPort: 8443}

	w := tuple
	w.Direction, w.Data = ebpf.TLSDirWrite, []byte(req)
	r := tuple
	r.Direction, r.Data = ebpf.TLSDirRead, []byte(resp)
	src.ch <- w
	src.ch <- r

	var entries []*api.Entry
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if entries = drain(s); len(entries) > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(entries) != 1 {
		t.Fatalf("got %d entries, want 1", len(entries))
	}
	e := entries[0]
	if e.Source.IP != "10.1.2.3" || e.Destination.IP != "10.4.5.6" {
		t.Errorf("endpoints = %s -> %s, want 10.1.2.3 -> 10.4.5.6 (real tuple, not pid:)", e.Source.IP, e.Destination.IP)
	}
	if e.Destination.Port != 8443 {
		t.Errorf("dst port = %d, want 8443", e.Destination.Port)
	}
}

// TestConsumeTLSServerSidePostgres proves capture works when the traced
// process is the SERVER (e.g. a CNPG Postgres pod's OpenSSL): the eBPF write
// direction then carries backend messages (responses) and read carries the
// client's queries (requests) — inverted from the client case. Content-based
// role detection must still produce a correct protocol=postgres entry.
func TestConsumeTLSServerSidePostgres(t *testing.T) {
	s := newSink("", "", "n", discardLogger())
	p := newPipeline(s, "n", "1.2.3.4", discardLogger())
	src := newFakeTLSSource()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go p.consumeTLS(ctx, src)

	// SSL_read on the server = what the client sent = requests.
	readReq := append([]byte{}, startupMessage()...)
	readReq = append(readReq, pgMsg('Q', []byte("SELECT email FROM users\x00"))...)
	// SSL_write on the server = what the server sent = responses. Starts with
	// AuthenticationOk ('R'), the unambiguous backend opener, then the result.
	writeResp := append([]byte{}, pgMsg('R', []byte{0, 0, 0, 0})...)
	writeResp = append(writeResp, pgMsg('Z', []byte("I"))...) // startup is complete
	writeResp = append(writeResp, pgMsg('C', []byte("SELECT 1\x00"))...)
	writeResp = append(writeResp, pgMsg('Z', []byte("I"))...)

	src.ch <- ebpf.TLSRecord{PID: 8, TID: 3, ConnID: 55, Direction: ebpf.TLSDirWrite, Data: writeResp}
	src.ch <- ebpf.TLSRecord{PID: 8, TID: 3, ConnID: 55, Direction: ebpf.TLSDirRead, Data: readReq}

	var entries []*api.Entry
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		entries = drain(s)
		if len(entries) > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(entries) != 1 {
		t.Fatalf("got %d entries, want 1 (%+v)", len(entries), entries)
	}
	if entries[0].Protocol != api.ProtocolPostgres {
		t.Errorf("protocol = %q, want postgres", entries[0].Protocol)
	}
	if entries[0].Request.Query != "SELECT email FROM users" {
		t.Errorf("query = %q, want %q", entries[0].Request.Query, "SELECT email FROM users")
	}
}

// TestSniffTLS covers the protocol/role detection directly.
func TestSniffTLS(t *testing.T) {
	pgStart := startupMessage()
	cases := []struct {
		name    string
		head    []byte
		dirHint bool
		wantP   api.Protocol
		wantReq bool
	}{
		{"pg-startup", pgStart, false, api.ProtocolPostgres, true}, // client marker overrides hint
		{"pg-backend", pgMsg('T', []byte{0, 1}), false, api.ProtocolPostgres, false},
		{"pg-query-wrong-hint", pgMsg('Q', []byte("SELECT 1\x00")), false, api.ProtocolPostgres, true}, // 'Q' frontend overrides read hint (server-side)
		{"pg-auth-wrong-hint", pgMsg('R', []byte{0, 0, 0, 0}), true, api.ProtocolPostgres, false},      // 'R' backend overrides write hint (server-side)
		{"redis-cmd", []byte("*1\r\n$4\r\nPING\r\n"), false, api.ProtocolRedis, true},
		{"redis-reply", []byte("+OK\r\n"), true, api.ProtocolRedis, false},                             // '+' = reply, overrides hint
		{"amqp", []byte("AMQP\x00\x00\x09\x01"), false, api.ProtocolAMQP, true},
		{"http-req", []byte("GET / HTTP/1.1\r\n"), true, api.ProtocolHTTP, true},
		{"http-resp", []byte("HTTP/1.1 200 OK\r\n"), false, api.ProtocolHTTP, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			gotP, gotReq := sniffTLS(bufio.NewReader(strings.NewReader(string(c.head))), c.dirHint)
			if gotP != c.wantP || gotReq != c.wantReq {
				t.Errorf("sniffTLS = (%q,%v), want (%q,%v)", gotP, gotReq, c.wantP, c.wantReq)
			}
		})
	}
}

func TestSniffedRedisServerSideDirections(t *testing.T) {
	for _, reply := range []string{"+PONG\r\n", "*1\r\n$4\r\nPONG\r\n"} {
		t.Run(strings.TrimSpace(reply), func(t *testing.T) {
			s := newSink("", "", "n", discardLogger())
			p := newPipeline(s, "n", "", discardLogger())
			client := connID{srcIP: "client", dstIP: "server", srcPort: 50000, dstPort: 6380}
			server := connID{srcIP: client.dstIP, dstIP: client.srcIP, srcPort: client.dstPort, dstPort: client.srcPort}
			h2 := p.newH2Pair(client)
			p.consumeSniffedStream(client, strings.NewReader("*1\r\n$4\r\nPING\r\n"), false, &h2Direction{pair: h2, side: 0})
			p.consumeSniffedStream(server, strings.NewReader(reply), true, &h2Direction{pair: h2, side: 1})
			select {
			case e := <-s.ch:
				if e.Protocol != api.ProtocolRedis || e.Request.Command != "PING" || e.Response.Summary == "" || e.Pairing != "" {
					t.Fatalf("unexpected entry: %+v", e)
				}
			default:
				t.Fatal("request and reply were not paired")
			}
		})
	}
}

func TestSniffedRedisServerSideIntegerCommands(t *testing.T) {
	for _, command := range []string{"INCR", "TTL"} {
		t.Run(command, func(t *testing.T) {
			s := newSink("", "", "n", discardLogger())
			p := newPipeline(s, "n", "", discardLogger())
			client := connID{srcIP: "client", dstIP: "server", srcPort: 50000, dstPort: 6380}
			server := connID{srcIP: client.dstIP, dstIP: client.srcIP, srcPort: client.dstPort, dstPort: client.srcPort}
			h2 := p.newH2Pair(client)
			request := "*2\r\n$" + strconv.Itoa(len(command)) + "\r\n" + command + "\r\n$1\r\nk\r\n"
			p.consumeSniffedStream(client, strings.NewReader(request), false, &h2Direction{pair: h2, side: 0})
			p.consumeSniffedStream(server, strings.NewReader(":1\r\n"), true, &h2Direction{pair: h2, side: 1})
			select {
			case e := <-s.ch:
				if e.Request.Command != command+" k" || e.Response.Summary == "" || e.Pairing != "" {
					t.Fatalf("unexpected entry: %+v", e)
				}
			default:
				t.Fatal("request and integer reply were not paired")
			}
		})
	}
}

func TestSniffedRedisRepliesOnOpenStreams(t *testing.T) {
	for _, transport := range []string{"nonstandard-port", "decrypted"} {
		for _, reply := range []string{"+OK\r\n", ":1\r\n", "_\r\n", "*0\r\n", "*-1\r\n", "*1\r\n$4\r\nPING\r\n", "*2\r\n$1\r\na\r\n$1\r\nb\r\n"} {
			t.Run(transport+"/"+strings.TrimSpace(reply), func(t *testing.T) {
				s := newSink("", "", "n", discardLogger())
				p := newPipeline(s, "n", "", discardLogger())
				client := connID{srcIP: "client", dstIP: "server", srcPort: 50000, dstPort: 6380}
				server := connID{srcIP: client.dstIP, dstIP: client.srcIP, srcPort: client.dstPort, dstPort: client.srcPort}
				request := "*2\r\n$4\r\nMGET\r\n$1\r\na\r\n*1\r\n$4\r\nPING\r\n"
				reader, writer := io.Pipe()
				done := make(chan struct{})
				if transport == "nonstandard-port" {
					p.consumeStreamID(client, strings.NewReader(request))
					go func() { defer close(done); p.consumeStreamID(server, reader) }()
				} else {
					h2 := p.newH2Pair(client)
					p.consumeSniffedStream(client, strings.NewReader(request), true, &h2Direction{pair: h2, side: 0})
					go func() { defer close(done); p.consumeSniffedStream(server, reader, false, &h2Direction{pair: h2, side: 1}) }()
				}
				defer func() { _ = writer.Close(); <-done }()
				go func() { _, _ = io.WriteString(writer, reply) }()
				select {
				case e := <-s.ch:
					if e.Protocol != api.ProtocolRedis || e.Request.Command != "MGET a" || e.Pairing != "" {
						t.Fatalf("unexpected first entry: %+v", e)
					}
				case <-time.After(2 * time.Second):
					t.Fatal("reply was not processed while stream remained open")
				}
				go func() { _, _ = io.WriteString(writer, "+PONG\r\n") }()
				select {
				case e := <-s.ch:
					if e.Request.Command != "PING" || e.Response.Summary != "PONG" || e.Pairing != "" {
						t.Fatalf("unexpected second entry: %+v", e)
					}
				case <-time.After(2 * time.Second):
					t.Fatal("following reply was not paired")
				}
				select {
				case e := <-s.ch:
					t.Fatalf("unexpected extra entry: %+v", e)
				default:
				}
			})
		}
	}
}

func TestSniffedRedisArrayReplyBeforeRequestEnqueued(t *testing.T) {
	for _, transport := range []string{"nonstandard-port", "decrypted"} {
		t.Run(transport, func(t *testing.T) {
			s := newSink("", "", "n", discardLogger())
			p := newPipeline(s, "n", "", discardLogger())
			client := connID{srcIP: "client", dstIP: "server", srcPort: 50000, dstPort: 6380}
			server := connID{srcIP: client.dstIP, dstIP: client.srcIP, srcPort: client.dstPort, dstPort: client.srcPort}
			reader, writer := io.Pipe()
			done := make(chan struct{})
			go func() {
				defer close(done)
				if transport == "nonstandard-port" {
					p.consumeStreamID(server, reader)
				} else {
					h2 := p.newH2Pair(client)
					p.consumeSniffedStream(server, reader, false, &h2Direction{pair: h2, side: 1})
				}
			}()
			defer func() { _ = writer.Close(); <-done }()
			if _, err := io.WriteString(writer, "*1\r\n"); err != nil {
				t.Fatal(err)
			}
			p.consumeSniffedID(client, strings.NewReader("*2\r\n$4\r\nMGET\r\n$1\r\na\r\n"), true)
			go func() { _, _ = io.WriteString(writer, "$1\r\na\r\n") }()
			select {
			case e := <-s.ch:
				if e.Request.Command != "MGET a" || e.Response.Summary == "" || e.Pairing != "" {
					t.Fatalf("unexpected entry: %+v", e)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("array reply was not paired")
			}
		})
	}
}

func TestRedisEmptyArraySniffDoesNotWaitForNextByte(t *testing.T) {
	for _, reply := range []string{"*0\r\n", "*-1\r\n"} {
		t.Run(strings.TrimSpace(reply), func(t *testing.T) {
			reader, writer := io.Pipe()
			done := make(chan bool, 1)
			go func() { done <- redisArrayStartsCommand(bufio.NewReader(reader)) }()
			defer func() { _ = writer.Close(); _ = reader.Close() }()
			go func() { _, _ = io.WriteString(writer, reply) }()
			select {
			case command := <-done:
				if command {
					t.Fatal("empty array classified as command")
				}
			case <-time.After(2 * time.Second):
				t.Fatal("sniff waited beyond the complete array header")
			}
		})
	}
}

// TestChanPipeTruncatesOnLag exercises chanPipe's backpressure policy directly:
// push must never block, and once the buffer overflows the pipe delivers the
// already-buffered prefix in order and then EOF (a clean truncation) rather than
// dropping an interior chunk and desyncing the stream parser.
func TestChanPipeTruncatesOnLag(t *testing.T) {
	c := newChanPipe(2)
	c.push([]byte("a"))
	c.push([]byte("b"))
	c.push([]byte("c")) // buffer full: "c" is not enqueued; pipe marks itself lagged

	var got []byte
	buf := make([]byte, 1)
	for {
		n, err := c.Read(buf)
		got = append(got, buf[:n]...)
		if errors.Is(err, errTLSCaptureGap) {
			break
		}
		if err != nil {
			t.Fatalf("Read: %v", err)
		}
	}
	if string(got) != "ab" {
		t.Errorf("got %q, want %q (buffered prefix then a gap error, no interior drop)", got, "ab")
	}
}

func TestChanPipeCloseUnblocksRead(t *testing.T) {
	c := newChanPipe(2)
	c.Close()
	buf := make([]byte, 1)
	if _, err := c.Read(buf); err == nil {
		t.Error("Read after Close() should return an error (io.EOF)")
	}
}

// TestConsumeTLSLaggedTombstone: a Lagged record (backpressure dropped one of
// the connection's interior chunks upstream — see the ebpf loader's
// drainLoop) must close the stream with a clean truncation and count the
// drop. Later records for that SSL object must never be treated as a fresh stream.
func TestConsumeTLSLaggedTombstone(t *testing.T) {
	s := newSink("", "", "n", discardLogger())
	p := newPipeline(s, "n", "1.2.3.4", discardLogger())
	src := newFakeTLSSource()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		p.consumeTLS(ctx, src)
	}()

	// Half a request, then the tombstone: no entry may be emitted from the
	// truncated stream, and the lag counter must tick.
	src.ch <- ebpf.TLSRecord{PID: 1, TID: 7, ConnID: 42, Direction: ebpf.TLSDirWrite,
		Data: []byte("GET /partial HTTP/1.1\r\nHost: e")}
	src.ch <- ebpf.TLSRecord{PID: 1, ConnID: 42, Lagged: true}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && s.tlsLagDrops.Load() == 0 {
		time.Sleep(5 * time.Millisecond)
	}

	if got := s.tlsLagDrops.Load(); got != 1 {
		t.Fatalf("tlsLagDrops = %d, want 1", got)
	}
	if got := drain(s); len(got) != 0 {
		t.Fatalf("truncated stream emitted %d entries, want 0", len(got))
	}

	// A slice that looks like a complete exchange doesn't prove a new SSL object.
	src.ch <- ebpf.TLSRecord{PID: 1, TID: 7, ConnID: 42, Direction: ebpf.TLSDirWrite,
		Data: []byte("GET /fresh HTTP/1.1\r\nHost: example.com\r\n\r\n")}
	src.ch <- ebpf.TLSRecord{PID: 1, TID: 7, ConnID: 42, Direction: ebpf.TLSDirRead,
		Data: []byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")}
	_ = src.Close()

	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("TLS readers did not finish on source shutdown")
	}
	if entries := drain(s); len(entries) != 0 {
		t.Fatalf("post-tombstone entries = %+v, want none from the quarantined stream", entries)
	}
}

func TestConsumeTLSLossDoesNotCompleteCloseDelimitedBody(t *testing.T) {
	p, src := startTLSIdentityPipeline(t, 4)
	rec := ebpf.TLSRecord{PID: 1, ConnID: 42, TID: 7}
	sendTLSIdentityRecord(src, rec, ebpf.TLSDirWrite, "GET /status HTTP/1.1\r\nHost: test\r\n\r\n")
	waitTLSIdentity(t, "request parsed", func() bool { return tlsIdentityPending(p) == 1 })
	sendTLSIdentityRecord(src, rec, ebpf.TLSDirRead, "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\npartial")
	rec.Lagged = true
	src.ch <- rec
	e := nextTLSIdentityEntry(t, p.sink)
	if e.Response.HTTP == nil || e.Response.HTTP.BodyState != api.HTTPBodyIncomplete {
		t.Fatalf("known capture gap looked like clean HTTP EOF: %+v", e.Response.HTTP)
	}
}
