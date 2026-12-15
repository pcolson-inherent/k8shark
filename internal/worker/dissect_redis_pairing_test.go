package worker

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/pablocolson/k8shark/pkg/api"
)

func TestRedisSubscriptionConfirmations(t *testing.T) {
	for _, wire := range []string{"*", ">"} {
		t.Run(wire, func(t *testing.T) {
			s := newSink("", "", "n", discardLogger())
			p := newPipeline(s, "n", "", discardLogger())
			reqNet, reqTr, respNet, respTr := flows(40011, redisPort)
			otherReqNet, otherReqTr, otherRespNet, otherRespTr := flows(40012, redisPort)
			p.consumeRedis(reqNet, reqTr, strings.NewReader("SUBSCRIBE a b c a\r\nPSUBSCRIBE p*\r\nUNSUBSCRIBE\r\nPING\r\n"), true, api.ProtocolRedis)
			p.consumeRedis(otherReqNet, otherReqTr, strings.NewReader("LRANGE key 0 -1\r\n"), true, api.ProtocolRedis)
			ack := func(kind, channel string, count int) string {
				return fmt.Sprintf("%s3\r\n$%d\r\n%s\r\n$%d\r\n%s\r\n:%d\r\n", wire, len(kind), kind, len(channel), channel, count)
			}
			resp := ack("subscribe", "a", 1) + ack("subscribe", "b", 2) +
				wire + "3\r\n$7\r\nmessage\r\n$1\r\na\r\n$5\r\nhello\r\n" +
				ack("subscribe", "c", 3) + ack("subscribe", "a", 3) +
				ack("psubscribe", "p*", 4) + ack("unsubscribe", "b", 3) +
				ack("unsubscribe", "a", 2) + ack("unsubscribe", "c", 1) + "+PONG\r\n"
			p.consumeRedis(respNet, respTr, strings.NewReader(resp), false, api.ProtocolRedis)
			p.consumeRedis(otherRespNet, otherRespTr, strings.NewReader("*3\r\n$7\r\nmessage\r\n$1\r\na\r\n$5\r\nhello\r\n"), false, api.ProtocolRedis)

			entries := make(map[string]*api.Entry)
			for _, e := range drain(s) {
				if e.Pairing != "" {
					t.Errorf("unexpected unpaired entry: %q, %q (%s)", e.Request.Command, e.Response.Summary, e.Pairing)
				}
				if entries[e.Request.Command] != nil {
					t.Errorf("duplicate entry for %q", e.Request.Command)
				}
				entries[e.Request.Command] = e
			}
			for cmd, reply := range map[string]string{
				"SUBSCRIBE a b c a": "subscribe", "PSUBSCRIBE p*": "psubscribe", "UNSUBSCRIBE": "unsubscribe",
				"PING": "PONG", "LRANGE key 0 -1": "(array, 3 elements)", "message a": "hello",
			} {
				e := entries[cmd]
				if e == nil || !strings.Contains(e.Response.Summary, reply) {
					t.Errorf("%s: want reply containing %q, got %+v", cmd, reply, e)
				}
			}
		})
	}
}

func TestRedisIncompleteSubscriptionDoesNotStealNextConfirmation(t *testing.T) {
	p, s := fuzzPipeline()
	reqNet, reqTr, respNet, respTr := flows(40011, redisPort)
	req := "*3\r\n$9\r\nSUBSCRIBE\r\n$1\r\na\r\n$1\r\nb\r\n" +
		"*2\r\n$9\r\nSUBSCRIBE\r\n$1\r\nc\r\n" +
		"*1\r\n$4\r\nPING\r\n"
	resp := ">3\r\n$9\r\nsubscribe\r\n$1\r\na\r\n:1\r\n" +
		">3\r\n$9\r\nsubscribe\r\n$1\r\nc\r\n:3\r\n" +
		"+PONG\r\n"
	p.consumeRedis(reqNet, reqTr, strings.NewReader(req), true, api.ProtocolRedis)
	p.consumeRedis(respNet, respTr, strings.NewReader(resp), false, api.ProtocolRedis)
	var unpairedRequests, unpairedResponses int
	for _, e := range drain(s) {
		switch e.Pairing {
		case api.PairingUnpairedRequest:
			unpairedRequests++
		case api.PairingUnpairedResponse:
			unpairedResponses++
		default:
			t.Errorf("unexpected paired or standalone entry after incomplete acknowledgements: %+v", e)
		}
	}
	if unpairedRequests != 3 || unpairedResponses != 2 {
		t.Errorf("got %d unpaired requests and %d unpaired responses, want 3 and 2", unpairedRequests, unpairedResponses)
	}
}

func TestRedisSelectAndRedirects(t *testing.T) {
	s := newSink("", "", "n", discardLogger())
	p := newPipeline(s, "n", "", discardLogger())
	reqNet, reqTr, respNet, respTr := flows(40013, redisPort)
	req := "SELECT 2\r\nGET foo\r\nSELECT 3\r\nGET bar\r\nGET baz\r\nGET qux\r\n"
	resp := "+OK\r\n+foo\r\n-ERR DB index is out of range\r\n-MOVED 0 127.0.0.1:6380\r\n-ASK 16383 [::1]:6381\r\n-WRONGTYPE wrong kind of value\r\n"
	p.consumeRedis(reqNet, reqTr, strings.NewReader(req), true, api.ProtocolValkey)
	p.consumeRedis(respNet, respTr, strings.NewReader(resp), false, api.ProtocolValkey)
	got := drain(s)
	if len(got) != 6 {
		t.Fatalf("got %d entries, want 6", len(got))
	}
	for _, e := range got[1:] {
		if e.Request.Redis.DBIndex != 2 {
			t.Errorf("%s: DB = %d, want last successful SELECT's DB 2", e.Request.Command, e.Request.Redis.DBIndex)
		}
	}
	for i, want := range []string{
		`"errorKind":"other"`,
		`"errorKind":"moved","slot":0,"redirectTarget":"127.0.0.1:6380"`,
		`"errorKind":"ask","slot":16383,"redirectTarget":"[::1]:6381"`,
		`"errorKind":"wrongtype"`,
	} {
		e := got[i+2]
		b, err := json.Marshal(e.Response.Redis)
		if err != nil {
			t.Fatal(err)
		}
		if e.Status != "error" || !strings.Contains(string(b), want) {
			t.Errorf("%s: status=%q detail=%s, want %s", e.Request.Command, e.Status, b, want)
		}
	}
}

func TestRedisPushHasUnknownLatency(t *testing.T) {
	for _, proto := range []api.Protocol{api.ProtocolRedis, api.ProtocolValkey} {
		t.Run(string(proto), func(t *testing.T) {
			p, s := fuzzPipeline()
			reqNet, reqTr, respNet, respTr := flows(40011, redisPort)
			p.consumeRedis(reqNet, reqTr, strings.NewReader("GET key\r\n"), true, proto)
			p.consumeRedis(respNet, respTr, strings.NewReader(">3\r\n+message\r\n+channel\r\n+value\r\n+OK\r\n"), false, proto)
			got := drain(s)
			if len(got) != 2 {
				t.Fatalf("got %d entries, want push and GET", len(got))
			}
			if !got[0].OneWay || !got[0].LatencyUnknown || got[0].HasLatency() || got[1].LatencyUnknown || !got[1].HasLatency() || got[1].Response.Summary != "OK" {
				t.Errorf("unexpected push/GET timing or pairing: %+v / %+v", got[0], got[1])
			}
		})
	}
}
