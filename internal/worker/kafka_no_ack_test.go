package worker

import (
	"bytes"
	"fmt"
	"testing"
)

func TestKafkaProduceNoAckAndFollowingRequest(t *testing.T) {
	for _, version := range []int16{2, 7, 9, 13} {
		for _, acks := range []int16{0, 1, -1} {
			t.Run(fmt.Sprintf("v%d_acks%d", version, acks), func(t *testing.T) {
				s := newSink("", "", "n", discardLogger())
				p := newPipeline(s, "n", "1.2.3.4", discardLogger())
				rNet, rTr, sNet, sTr := flows(40600, kafkaPort)
				req := kafkaReqHeaderBytes(0, version, 42, "c")
				if version >= 9 {
					req = append(req, 0, 0) // empty header tags, null compact transactional ID
				} else if version >= 3 {
					req = appendU16(req, 0xffff)
				}
				req = appendU16(req, uint16(acks))
				p.consumeStream(rNet, rTr, bytes.NewReader(kafkaFrame(req)))
				got := drain(s)
				if acks == 0 {
					if len(got) != 1 || got[0].HasLatency() || got[0].Status != "" || got[0].Response.Kafka != nil || got[0].Pairing != "" {
						t.Fatalf("no-ack observation: %+v", got)
					}
					if n := pendingBytesNow(p); n != 0 {
						t.Fatalf("no-ack retained %d pending bytes", n)
					}
				} else if len(got) != 0 || pendingBytesNow(p) == 0 {
					t.Fatalf("acknowledged request should be pending: %+v", got)
				}
				// A subsequent acknowledged request must still pair with its own reply.
				next := kafkaFrame(append(kafkaReqHeaderBytes(0, 7, 43, "c"), kafkaProduceReqBody("next")...))
				p.consumeStream(rNet, rTr, bytes.NewReader(next))
				p.consumeStream(sNet, sTr, bytes.NewReader(kafkaFrame(kafkaProduceRespPayload(43, "next", 0))))
				got = drain(s)
				if len(got) != 1 || got[0].Request.Kafka.CorrelationID != 43 || !got[0].HasLatency() || got[0].Status != "success" {
					t.Fatalf("following exchange: %+v", got)
				}
				if acks != 0 {
					p.consumeStream(sNet, sTr, bytes.NewReader(kafkaFrame(kafkaProduceRespPayload(42, "first", 0))))
					got = drain(s)
					if len(got) != 1 || got[0].Request.Kafka.CorrelationID != 42 || !got[0].HasLatency() {
						t.Fatalf("first exchange: %+v", got)
					}
				}
				if n := pendingBytesNow(p); n != 0 {
					t.Fatalf("completed exchanges retained %d pending bytes", n)
				}
			})
		}
	}
}

func TestKafkaProduceNoAckPartialHeader(t *testing.T) {
	for _, body := range [][]byte{nil, {0}, {0, 0}, {1}, {1, 2, 1}, {0, 2, 'x'}} {
		if kafkaProduceNoAck(0, 9, body) {
			t.Fatalf("partial flexible header/body recognized as no-ack: %x", body)
		}
	}
	if kafkaProduceNoAck(0, 7, []byte{0xff}) || kafkaProduceNoAck(0, 2, []byte{0}) || kafkaProduceNoAck(0, 14, []byte{0, 0, 0, 0}) {
		t.Fatal("partial or unsupported Produce recognized as no-ack")
	}
}
