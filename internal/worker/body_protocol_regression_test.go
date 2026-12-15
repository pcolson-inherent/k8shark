package worker

import (
	"encoding/binary"
	"strconv"
	"strings"
	"testing"

	"github.com/pablocolson/k8shark/pkg/api"
)

func publishFrames(parts ...string) string {
	args := []byte{0, 0, 0, 0, 0}
	wire := amqpFrame(amqpFrameMethod, 1, amqpMethod(amqpClassBasic, 40, args))
	size := 0
	for _, part := range parts {
		size += len(part)
	}
	hdr := make([]byte, 14)
	binary.BigEndian.PutUint16(hdr, amqpClassBasic)
	binary.BigEndian.PutUint64(hdr[4:], uint64(size))
	wire = append(wire, amqpFrame(amqpFrameHeader, 1, hdr)...)
	for _, part := range parts {
		wire = append(wire, amqpFrame(amqpFrameBody, 1, []byte(part))...)
	}
	return string(wire)
}

func TestAMQPContiguousPreviewAndAlignment(t *testing.T) {
	for _, tc := range []struct {
		name      string
		parts     []string
		cap       int
		enabled   bool
		want      string
		truncated bool
	}{
		{"cap", []string{"abcdefgh"}, 4, true, "abcd", true},
		{"frame gap", []string{strings.Repeat("a", amqpMaxCapture) + strings.Repeat("b", 16), "tail"}, amqpMaxCapture + 20, true, strings.Repeat("a", amqpMaxCapture), true},
		{"exact", []string{"abcd", "ef"}, 6, true, "abcdef", false},
		{"disabled", []string{"secret"}, 4, false, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newSink("", "", "n", discardLogger())
			p := newPipeline(s, "n", "", discardLogger())
			p.bodyCap, p.captureBodies = tc.cap, tc.enabled
			n, tr, _, _ := flows(40100, amqpPort)
			p.consumeAMQP(n, tr, strings.NewReader(amqpHeader+publishFrames(tc.parts...)+publishFrames("ok")), true)
			entries := drain(s)
			if len(entries) != 2 {
				t.Fatalf("got %d entries", len(entries))
			}
			size := 0
			for _, part := range tc.parts {
				size += len(part)
			}
			if e := entries[0]; e.Request.Body != tc.want || e.Request.Size != size || e.Request.Truncated != tc.truncated {
				t.Errorf("preview length=%d size=%d truncated=%v", len(e.Request.Body), e.Request.Size, e.Request.Truncated)
			}
			if entries[1].Request.Size != 2 || tc.enabled && entries[1].Request.Body != "ok" {
				t.Errorf("next message: %+v", entries[1].Request)
			}
		})
	}
}

func TestBodyCaptureOverridesSerializedProtocols(t *testing.T) {
	for _, profile := range []string{ProfileFull, ProfileMetadata} {
		for _, enabled := range []bool{false, true} {
			for _, raw := range []bool{false, true} {
				name := profile + "/bodies=" + strconv.FormatBool(enabled) + "/raw=" + strconv.FormatBool(raw)
				t.Run(name, func(t *testing.T) {
					o := Options{CaptureProfile: profile, CaptureBodies: enabled, RawBytes: -1}
					if raw {
						o.RawBytes = 4096
					}
					if err := o.ApplyCaptureProfile(func(flag string) bool { return flag == "capture-bodies" || flag == "raw-bytes" }); err != nil {
						t.Fatal(err)
					}
					s := newSink("", "", "n", discardLogger())
					s.trim = o.entryTrim()
					p := newPipeline(s, "n", "", discardLogger())
					p.applyCaptureOpts(o)
					n, tr, rn, rt := flows(40100, redisPort)
					p.consumeRedis(n, tr, strings.NewReader("*2\r\n$3\r\nGET\r\n$1\r\nk\r\n"), true, api.ProtocolRedis)
					p.consumeRedis(rn, rt, strings.NewReader("$6\r\nsecret\r\n"), false, api.ProtocolRedis)
					an, at, _, _ := flows(40101, amqpPort)
					p.consumeAMQP(an, at, strings.NewReader(amqpHeader+publishFrames("secret")), true)
					p.emitWSFrame(api.Endpoint{}, api.Endpoint{}, wsOpcodeText, []byte("secret"), 6)
					entries := drain(s)
					if len(entries) != 3 {
						t.Fatalf("got %d entries", len(entries))
					}
					for _, e := range entries {
						batch, _ := s.assembleBatch(e)
						has := strings.Contains(string(batch), "secret")
						if has != enabled {
							t.Errorf("%s serialized body presence=%v: %s", e.Protocol, has, batch)
						}
						if e.Protocol != api.ProtocolWS && (e.Request.Raw != nil || e.Response.Raw != nil) != raw {
							t.Errorf("%s raw retention differs from override", e.Protocol)
						}
						if e.Protocol == api.ProtocolAMQP && e.Request.Size != 6 || e.Protocol == api.ProtocolWS && e.Request.Size != 6 || e.Protocol == api.ProtocolRedis && e.Response.Size != 6 {
							t.Errorf("%s lost size", e.Protocol)
						}
					}
				})
			}
		}
	}
}
