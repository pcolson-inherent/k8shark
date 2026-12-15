package worker

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/pablocolson/k8shark/pkg/api"
)

func TestMemcachedTextPairingAndPrivacy(t *testing.T) {
	value := strings.Repeat("secret-value\r\nEND\r\n", 1<<16)
	req := "gets secret-key1 secret-key2 secret-key3\r\n" +
		"set secret-key4 0 0 12 noreply\r\nsecret-value\r\n" +
		"cas secret-key1 0 0 12 17\r\nsecret-value\r\n" +
		"delete secret-key1\r\nget secret-key2\r\n"
	resp := fmt.Sprintf("VALUE secret-key1 0 %d 17\r\n%s\r\nVALUE secret-key3 0 1 18\r\nx\r\nEND\r\n", len(value), value) +
		"EXISTS\r\nSERVER_ERROR secret-error\r\nEND\r\n"

	got := memcachedExchange(req, resp)
	if len(got) != 5 {
		t.Fatalf("got %d entries, want 5", len(got))
	}
	for i, want := range []struct {
		command, status string
		detail          string
	}{
		{"set", "", `"outcome":"noreply"`},
		{"gets", "success", fmt.Sprintf(`"hits":2,"valueBytes":%d`, len(value)+1)},
		{"cas", "warning", `"outcome":"exists"`},
		{"delete", "error", `"outcome":"error"`},
		{"get", "success", `"hits":0,"valueBytes":0`},
	} {
		e := got[i]
		b, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		entry := string(b)
		if e.Protocol != "memcached" || e.Request.Command != want.command || e.Status != want.status ||
			e.Pairing != "" || !strings.Contains(entry, want.detail) {
			t.Errorf("entry %d: want %+v, got %s", i, want, entry)
		}
		if strings.Contains(entry, "secret-") || e.Request.Raw != nil || e.Response.Raw != nil ||
			e.Request.Body != "" || e.Response.Body != "" {
			t.Errorf("entry %d retained private wire data: %s", i, entry)
		}
		if want.command == "gets" && !strings.Contains(entry, `"keys":3`) {
			t.Errorf("gets must report three requested keys: %s", entry)
		}
	}
}

func TestMemcachedSkipsUnsupportedStreams(t *testing.T) {
	for _, wire := range []struct{ req, resp string }{
		{"\x80\x00\x00\x01\x00\x00", "\x81\x00\x00\x00\x00\x00"},
		{"mg key v\r\n", "VA 5\r\nvalue\r\n"},
		{"garbage\r\nget key\r\n", "\xff\x00\r\nEND\r\n"},
		{"get key\r\n", "VA 5\r\nvalue\r\nEND\r\n"},
	} {
		if got := memcachedExchange(wire.req, wire.resp); len(got) != 0 {
			t.Errorf("unsupported stream produced %d entries for %q / %q", len(got), wire.req, wire.resp)
		}
	}
}

func memcachedExchange(req, resp string) []*api.Entry {
	p, s := fuzzPipeline()
	reqNet, reqTr, respNet, respTr := flows(41211, 11211)
	p.consumeStream(reqNet, reqTr, strings.NewReader(req))
	p.consumeStream(respNet, respTr, strings.NewReader(resp))
	return drain(s)
}

func TestMemcachedNoReplyHasUnknownLatency(t *testing.T) {
	got := memcachedExchange("set key 0 0 1 noreply\r\nx\r\nget key\r\n", "END\r\n")
	if len(got) != 2 {
		t.Fatalf("got %d entries, want noreply SET and GET", len(got))
	}
	if !got[0].OneWay || !got[0].LatencyUnknown || got[0].HasLatency() || got[0].Request.Memcached.Outcome != "noreply" ||
		got[1].LatencyUnknown || !got[1].HasLatency() || got[1].Request.Command != "get" || got[1].Response.Memcached.Outcome != "miss" {
		t.Errorf("unexpected noreply/GET timing or pairing: %+v / %+v", got[0], got[1])
	}
}
