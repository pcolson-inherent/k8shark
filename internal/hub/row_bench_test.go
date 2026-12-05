package hub

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/pablocolson/k8shark/pkg/api"
)

// wireEntry is a rich captured HTTP exchange (headers, JSON body, raw samples,
// L4), about 7.7 KB of JSON.
func wireEntry(id string) *api.Entry {
	e := benchEntry()
	e.ID = id
	headers := func(extra string) map[string]string {
		return map[string]string{
			"content-type": "application/json", "user-agent": "Mozilla/5.0 (X11; Linux x86_64) " + extra,
			"accept": "application/json, text/plain, */*", "accept-encoding": "gzip, deflate, br",
			"x-request-id": "3f1c9a62-6d1e-4f0b-9d3a-1c5b8e7a2f10", "x-forwarded-for": "10.2.3.4, 10.0.0.1",
			"traceparent": "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
		}
	}
	e.Request.Headers, e.Response.Headers = headers("request"), headers("response")
	e.Request.Raw = &api.RawView{Data: []byte(strings.Repeat("h", 600)), Bytes: 600}
	e.Response.Body = `{"items":[` + strings.Repeat(`{"id":4821,"sku":"A1-9","qty":3},`, 70) + `{}]}`
	e.Response.Size = len(e.Response.Body)
	e.Response.Raw = &api.RawView{Data: []byte(strings.Repeat("b", 2048)), Bytes: 4096, Truncated: true}
	e.Response.HTTP = &api.HTTPDetail{Version: "HTTP/1.1", ContentType: "application/json", TTFBMs: 12}
	e.L4 = &api.L4Info{SrcMAC: "02:00:00:00:00:01", DstMAC: "02:00:00:00:00:02", IPVersion: 4, TTL: 64,
		HeaderHex: strings.Repeat("0000  02 00 00 00 00 02 02 00  00 00 00 01 08 00 45 00\n", 4)}
	return e
}

// fanoutBatch is one 30 ms flush window at 2,000 entries/s.
const fanoutBatch = 60

// BenchmarkFanout measures one flush of fanoutBatch fresh entries, comparing
// full entries (what every viewer received before) with compact rows. Ingest is
// excluded; marshaling rows is included. wireB/entry is per viewer.
func BenchmarkFanout(b *testing.B) {
	for _, view := range []string{"full", viewCompact} {
		for _, viewers := range []int{1, 10} {
			b.Run(fmt.Sprintf("view=%s/viewers=%d", view, viewers), func(b *testing.B) {
				s := New(discardLogger(), Options{BufferSize: 1000})
				clients := make([]*frontClient, viewers)
				for i := range clients {
					clients[i] = registerFront(b, s, "", view == viewCompact)
				}
				var wire, seq int
				b.ReportAllocs()
				for b.Loop() {
					b.StopTimer()
					for range fanoutBatch {
						seq++
						e := wireEntry("e" + strconv.Itoa(seq))
						// Queued directly: broadcast would arm its own timer.
						s.pending = append(s.pending, pendingEntry{entry: e, raw: s.store.add(e)})
					}
					b.StartTimer()
					s.flushBroadcast()
					for i, c := range clients {
						frame := <-c.send
						c.queuedBytes.Add(-int64(len(frame)))
						if i == 0 {
							wire += len(frame)
						}
					}
				}
				b.ReportMetric(float64(wire)/float64(seq), "wireB/entry")
			})
		}
	}
}

// Rows must stay a small fraction of a rich entry.
func TestCompactRowWireSize(t *testing.T) {
	e := wireEntry("size")
	full, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	row, err := json.Marshal(compactEntry(e))
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("full %d B, row %d B (-%.0f%%)", len(full), len(row), 100*(1-float64(len(row))/float64(len(full))))
	if len(full) < 7000 || len(row)*5 > len(full) {
		t.Fatalf("full %d B, row %d B: expected a rich entry and a row under a fifth of it", len(full), len(row))
	}
}
