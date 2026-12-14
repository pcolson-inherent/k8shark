package hub

import (
	"container/list"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pablocolson/k8shark/pkg/api"
)

const (
	maxPendingHTTPExports  = 4096
	pendingHTTPExportBytes = 32 << 20
)

type httpExportKey struct {
	id, node, generation string
	timestamp            time.Time
	status               int
}

func httpExportIdentity(e *api.Entry) httpExportKey {
	return httpExportKey{e.ID, e.Node, e.HubCaptureGeneration, e.Timestamp.UTC(), e.StatusCode}
}

type pendingHTTPExport struct {
	key httpExportKey
	seq int64
	raw []byte
}

// pendingHTTPExports retains immutable ingest JSON independently of history.
// The oldest opens are discarded under pressure, including streams whose final
// update was lost upstream. Taking a snapshot consumes its export eligibility.
type pendingHTTPExports struct {
	mu      sync.Mutex
	order   list.List
	byKey   map[httpExportKey]*list.Element
	bytes   int
	dropped atomic.Uint64
}

func (p *pendingHTTPExports) add(e *api.Entry, raw []byte) {
	if len(raw) == 0 || cap(raw) > pendingHTTPExportBytes {
		p.dropped.Add(1)
		return
	}
	key := httpExportIdentity(e)
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.byKey[key] != nil {
		return
	}
	var dropped uint64
	for len(p.byKey) >= maxPendingHTTPExports || p.bytes+cap(raw) > pendingHTTPExportBytes {
		p.remove(p.order.Front())
		dropped++
	}
	if p.byKey == nil {
		p.byKey = make(map[httpExportKey]*list.Element)
	}
	p.byKey[key] = p.order.PushBack(pendingHTTPExport{key: key, seq: e.Seq, raw: raw})
	p.bytes += cap(raw)
	if dropped > 0 {
		p.dropped.Add(dropped)
	}
}

func (p *pendingHTTPExports) take(key httpExportKey) pendingHTTPExport {
	p.mu.Lock()
	defer p.mu.Unlock()
	if item := p.byKey[key]; item != nil {
		return p.remove(item)
	}
	return pendingHTTPExport{}
}

func (p *pendingHTTPExports) remove(item *list.Element) pendingHTTPExport {
	entry := item.Value.(pendingHTTPExport)
	delete(p.byKey, entry.key)
	p.order.Remove(item)
	p.bytes -= cap(entry.raw)
	return entry
}
