package worker

import (
	"sync/atomic"

	"github.com/pablocolson/k8shark/pkg/api"
)

// The worker bounds the two places that retain captured payloads by bytes, not
// only by count: the pairing maps (requests waiting for a reply) and the sink
// queue (entries waiting for the hub). Counts alone allow 100,000 pending keys
// of up to reqBacklogCap requests each, every one holding a body.
//
// Both sizes are estimates: the retained variable-length data plus a fixed
// allowance for the structs holding it. A raw sample shared by several entries
// of one connection is counted once per reference, so the estimate errs high.
const (
	pendingOverhead = 512  // pending slot, endpoints and map entry
	entryOverhead   = 1024 // api.Entry itself
)

// pairingBudget is the PairingReason of requests the byte budget gave up on.
const pairingBudget = "pending memory budget exhausted"

// reservePendingLocked charges n bytes of pairing state, or counts a drop and
// reports false when that would exceed the budget. Caller holds p.mu.
func (p *pipeline) reservePendingLocked(n int) bool {
	if int64(n) > p.pendingBudget-p.pendingBytes {
		p.sink.pendingBudgetDrops.Add(1)
		return false
	}
	p.pendingBytes += int64(n)
	raiseHighWater(&p.sink.pendingHighWater, uint64(p.pendingBytes))
	return true
}

// releasePendingLocked returns a slot's charge and zeroes it, so releasing a
// slot twice is harmless. Every path that removes a request from a pairing map
// must call it. Caller holds p.mu.
func (p *pipeline) releasePendingLocked(charge *int) {
	p.pendingBytes -= int64(*charge)
	*charge = 0
}

// releasePending is releasePendingLocked for callers not holding p.mu.
func (p *pipeline) releasePending(charge *int) {
	p.mu.Lock()
	p.releasePendingLocked(charge)
	p.mu.Unlock()
}

func raiseHighWater(mark *atomic.Uint64, v uint64) {
	for {
		old := mark.Load()
		if v <= old || mark.CompareAndSwap(old, v) {
			return
		}
	}
}

// entryBytes estimates what an entry retains while queued. It must stay a pure
// function of the entry: the sink adds it on enqueue and subtracts it again on
// dequeue, which is sound because entries are immutable once emitted.
func entryBytes(e *api.Entry) int64 {
	n := entryOverhead + payloadBytes(&e.Request) + payloadBytes(&e.Response)
	if e.L4 != nil {
		n += len(e.L4.HeaderHex)
	}
	if d := e.HTTP2; d != nil {
		n += 64 + len(d.Outcome) + len(d.Reason)
		if d.GRPC != nil {
			n += 48 + len(d.GRPC.Service) + len(d.GRPC.Method)
		}
	}
	return int64(n)
}

func rawBytes(r *api.RawView) int {
	if r == nil {
		return 0
	}
	return len(r.Data) + len(r.Hex)
}

// payloadBytes sums the variable-length data one side of an exchange retains.
func payloadBytes(p *api.Payload) int {
	n := len(p.Summary) + len(p.Body) + len(p.Method) + len(p.Path) + len(p.Host) +
		len(p.Question) + len(p.Answer) + len(p.Command) + len(p.Query) +
		len(p.Exchange) + len(p.RoutingKey) + len(p.Queue) + len(p.ContentType) +
		len(p.CorrelationID) + len(p.ReplyTo) + len(p.MessageID) +
		mapBytes(p.Headers) + rawBytes(p.Raw)
	if p.HTTP != nil {
		n += mapBytes(p.HTTP.Query) + mapBytes(p.HTTP.Trailers)
	}
	if d := p.DNS; d != nil {
		for _, q := range d.Questions {
			n += 48 + len(q.Name)
		}
		for _, section := range [][]api.DNSRecord{d.Answers, d.Authority, d.Additional} {
			for _, r := range section {
				n += 64 + len(r.Name) + len(r.Data)
			}
		}
	}
	if r := p.Redis; r != nil {
		n += stringsBytes(r.Args) + len(r.Reply) + mapBytes(r.Attributes)
	}
	if pg := p.Postgres; pg != nil {
		n += len(pg.StatementName) + len(pg.Portal) + len(pg.Tag) + stringsBytes(pg.Params)
		for _, c := range pg.Columns {
			n += 40 + len(c.Name)
		}
		for _, r := range pg.Results {
			n += 48 + len(r.Tag) + len(r.SQLState)
		}
		if e := pg.Error; e != nil {
			n += len(e.Message) + len(e.Detail) + len(e.Hint) + len(e.Where)
		}
	}
	if my := p.MySQL; my != nil {
		n += len(my.Command) + len(my.SQLState) + len(my.ErrorMessage)
		for _, r := range my.Results {
			n += 64 + len(r.Kind)
			for _, c := range r.Columns {
				n += 32 + len(c.Name) + len(c.Type)
			}
		}
	}
	if m := p.Mongo; m != nil {
		n += len(m.Command) + len(m.Collection) + len(m.Database) + len(m.ErrMsg)
	}
	if k := p.Kafka; k != nil {
		n += len(k.Topic) + len(k.ClientID) + len(k.GroupID) + len(k.ErrorTopic)
	}
	return n
}

// 32 and 16 bytes cover the map entry's and the slice element's string headers.
func mapBytes(m map[string]string) int {
	n := 0
	for k, v := range m {
		n += 32 + len(k) + len(v)
	}
	return n
}

func stringsBytes(s []string) int {
	n := 0
	for _, v := range s {
		n += 16 + len(v)
	}
	return n
}
