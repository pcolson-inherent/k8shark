package hub

import (
	"cmp"
	"encoding/json"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pablocolson/k8shark/pkg/api"
)

// store is a bounded, thread-safe ring buffer of the most recent entries plus
// rolling aggregate counters. It is the hub's only source of truth for the REST
// API and for replaying history to newly-connected front clients.
type store struct {
	mu            sync.RWMutex
	buf           []*api.Entry
	capacity      int
	next          int // write cursor into buf
	live          int
	orderedSuffix int // slots since the last Seq inversion, or zero when ordered
	byteBudget    int64
	retainedBytes int64

	// raw mirrors buf slot-for-slot with each entry's JSON. Published entries
	// are immutable: late corrections swap both the entry and its JSON. It
	// feeds the WS fan-out and history replay so neither ever re-marshals.
	raw [][]byte

	// rows caches each slot's compact JSON, filled on demand (see rowJSON).
	rows  []cachedRow
	rowMu sync.Mutex

	// byID indexes live buffer entries for O(1) get(). Kept in sync with buf:
	// an entry is added on write and removed when its slot is overwritten.
	byID map[string]int

	// total is the lifetime ingest count and the source of every entry's Seq.
	// It is atomic rather than mu-guarded so add() can assign Seq — and
	// therefore marshal the entry — *before* taking the ring lock. See add.
	// Readers that also read the mu-guarded aggregates must still load it
	// under the lock so the two agree; see stats().
	total atomic.Int64

	byProtocol map[string]int64
	byStatus   map[string]int64

	// rate holds the per-second ingest tallies behind Stats.EntriesPerSec and
	// the trailing 1m/5m windows, advanced lazily in add (see observeRate).
	// Guarded by mu.
	rate [rateWindowSeconds]rateBucket

	// now is the clock, injectable so tests can drive the rate windows without
	// sleeping. Defaults to time.Now.
	now func() time.Time

	// facets tracks observed field values for IFL autocomplete. It owns its
	// own mutex, fully decoupled from s.mu.
	facets *facetIndex
}

// rateWindowSeconds is the span the per-second buckets cover: 5 minutes, the
// widest window stats() reports (Last5m).
const rateWindowSeconds = 300

// liveRateSeconds is the trailing window behind Stats.EntriesPerSec.
const liveRateSeconds = 5

// rateBucket tallies one wall-clock second of ingest. sec is the unix second
// the bucket currently represents; a bucket whose sec doesn't match the second
// being written belongs to a window that has already scrolled past, so it is
// reset in place — that lazy advance is what keeps the window bounded without
// a sweeper goroutine or a slice whose head is forever re-sliced.
type rateBucket struct {
	sec      int64
	entries  int64
	errors   int64
	warnings int64
}

// resultPrealloc caps the up-front allocation of a query result slice. Most
// callers pass limit == capacity (the whole ring) while matching only a
// fraction of it, so sizing the result at limit would burn ~80KB per
// /api/summary poll for nothing; append grows past 512 cheaply in the rare
// case a query really does return more.
const resultPrealloc = 512

func newStore(capacity int, budgets ...int64) *store {
	budget := int64(64 << 20)
	if len(budgets) > 0 && budgets[0] > 0 {
		budget = budgets[0]
	}
	return &store{
		buf:        make([]*api.Entry, capacity),
		raw:        make([][]byte, capacity),
		rows:       make([]cachedRow, capacity),
		capacity:   capacity,
		byteBudget: budget,
		byID:       map[string]int{},
		byProtocol: map[string]int64{},
		byStatus:   map[string]int64{},
		now:        time.Now,
		facets:     newFacetIndex(),
	}
}

// add records an entry, updates aggregates, and returns the entry's cached
// JSON (marshaled exactly once, after Seq is assigned; nil on a marshal
// failure). The bytes are immutable — callers hand them straight to the WS
// fan-out.
func (s *store) add(e *api.Entry) []byte {
	// Seq comes from an atomic counter and the entry is marshaled *outside*
	// s.mu: reflection-based marshaling dominated the old critical section
	// (~2.4us of 3.3us), and this lock is the funnel every worker
	// connection's ingest goroutine passes through. The entry isn't published
	// anywhere until the Lock() below, so no reader can observe it half-built.
	e.Seq = s.total.Add(1)
	raw, _ := json.Marshal(e)

	now := s.now()

	s.mu.Lock()
	if int64(len(raw)) > s.byteBudget {
		s.countEntry(e)
		s.observeRate(e, now)
		s.mu.Unlock()
		s.facets.observe(e)
		return raw
	}

	// Track the most recent adjacent inversion. Both ends of any older
	// inversion leave the ring before the older end of this one does.
	if s.orderedSuffix > 0 {
		s.orderedSuffix++
	}
	if s.live > 0 && s.buf[s.slotFromNewest(0)].Seq > e.Seq {
		s.orderedSuffix = 1
	}

	// Invariant: the slot index is chosen and *both* mirrors (buf and raw) are
	// written within this single lock hold, so buf[i] and raw[i] can never
	// come from two different adds. Readers walking the ring therefore always
	// see an entry together with its own JSON — which is what lets the
	// snapshot helpers below copy the pair out and filter off-lock.
	if old := s.buf[s.next]; old != nil {
		// Evict the entry currently in this slot from the id index before
		// overwriting it (guarding against a same-id re-add having already
		// replaced the mapping).
		if idx, ok := s.byID[old.ID]; ok && idx == s.next {
			delete(s.byID, old.ID)
		}
		s.retainedBytes -= int64(len(s.raw[s.next]))
		s.dropRow(s.next)
	} else {
		s.live++
	}
	s.buf[s.next] = e
	s.raw[s.next] = raw
	s.retainedBytes += int64(len(raw))
	s.byID[e.ID] = s.next

	s.next = (s.next + 1) % s.capacity
	s.enforceByteBudget()

	s.countEntry(e)
	s.observeRate(e, now)

	s.mu.Unlock()

	// Facet observation uses its own mutex and must run outside store's
	// critical section, so it never extends store.mu's hold time.
	s.facets.observe(e)
	return raw
}

// Stats and Prometheus labels have fixed cardinality, independent of captured
// values. Keep the original values on the entry for display and filtering.
func (s *store) countEntry(e *api.Entry) {
	switch e.Protocol {
	case api.ProtocolHTTP, api.ProtocolDNS, api.ProtocolRedis, api.ProtocolValkey,
		api.ProtocolMemcached, api.ProtocolPostgres, api.ProtocolMySQL, api.ProtocolMongo,
		api.ProtocolKafka, api.ProtocolAMQP, api.ProtocolWS, api.ProtocolTCP, api.ProtocolUDP,
		api.ProtocolICMP, api.ProtocolCilium:
		s.byProtocol[string(e.Protocol)]++
	default:
		s.byProtocol["other"]++
	}
	switch e.Status {
	case "success", "warning", "error":
		s.byStatus[e.Status]++
	case "":
	default:
		s.byStatus["other"]++
	}
}

// enforceByteBudget evicts oldest entries first and clears the inversion marker
// when its older slot has been evicted. Caller holds s.mu.
func (s *store) enforceByteBudget() {
	for s.retainedBytes > s.byteBudget && s.live > 0 {
		oldest := (s.next - s.live + s.capacity) % s.capacity
		if old := s.buf[oldest]; old != nil {
			if idx, ok := s.byID[old.ID]; ok && idx == oldest {
				delete(s.byID, old.ID)
			}
		}
		s.retainedBytes -= int64(len(s.raw[oldest]))
		s.dropRow(oldest)
		s.buf[oldest] = nil
		s.raw[oldest] = nil
		s.live--
	}
	if s.orderedSuffix >= s.live {
		s.orderedSuffix = 0
	}
}

// lookup returns the entry currently stored as (id, seq), or nil once it was
// evicted or a newer entry took over its ID.
func (s *store) lookup(id string, seq int64) *api.Entry {
	if e := s.get(id); e != nil && e.Seq == seq {
		return e
	}
	return nil
}

// update applies a late, field-specific correction to the latest copy of the
// entry stored as (id, seq), without counting it as a new capture. apply gets a
// shallow copy (copy-on-write): it may assign fields, but must not mutate the
// maps, slices or structs they point to, which readers share. It returns false
// when it has nothing to change.
//
// The copy is marshaled outside the lock; if another correction swapped the
// slot meanwhile, apply runs again on that newer copy, so independent
// corrections compose in either order. An entry that was evicted, or whose ID
// now belongs to a newer entry, is left alone: updated is then nil.
func (s *store) update(id string, seq int64, apply func(*api.Entry) bool) (prev, updated *api.Entry, raw []byte, err error) {
	prev, updated, raw, _, _, err = s.updatePublished(id, seq, apply)
	return
}

func (s *store) updatePublished(id string, seq int64, apply func(*api.Entry) bool) (prev, updated *api.Entry, raw, publishedRaw []byte, retained bool, err error) {
	for {
		prev = s.lookup(id, seq)
		if prev == nil {
			return nil, nil, nil, nil, false, nil
		}
		cp := *prev
		if !apply(&cp) {
			return nil, nil, nil, nil, false, nil
		}
		cp.Rev = prev.Rev + 1
		raw, err = json.Marshal(&cp)
		if err != nil {
			return nil, nil, nil, nil, false, err
		}
		published := &cp
		publishedRaw = raw
		if cp.HTTPStreamRevision && !prev.HTTPStreamRevision && int64(len(raw)) > s.byteBudget {
			// Keep the full correction for export while retaining a bounded terminal
			// snapshot for history and live clients.
			trimmed := cp
			trimmed.Response.Body = ""
			trimmed.Response.Raw = nil
			trimmed.Response.Truncated = true
			if trimmed.Response.HTTP.BodyState == api.HTTPBodyComplete {
				http := *trimmed.Response.HTTP
				http.BodyState = api.HTTPBodyTruncatedPreview
				trimmed.Response.HTTP = &http
			}
			published = &trimmed
			publishedRaw, err = json.Marshal(published)
			if err != nil {
				return nil, nil, nil, nil, false, err
			}
		}
		swapped, retry, retained := s.swap(prev, published, publishedRaw)
		if retry {
			continue
		}
		if !swapped {
			return nil, nil, nil, nil, false, nil
		}
		return prev, published, raw, publishedRaw, retained, nil
	}
}

// swap replaces prev by updated in its slot. retry reports that a concurrent
// correction of the same entry got there first.
func (s *store) swap(prev, updated *api.Entry, raw []byte) (swapped, retry, retained bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	idx, ok := s.byID[prev.ID]
	if !ok || s.buf[idx].Seq != prev.Seq {
		return false, false, false
	}
	if s.buf[idx] != prev {
		return false, true, false
	}
	if int64(len(raw)) > s.byteBudget {
		if !updated.HTTPStreamRevision || prev.HTTPStreamRevision {
			return false, false, false
		}
		// Close the gap by shifting newer slots toward the removed slot.
		// Move cached rows and update only index entries that pointed at each slot.
		delete(s.byID, prev.ID)
		s.retainedBytes -= int64(len(s.raw[idx]))
		s.dropRow(idx)
		for next := (idx + 1) % s.capacity; next != s.next; next = (next + 1) % s.capacity {
			s.buf[idx], s.raw[idx], s.rows[idx] = s.buf[next], s.raw[next], s.rows[next]
			if s.byID[s.buf[idx].ID] == next {
				s.byID[s.buf[idx].ID] = idx
			}
			idx = next
		}
		s.buf[idx], s.raw[idx], s.rows[idx] = nil, nil, cachedRow{}
		s.next = idx
		s.live--
		s.orderedSuffix = 0
		for i := s.live - 1; i > 0; i-- {
			if s.buf[s.slotFromNewest(i)].Seq > s.buf[s.slotFromNewest(i-1)].Seq {
				s.orderedSuffix = i
			}
		}
		return true, false, false
	}
	s.retainedBytes += int64(len(raw) - len(s.raw[idx]))
	s.buf[idx], s.raw[idx] = updated, raw
	s.dropRow(idx)
	s.enforceByteBudget()
	return true, false, s.byID[updated.ID] == idx && s.buf[idx] == updated
}

// observeRate folds e into the per-second buckets. Caller holds the lock.
//
// Bucketing is by the entry's own timestamp — as the old full-ring walk was —
// clamped to now: an entry older than the whole window contributes to nothing,
// and one dated in the future (clock skew between nodes) is counted as current
// rather than being allowed to reset a bucket the window still needs.
func (s *store) observeRate(e *api.Entry, now time.Time) {
	nowSec := now.Unix()
	sec := e.Timestamp.Unix()
	if sec > nowSec {
		sec = nowSec
	}
	if nowSec-sec >= rateWindowSeconds {
		return
	}
	// sec is now within rateWindowSeconds of now, so it is safely positive and
	// the modulo needs no negative-value guard.
	b := &s.rate[sec%rateWindowSeconds]
	if b.sec != sec {
		*b = rateBucket{sec: sec}
	}
	b.entries++
	switch e.Status {
	case "error":
		b.errors++
	case "warning":
		b.warnings++
	}
}

// liveLen is how many ring slots currently hold an entry. Caller holds at
// least RLock.
func (s *store) liveLen() int {
	return s.live
}

// snapshotEntries copies up to depth of the live ring's entry pointers,
// newest sequence first. The copy is taken under RLock.
//
// Callers evaluate their match predicate on the returned slice *after* the
// lock is released. That is safe because an entry is immutable once add() has
// published it (see the raw field's comment — enrichment happens before add),
// so a pointer copied out of the ring keeps describing the same entry even
// after its slot has been recycled by a later add. The trade is deliberate:
// running an IFL predicate over a full ring costs milliseconds and megabytes
// of garbage, copying the same number of pointers costs tens of microseconds,
// and only the copy needs to hold the lock every ingest goroutine contends on.
func (s *store) snapshotEntries(depth int) []*api.Entry {
	return s.snapshotEntryPage(depth, nil)
}

func (s *store) snapshotEntryPage(depth int, beforeSeq *int64) []*api.Entry {
	s.mu.RLock()
	start, end, inverted := s.snapshotRange(depth, beforeSeq)
	out := make([]*api.Entry, 0, end-start)
	for i := start; i < end; i++ {
		e := s.buf[s.slotFromNewest(i)]
		if !inverted || beforeSeq == nil || e.Seq < *beforeSeq {
			out = append(out, e)
		}
	}
	s.mu.RUnlock()
	if inverted {
		slices.SortFunc(out, func(a, b *api.Entry) int { return cmp.Compare(b.Seq, a.Seq) })
		out = out[:min(len(out), depth)]
	}
	return out
}

// snapshotRaw is snapshotEntries plus each entry's cached JSON, as parallel
// slices. Slots whose JSON is missing (a marshal failure in add) are skipped.
func (s *store) snapshotRaw(depth int) ([]*api.Entry, [][]byte) {
	return s.snapshotRawPage(depth, nil)
}

func (s *store) snapshotRawPage(depth int, beforeSeq *int64) ([]*api.Entry, [][]byte) {
	s.mu.RLock()
	start, end, inverted := s.snapshotRange(depth, beforeSeq)
	page := rawSnapshot{
		entries: make([]*api.Entry, 0, end-start),
		raws:    make([][]byte, 0, end-start),
	}
	for i := start; i < end; i++ {
		idx := s.slotFromNewest(i)
		e, raw := s.buf[idx], s.raw[idx]
		if raw == nil && !inverted && end < s.live {
			end++
		}
		if raw != nil && (!inverted || beforeSeq == nil || e.Seq < *beforeSeq) {
			page.entries = append(page.entries, e)
			page.raws = append(page.raws, raw)
		}
	}
	s.mu.RUnlock()
	if inverted {
		sort.Sort(page)
		n := min(page.Len(), depth)
		page.entries, page.raws = page.entries[:n], page.raws[:n]
	}
	return page.entries, page.raws
}

type rawSnapshot struct {
	entries []*api.Entry
	raws    [][]byte
}

func (p rawSnapshot) Len() int           { return len(p.entries) }
func (p rawSnapshot) Less(i, j int) bool { return p.entries[i].Seq > p.entries[j].Seq }
func (p rawSnapshot) Swap(i, j int) {
	p.entries[i], p.entries[j] = p.entries[j], p.entries[i]
	p.raws[i], p.raws[j] = p.raws[j], p.raws[i]
}

// snapshotRange selects offsets from the newest slot. An inverted ring needs
// a full scan and sorts the copied candidates off-lock before truncating.
// Caller holds at least RLock.
func (s *store) snapshotRange(depth int, beforeSeq *int64) (start, end int, inverted bool) {
	if depth <= 0 {
		return 0, 0, false
	}
	if s.orderedSuffix > 0 {
		return 0, s.live, true
	}
	if beforeSeq != nil {
		start = sort.Search(s.live, func(i int) bool {
			return s.buf[s.slotFromNewest(i)].Seq < *beforeSeq
		})
	}
	return start, start + min(depth, s.live-start), false
}

func (s *store) slotFromNewest(offset int) int {
	return (s.next - 1 - offset + s.capacity) % s.capacity
}

// scanDepth is how far into the ring a limit-bounded query has to look: with
// no predicate the newest limit entries *are* the answer, so the snapshot can
// stop there; with one, any entry in the ring might match.
func (s *store) scanDepth(limit int, match func(*api.Entry) bool) int {
	if match == nil {
		return limit
	}
	return s.capacity
}

// page walks a newest-first snapshot and returns the indices of up to limit
// entries that satisfy the query.
//
// A non-nil anchor skips everything through the first entry with that ID.
// The page is empty when the anchor is absent. Predicates run off-lock.
// Indices (rather than entries) are returned so the struct-returning and
// cached-JSON variants of each query share one implementation and can never
// disagree about what a page contains.
func page(entries []*api.Entry, anchorID *string, limit int, match func(*api.Entry) bool) []int {
	out := make([]int, 0, min(limit, resultPrealloc))
	skipping := anchorID != nil
	for i, e := range entries {
		if skipping {
			if e.ID == *anchorID {
				skipping = false
			}
			continue
		}
		if match != nil && !match(e) {
			continue
		}
		out = append(out, i)
		if len(out) >= limit {
			break
		}
	}
	return out
}

// pick materialises page's indices as entries.
func pick(entries []*api.Entry, idx []int) []*api.Entry {
	out := make([]*api.Entry, len(idx))
	for i, j := range idx {
		out[i] = entries[j]
	}
	return out
}

// pickRaw materialises page's indices as the entries' cached JSON.
func pickRaw(raws [][]byte, idx []int) [][]byte {
	out := make([][]byte, len(idx))
	for i, j := range idx {
		out[i] = raws[j]
	}
	return out
}

// recent returns up to limit of the most recent entries, newest first, that
// satisfy match. A nil match accepts everything.
func (s *store) recent(limit int, match func(*api.Entry) bool) []*api.Entry {
	cand := s.snapshotEntries(s.scanDepth(limit, match))
	if match == nil {
		return cand // the snapshot is already capped at limit
	}
	return pick(cand, page(cand, nil, limit, match))
}

// recentRaw returns the cached JSON of up to limit of the most recent entries
// matching match, newest first — the zero-marshal path behind history replay
// and the /api/entries REST pages.
func (s *store) recentRaw(limit int, match func(*api.Entry) bool) [][]byte {
	entries, raws := s.snapshotRaw(s.scanDepth(limit, match))
	if match == nil {
		return raws // the snapshot is already capped at limit
	}
	return pickRaw(raws, page(entries, nil, limit, match))
}

// recentBefore returns up to limit entries strictly older than beforeID,
// newest first, satisfying match — the walk-back that powers "load older"
// pagination beyond what the WS replay/live buffer already surfaced. If
// beforeID isn't found in the ring buffer (aged out), it returns no results
// rather than guessing, since there's no reliable anchor for "older than".
//
// The snapshot is always taken at full depth regardless of limit: the anchor
// can sit anywhere in the ring, and only the entries behind it count.
func (s *store) recentBefore(beforeID string, limit int, match func(*api.Entry) bool) []*api.Entry {
	cand := s.snapshotEntries(s.capacity)
	return pick(cand, page(cand, &beforeID, limit, match))
}

// recentBeforeRaw is recentBefore returning the entries' cached JSON.
func (s *store) recentBeforeRaw(beforeID string, limit int, match func(*api.Entry) bool) [][]byte {
	entries, raws := s.snapshotRaw(s.capacity)
	return pickRaw(raws, page(entries, &beforeID, limit, match))
}

// recentBeforeSeq returns up to limit entries with Seq strictly less than
// beforeSeq, newest first, satisfying match. Unlike recentBefore (anchored on
// an entry ID that must still be present in the ring to find the starting
// point), this needs no such lookup: Seq is a hub-assigned monotonic counter
// (see add), so "older than this point" is a plain comparison that keeps
// working even once the entry a client is paging from has aged out of the
// buffer.
//
// Seq is 1-indexed, so beforeSeq <= 1 legitimately matches nothing — that is
// how a client paging backwards learns it has reached the start of the stream.
func (s *store) recentBeforeSeq(beforeSeq int64, limit int, match func(*api.Entry) bool) []*api.Entry {
	cand := s.snapshotEntryPage(s.scanDepth(limit, match), &beforeSeq)
	if match == nil {
		return cand
	}
	return pick(cand, page(cand, nil, limit, match))
}

// recentBeforeSeqRaw is recentBeforeSeq returning the entries' cached JSON.
func (s *store) recentBeforeSeqRaw(beforeSeq int64, limit int, match func(*api.Entry) bool) [][]byte {
	entries, raws := s.snapshotRawPage(s.scanDepth(limit, match), &beforeSeq)
	if match == nil {
		return raws
	}
	return pickRaw(raws, page(entries, nil, limit, match))
}

// get returns the entry with the given id, or nil. O(1) via the byID index.
func (s *store) get(id string) *api.Entry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if idx, ok := s.byID[id]; ok {
		return s.buf[idx]
	}
	return nil
}

// size returns how many ring buffer slots are currently filled (0..capacity)
// -- the buffer's fill level, exposed via /metrics so an operator can tell how
// much history depth the buffer is actually holding under the current load.
func (s *store) size() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.liveLen()
}

// stats snapshots the current aggregates. workers is supplied by the caller
// since worker connections are tracked by the server, not the store.
func (s *store) stats(workers int) api.Stats {
	now := s.now()

	s.mu.RLock()
	// total is atomic and add() bumps it *before* taking the lock, so it is
	// read here inside the critical section rather than before it: an add that
	// has already incremented total but not yet reached its Lock() will land in
	// byProtocol/byStatus/rate only after this RLock is released, so sampling
	// total first would let those aggregates come from a strictly later moment
	// than the counter and exceed it. Reading it under RLock pins the direction
	// consumers depend on — total >= sum(byProtocol), never the reverse, so a
	// per-protocol share can't come out above 100%. This costs nothing on
	// add()'s hot path: it never takes RLock, and total stays atomic precisely
	// so add() can assign Seq and marshal off-lock.
	total := s.total.Load()
	byProto := make(map[string]int64, len(s.byProtocol))
	for k, v := range s.byProtocol {
		byProto[k] = v
	}
	byStatus := make(map[string]int64, len(s.byStatus))
	for k, v := range s.byStatus {
		byStatus[k] = v
	}
	perSec, w1, w5 := s.windows(now)
	s.mu.RUnlock()

	return api.Stats{
		TotalEntries:  total,
		EntriesPerSec: perSec,
		Workers:       workers,
		ByProtocol:    byProto,
		ByStatus:      byStatus,
		Last1m:        w1,
		Last5m:        w5,
	}
}

// windows tallies the trailing live/1m/5m rates from the per-second buckets.
// It is O(rateWindowSeconds) regardless of buffer size and of how much traffic
// the hub has seen; the previous implementation walked the ring and stopped at
// the first entry older than 5m, which at any real ingest rate meant walking
// all `capacity` entries on every /api/stats, every /metrics scrape, every
// statsLoop tick and every front-client connect.
//
// The buckets are fed by add(), so these tallies cover *everything ingested*
// in the window rather than only what still fits in the ring — deliberately
// different from (and larger than) what the old ring walk reported, since the
// ring holds only a few seconds of traffic at any real rate. That is the
// documented contract on api.Stats.Last1m/Last5m; do not clamp it back to the
// buffer, which would resurrect a number that silently under-reports load
// exactly when load is highest.
//
// A bucket counts toward a window only while its second is less than the
// window's width away from now, so all three rates decay to zero on their own
// once traffic stops rather than freezing at the last observed value.
// Caller holds at least RLock.
func (s *store) windows(now time.Time) (perSec float64, last1m, last5m *api.WindowStats) {
	nowSec := now.Unix()
	w1, w5 := &api.WindowStats{}, &api.WindowStats{}
	var live int64
	for i := range s.rate {
		b := &s.rate[i]
		age := nowSec - b.sec
		if age < 0 || age >= rateWindowSeconds {
			continue // stale bucket (or one never written), outside every window
		}
		w5.Entries += b.entries
		w5.Errors += b.errors
		w5.Warnings += b.warnings
		if age < 60 {
			w1.Entries += b.entries
			w1.Errors += b.errors
			w1.Warnings += b.warnings
		}
		if age < liveRateSeconds {
			live += b.entries
		}
	}
	w1.EntriesPerSec = float64(w1.Entries) / 60.0
	w5.EntriesPerSec = float64(w5.Entries) / float64(rateWindowSeconds)
	return float64(live) / liveRateSeconds, w1, w5
}
