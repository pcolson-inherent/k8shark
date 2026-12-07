package hub

// Compact rows: the live-stream projection of an entry.
//
// The dashboard table never shows bodies, headers or raw byte samples, yet they
// are most of a rich entry's bytes. A front client that connects with
// /ws?view=compact receives rows instead and fetches /api/entry/{id} when it
// needs the rest. Filtering is unaffected: predicates always run on the full
// entry, only the bytes sent differ.

import (
	"encoding/json"
	"strconv"
	"unicode/utf8"

	"github.com/pablocolson/k8shark/pkg/api"
)

// viewCompact is the ?view= value on /ws that selects rows.
const viewCompact = "compact"

// rowPreviewBytes clips each free-text preview in a row. It is far wider than
// any table cell; the detail endpoint always has the unclipped value.
const rowPreviewBytes = 512

// compactEntry projects e onto the fields the live list, map and badges read,
// plus enough to describe an entry that has since left the buffer. It is an
// allow-list: TestCompactEntryClassifiesEveryField fails until a new
// api.Entry, api.Payload or api.HTTPDetail field is listed as kept or dropped.
// e is not modified; the row may share its immutable slices and pointers.
func compactEntry(e *api.Entry) *api.Entry {
	row := &api.Entry{
		ID:                 e.ID,
		Seq:                e.Seq,
		Rev:                e.Rev,
		Protocol:           e.Protocol,
		Timestamp:          e.Timestamp,
		ElapsedMs:          e.ElapsedMs,
		LatencyUnknown:     e.LatencyUnknown,
		Node:               e.Node,
		Source:             e.Source,
		Destination:        e.Destination,
		Request:            compactPayload(&e.Request),
		Response:           compactPayload(&e.Response),
		Status:             e.Status,
		StatusCode:         e.StatusCode,
		HTTPStreamRevision: e.HTTPStreamRevision,
		Pairing:            e.Pairing,
		PairingReason:      e.PairingReason,
		TraceID:            e.TraceID,
		AppSec:             e.AppSec,
		Crossings:          e.Crossings,
		IngressAmbiguous:   e.IngressAmbiguous,
		Compact:            true,
	}
	if h := e.HTTP2; h != nil && h.GRPC != nil {
		row.HTTP2 = &api.HTTP2Detail{
			StreamID: h.StreamID,
			Outcome:  h.Outcome,
			GRPC:     &api.GRPCDetail{Status: h.GRPC.Status},
		}
	}
	if p := e.Policy; p != nil {
		// The verdict summary; the deciding policy lists are detail.
		row.Policy = &api.PolicyVerdict{
			Verdict: p.Verdict, Direction: p.Direction, Event: p.Event,
			MatchType: p.MatchType, DropReason: p.DropReason, L4: p.L4,
		}
	}
	return row
}

func compactPayload(p *api.Payload) api.Payload {
	row := api.Payload{
		Summary:     preview(p.Summary),
		Size:        p.Size,
		Method:      preview(p.Method),
		Path:        preview(p.Path),
		Host:        preview(p.Host),
		StatusCode:  p.StatusCode,
		Question:    preview(p.Question),
		Answer:      preview(p.Answer),
		Command:     preview(p.Command),
		Query:       preview(p.Query),
		RowCount:    p.RowCount,
		Class:       p.Class,
		Exchange:    preview(p.Exchange),
		RoutingKey:  preview(p.RoutingKey),
		Queue:       preview(p.Queue),
		Packets:     p.Packets,
		Bytes:       p.Bytes,
		Flags:       p.Flags,
		WSOpcode:    p.WSOpcode,
		ContentType: preview(p.ContentType),
		Truncated:   p.Truncated,
	}
	// The list needs body state and first-byte latency, not the timing chart.
	if h := p.HTTP; h != nil {
		row.HTTP = &api.HTTPDetail{TTFBMs: h.TTFBMs, BodyState: h.BodyState}
	}
	if m := p.Memcached; m != nil && m.Outcome != "" {
		row.Memcached = &api.MemcachedDetail{Outcome: m.Outcome}
	}
	return row
}

// preview clips s to rowPreviewBytes on a rune boundary.
func preview(s string) string {
	if len(s) <= rowPreviewBytes {
		return s
	}
	n := rowPreviewBytes
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "…"
}

// cachedRow is one ring slot's compact JSON. It is valid only while e is still
// the entry published in that slot: entries are immutable and every correction
// swaps in a new pointer, so a stale row can never be served.
type cachedRow struct {
	e *api.Entry
	b []byte
}

// rowJSON returns e's compact JSON, marshaled on first demand and cached while
// e stays published, so ingest pays nothing when no compact viewer exists.
// Cached rows count against the byte budget. The bytes are immutable; nil means
// a marshal failure.
func (s *store) rowJSON(e *api.Entry) []byte {
	if cached := s.cachedRow(e); cached != nil {
		return cached
	}

	// Serialize cache misses, not ring reads/writes. A concurrent replay and
	// broadcast of the same retained revision must share even the first marshal.
	s.rowMu.Lock()
	defer s.rowMu.Unlock()
	if cached := s.cachedRow(e); cached != nil {
		return cached
	}

	b, err := json.Marshal(compactEntry(e))
	if err != nil {
		return nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	idx, ok := s.byID[e.ID]
	if !ok || s.buf[idx] != e {
		return b // already evicted or superseded: serve it, don't retain it
	}
	if int64(len(s.raw[idx])+len(b)) > s.byteBudget {
		return b // don't evict the full entry just to cache its own row
	}
	s.rows[idx] = cachedRow{e: e, b: b}
	s.retainedBytes += int64(len(b))
	s.enforceByteBudget()
	return b
}

func (s *store) cachedRow(e *api.Entry) []byte {
	s.mu.RLock()
	defer s.mu.RUnlock()
	idx, ok := s.byID[e.ID]
	if ok && s.rows[idx].e == e {
		return s.rows[idx].b
	}
	return nil
}

// dropRow releases a slot's cached row. Caller holds s.mu.
func (s *store) dropRow(idx int) {
	s.retainedBytes -= int64(len(s.rows[idx].b))
	s.rows[idx] = cachedRow{}
}

// recentRows is recentRaw returning compact rows.
func (s *store) recentRows(limit int, match func(*api.Entry) bool) []cachedRow {
	entries := s.recent(limit, match)
	rows := make([]cachedRow, 0, len(entries))
	for _, e := range entries {
		if b := s.rowJSON(e); b != nil {
			rows = append(rows, cachedRow{e: e, b: b})
		}
	}
	return rows
}

// The leading counts let a paused dashboard tally new captures without parsing rows.
func assembleRowBatch(rows [][]byte, captures int) []byte {
	return spliceBatch(rowBatchPrefix(len(rows), captures), rows)
}

func rowBatchPrefix(count, captures int) string {
	prefix := `{"type":"entryBatch","count":` + strconv.Itoa(count)
	if captures != count {
		prefix += `,"captures":` + strconv.Itoa(captures)
	}
	return prefix + `,"entries":[`
}
