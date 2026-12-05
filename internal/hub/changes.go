package hub

// /api/changes: an opt-in, read-only timeline of Kubernetes rollout/pod
// lifecycle events (core v1 Event objects) for one explicitly selected
// namespace and bounded time window. Kubernetes events are a different
// signal from captured traffic: this endpoint answers "what did the cluster
// do to this workload?" (scheduling, pulls, kills, rollout steps), not "what
// did the workload exchange?". It never reads the entry ring.
//
// Events are operator-facing free-text objects: the message body, annotations
// and involvedObject details can carry arbitrary names, IPs, error text — and
// occasionally credentials — so only a fixed allow-list of normalized fields
// is ever read into the process, let alone serialized (see changeEvent).
// message, annotations, involvedObject.uid/fieldPath and source.host are
// deliberately absent from the decode struct.
//
// The response status keeps the outcomes distinct so a caller can never
// mistake one for another:
//
//	disabled    the gate is off (chart changes.enabled=false, no --change-timeline)
//	unavailable the fetch failed (RBAC, timeout, or not running in-cluster);
//	            changes stays empty and error says why — this is NOT "no events"
//	partial     the fetch hit the item, page or byte cap; unexamined events
//	            may exist (the markers read so far are still returned)
//	empty       the full list was read and nothing matched the window
//	ok          at least one marker matched
//
// Temporal limits. Kubernetes keeps only the first and last observation of a
// rolled-up event (firstTimestamp/lastTimestamp, or eventTime and
// series.lastObservedTime) plus a lifetime count, not every occurrence. A
// marker is placed only at one of those recorded instants that falls inside
// [since, until): the last one when it is in the window, otherwise the first.
// observedBeforeWindow/observedAfterWindow say the rollup also has a recorded
// observation outside the window; the out-of-window instant itself is never
// returned, and count is the rollup's lifetime count, not a per-window count.
// When the event has no observation timestamp, its creation time is the fallback.
// A rollup whose first observation precedes the window and whose last
// follows it has no recorded instant inside it, so no marker is invented for
// it; it is counted in unplacedAggregates instead. Kubelet's own event TTL
// (default 1h) can also expire events before the hub ever sees them, and the
// hub cannot observe that setting; "empty" means "no recorded observation the
// API still holds fell in the window", not "nothing happened".

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// changeEventPageSize is the per-request limit of the events list.
	changeEventPageSize = 500
	// changeEventMaxPages caps how many pages one request follows: at most
	// 4 × 500 events examined per namespace per refresh. When the API still
	// has a continue token after that, the response is marked partial rather
	// than pretending to be complete.
	changeEventMaxPages = 4
	// changeEventMaxItems caps how many list items one fetch decodes across
	// all pages. It is enforced while streaming the body, independently of
	// the API server honoring limit, so a server that returns everything in
	// one page still cannot make the hub hold more than this.
	changeEventMaxItems = changeEventMaxPages * changeEventPageSize
	// changeFetchMaxBytes caps the raw response bytes one fetch reads across
	// all pages; hitting it stops decoding and marks the list partial.
	changeFetchMaxBytes = 8 << 20
	// changeFetchTimeout bounds one events list fetch (all pages included).
	changeFetchTimeout = 5 * time.Second
	// changeCacheTTL is how long one namespace's normalized list is reused
	// across requests, so a dashboard refresh storm doesn't become a list
	// storm against the API server.
	changeCacheTTL = 10 * time.Second
	// changeCacheNamespaces bounds how many namespaces' lists are held.
	changeCacheNamespaces = 8
	// maxChangeWindow bounds the [since, until) span a request may ask for.
	// Kubernetes events expire on the kubelet's TTL anyway (default 1h); a
	// wider window only invites unbounded lists.
	maxChangeWindow = 24 * time.Hour
	// changeDefaultLimit / changeMaxLimit bound how many markers one response
	// carries.
	changeDefaultLimit = 200
	changeMaxLimit     = 500
)

// changeEvent is one normalized Kubernetes event marker. Allow-list only —
// see the package comment above for why free-text fields never ship.
type changeEvent struct {
	// Time is the recorded observation the marker is placed at; it is always
	// inside the requested window (see placeIn).
	Time      time.Time `json:"time"`
	Kind      string    `json:"kind"`
	Name      string    `json:"name"`
	Namespace string    `json:"namespace,omitempty"`
	Reason    string    `json:"reason"`
	Type      string    `json:"type"`
	Count     int       `json:"count"`
	Component string    `json:"component,omitempty"`
	// ObservedBeforeWindow / ObservedAfterWindow: the rollup also has a
	// recorded observation before since / at or after until.
	ObservedBeforeWindow bool `json:"observedBeforeWindow,omitempty"`
	ObservedAfterWindow  bool `json:"observedAfterWindow,omitempty"`

	// first and last are the event's recorded observation bounds. They stay
	// in the cached list only; a response carries Time instead.
	first, last time.Time
}

// placeIn positions the marker for one window, using only the event's own
// recorded instants: the last observation when it is inside the window,
// otherwise the first. ok is false when neither recorded instant is inside
// the window; spans is true when the rollup started before the window and
// was last seen after it (it may have recurred inside, but no instant is
// recorded there).
func (c changeEvent) placeIn(w queryWindow) (marker changeEvent, ok, spans bool) {
	marker = c
	switch {
	case w.contains(c.last):
		marker.Time = c.last
	case w.contains(c.first):
		marker.Time = c.first
	default:
		return changeEvent{}, false, c.first.Before(w.Since) && !c.last.Before(w.Until)
	}
	marker.ObservedBeforeWindow = c.first.Before(w.Since)
	marker.ObservedAfterWindow = !c.last.Before(w.Until)
	return marker, true, false
}

// kubeEvent is the subset of a core v1 Event this endpoint decodes. Every
// field not listed here (message, annotations, involvedObject.uid/fieldPath,
// source.host, reportingInstance, deprecatedFieldPath, …) is intentionally
// absent: it never enters the process, let alone the response.
type kubeEvent struct {
	Metadata struct {
		Name              string `json:"name"`
		Namespace         string `json:"namespace"`
		CreationTimestamp string `json:"creationTimestamp"`
	} `json:"metadata"`
	InvolvedObject struct {
		Kind      string `json:"kind"`
		Namespace string `json:"namespace"`
		Name      string `json:"name"`
	} `json:"involvedObject"`
	Reason string `json:"reason"`
	Type   string `json:"type"`
	Count  int    `json:"count"`
	Source struct {
		Component string `json:"component"`
	} `json:"source"`
	FirstTimestamp     string `json:"firstTimestamp"`
	LastTimestamp      string `json:"lastTimestamp"`
	EventTime          string `json:"eventTime"`
	ReportingComponent string `json:"reportingComponent"`
	Series             *struct {
		Count            int    `json:"count"`
		LastObservedTime string `json:"lastObservedTime"`
	} `json:"series"`
}

// normalize folds one API event into the allow-listed marker. It records the
// event's observation bounds: first is the earliest of firstTimestamp and
// eventTime, last the latest observation including series.lastObservedTime.
// CreationTimestamp is a fallback only if no observation time exists. Time defaults to
// last; a response re-places it inside the window (placeIn). Count prefers
// the rollup series. Events with no parseable timestamp are dropped (they
// can't be placed on a timeline).
func (e kubeEvent) normalize() (changeEvent, bool) {
	c := changeEvent{
		Kind:      e.InvolvedObject.Kind,
		Name:      e.InvolvedObject.Name,
		Namespace: e.InvolvedObject.Namespace,
		Reason:    e.Reason,
		Type:      e.Type,
		Count:     e.Count,
		Component: e.Source.Component,
	}
	if c.Namespace == "" {
		c.Namespace = e.Metadata.Namespace
	}
	if c.Component == "" {
		c.Component = e.ReportingComponent
	}
	if e.Series != nil && e.Series.Count > 0 {
		c.Count = e.Series.Count
	}
	for _, ts := range []string{e.FirstTimestamp, e.EventTime} {
		if t := parseChangeTime(ts); !t.IsZero() && (c.first.IsZero() || t.Before(c.first)) {
			c.first = t
		}
	}
	stamps := []string{e.FirstTimestamp, e.LastTimestamp, e.EventTime}
	if e.Series != nil {
		stamps = append(stamps, e.Series.LastObservedTime)
	}
	for _, ts := range stamps {
		if t := parseChangeTime(ts); t.After(c.last) {
			c.last = t
		}
	}
	if c.last.IsZero() {
		c.last = parseChangeTime(e.Metadata.CreationTimestamp)
	}
	if c.last.IsZero() {
		return changeEvent{}, false
	}
	if c.first.IsZero() {
		c.first = c.last
	}
	c.Time = c.last
	return c, true
}

func parseChangeTime(s string) time.Time {
	if s == "" {
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}
	}
	return t
}

// listChangeEvents GETs one namespace's events, paging under hard caps. It
// returns the normalized markers plus whether the list was cut short: the
// API still had more pages after changeEventMaxPages, or decoding stopped at
// changeEventMaxItems or changeFetchMaxBytes.
//
// The list deliberately does not use resourceVersion=0: a list served from
// the watch cache can ignore limit and return every event in one page with
// no continue token, which would silently defeat the page cap. Bounds are
// enforced while streaming the body, so they hold even when an API server
// ignores limit anyway.
func listChangeEvents(ctx context.Context, r *resolver, namespace string) ([]changeEvent, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, changeFetchTimeout)
	defer cancel()
	base := "/api/v1/namespaces/" + url.PathEscape(namespace) + "/events"
	var events []changeEvent
	budget := &changeListBudget{items: changeEventMaxItems, bytes: changeFetchMaxBytes}
	cont := ""
	for range changeEventMaxPages {
		q := url.Values{"limit": {strconv.Itoa(changeEventPageSize)}}
		if cont != "" {
			q.Set("continue", cont)
		}
		var page changeEventPage
		status, err := r.getBody(ctx, base+"?"+q.Encode(), "", r.token, func(body io.Reader) error {
			return page.decode(body, budget)
		})
		if err != nil {
			return nil, false, changeFetchError(status, err)
		}
		for _, it := range page.items {
			if c, ok := it.normalize(); ok {
				events = append(events, c)
			}
		}
		if page.cut {
			return events, true, nil
		}
		cont = page.cont
		if cont == "" {
			return events, false, nil
		}
	}
	return events, true, nil
}

// changeListBudget is what one fetch may still decode across its pages.
type changeListBudget struct {
	items int
	bytes int64
}

// changeEventPage is one streamed events list page.
type changeEventPage struct {
	items []kubeEvent
	cont  string
	cut   bool // decoding stopped at the item or byte budget
}

var errChangeBodyBudget = errors.New("events list exceeds the byte budget")

// budgetReader fails with errChangeBodyBudget once the fetch's byte budget is
// spent, so the decoder can never buffer past it.
type budgetReader struct {
	r      io.Reader
	budget *changeListBudget
}

func (b *budgetReader) Read(p []byte) (int, error) {
	if b.budget.bytes <= 0 {
		return 0, errChangeBodyBudget
	}
	if int64(len(p)) > b.budget.bytes {
		p = p[:b.budget.bytes]
	}
	n, err := b.r.Read(p)
	b.budget.bytes -= int64(n)
	return n, err
}

// decode streams a v1 EventList, decoding items one at a time and stopping
// (cut) when the item or byte budget runs out. Only metadata.continue and
// items are read; other top-level fields are skipped.
func (pg *changeEventPage) decode(body io.Reader, budget *changeListBudget) error {
	dec := json.NewDecoder(&budgetReader{r: body, budget: budget})
	err := pg.decodeList(dec, budget)
	if errors.Is(err, errChangeBodyBudget) {
		pg.cut = true
		return nil
	}
	return err
}

func (pg *changeEventPage) decodeList(dec *json.Decoder, budget *changeListBudget) error {
	if err := expectDelim(dec, '{'); err != nil {
		return err
	}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		switch tok {
		case "metadata":
			var meta struct {
				Continue string `json:"continue"`
			}
			if err := dec.Decode(&meta); err != nil {
				return err
			}
			pg.cont = meta.Continue
		case "items":
			if err := expectDelim(dec, '['); err != nil {
				return err
			}
			for dec.More() {
				if budget.items <= 0 {
					pg.cut = true
					return nil
				}
				var it kubeEvent
				if err := dec.Decode(&it); err != nil {
					return err
				}
				budget.items--
				pg.items = append(pg.items, it)
			}
			if err := expectDelim(dec, ']'); err != nil {
				return err
			}
		default:
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				return err
			}
		}
	}
	return expectDelim(dec, '}')
}

func expectDelim(dec *json.Decoder, want json.Delim) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if d, ok := tok.(json.Delim); !ok || d != want {
		return fmt.Errorf("unexpected events list token %v", tok)
	}
	return nil
}

func changeFetchError(status int, err error) error {
	switch status {
	case http.StatusForbidden:
		return fmt.Errorf("cannot list events (RBAC: list on core v1 events missing)")
	case http.StatusUnauthorized:
		return fmt.Errorf("cannot list events (unauthorized)")
	}
	return fmt.Errorf("cannot list events: %w", err)
}

// changeEventsCache holds the last good normalized list per namespace, so
// repeated requests inside changeCacheTTL don't re-list. Failures are never
// cached: the next request retries, and a stale list is never served as if
// it were fresh.
type changeEventsCache struct {
	mu    sync.Mutex
	lists map[string]cachedChangeList
}

type cachedChangeList struct {
	at    time.Time
	list  []changeEvent
	trunc bool
}

func (c *changeEventsCache) get(ctx context.Context, r *resolver, namespace string, now time.Time) ([]changeEvent, bool, error) {
	c.mu.Lock()
	v, ok := c.lists[namespace]
	c.mu.Unlock()
	if ok && now.Sub(v.at) < changeCacheTTL {
		return v.list, v.trunc, nil
	}
	events, trunc, err := listChangeEvents(ctx, r, namespace)
	if err != nil {
		return nil, false, err
	}
	c.mu.Lock()
	if _, ok := c.lists[namespace]; !ok && len(c.lists) >= changeCacheNamespaces {
		// Evict an arbitrary entry: these namespaces are transient query
		// targets, not a configured set.
		for k := range c.lists {
			delete(c.lists, k)
			break
		}
	}
	if c.lists == nil {
		c.lists = map[string]cachedChangeList{}
	}
	c.lists[namespace] = cachedChangeList{at: now, list: events, trunc: trunc}
	c.mu.Unlock()
	return events, trunc, nil
}

// changeTimelineResponse is the /api/changes body; see the file comment for
// what each status means.
type changeTimelineResponse struct {
	Enabled   bool          `json:"enabled"`
	Status    string        `json:"status"`
	Namespace string        `json:"namespace,omitempty"`
	Window    *queryWindow  `json:"window,omitempty"`
	Changes   []changeEvent `json:"changes"`
	Truncated bool          `json:"truncated"`
	// UnplacedAggregates counts rolled-up events first observed before the
	// window and last observed after it: they may have recurred inside it,
	// but no recorded instant falls there, so no marker is placed.
	UnplacedAggregates int    `json:"unplacedAggregates,omitempty"`
	Error              string `json:"error,omitempty"`
}

func (s *Server) handleChangeTimeline(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.changeTimeline {
		writeJSON(w, changeTimelineResponse{Enabled: false, Status: "disabled", Changes: []changeEvent{}})
		return
	}
	q := r.URL.Query()
	namespace := q.Get("namespace")
	if !validNamespace(namespace) {
		http.Error(w, "namespace is required and must be a DNS-1123 label", http.StatusBadRequest)
		return
	}
	now := time.Now()
	window, err := parseQueryWindow(q, "since", "until", now)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	// The window must be bounded on both ends: an open-ended "everything the
	// API still holds" list is exactly what this endpoint exists to avoid.
	if window.Since.IsZero() || window.Until.IsZero() {
		http.Error(w, "since and until are required (bounded window)", http.StatusBadRequest)
		return
	}
	if window.Until.Sub(window.Since) > maxChangeWindow {
		http.Error(w, fmt.Sprintf("window exceeds %s", maxChangeWindow), http.StatusBadRequest)
		return
	}
	limit, err := positiveQueryInt(q, "limit", changeDefaultLimit)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	limit = clampInt(limit, 1, changeMaxLimit)

	resp := changeTimelineResponse{Enabled: true, Status: "unavailable", Namespace: namespace, Window: &window, Changes: []changeEvent{}}
	if !s.resolver.enabled() {
		resp.Error = "kubernetes access unavailable (not running in-cluster)"
		writeJSON(w, resp)
		return
	}
	events, trunc, err := s.changes.get(r.Context(), s.resolver, namespace, now)
	if err != nil {
		resp.Error = err.Error()
		writeJSON(w, resp)
		return
	}
	matches := make([]changeEvent, 0, min(len(events), limit))
	for _, e := range events {
		marker, ok, spans := e.placeIn(window)
		if ok {
			matches = append(matches, marker)
		} else if spans {
			resp.UnplacedAggregates++
		}
	}
	// Newest first, deterministic tie-break so repeated pages don't reshuffle.
	slices.SortFunc(matches, func(a, b changeEvent) int {
		return cmp.Or(b.Time.Compare(a.Time), strings.Compare(a.Kind, b.Kind), strings.Compare(a.Name, b.Name))
	})
	if len(matches) > limit {
		matches = matches[:limit]
	}
	resp.Changes, resp.Truncated = matches, trunc
	switch {
	case trunc:
		resp.Status = "partial"
	case len(matches) == 0:
		resp.Status = "empty"
	default:
		resp.Status = "ok"
	}
	writeJSON(w, resp)
}
