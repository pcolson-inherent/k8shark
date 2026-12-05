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
//	partial     the fetch hit the page cap; unexamined events may exist
//	empty       the full list was read and nothing matched the window
//	ok          at least one marker matched
//
// Note kubelet's own event TTL (default 1h) can expire events before the hub
// ever sees them, and the hub cannot observe that setting; "empty" means
// "no events the API still holds matched", not "nothing happened".

import (
	"cmp"
	"context"
	"fmt"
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
	Time      time.Time `json:"time"`
	Kind      string    `json:"kind"`
	Name      string    `json:"name"`
	Namespace string    `json:"namespace,omitempty"`
	Reason    string    `json:"reason"`
	Type      string    `json:"type"`
	Count     int       `json:"count"`
	Component string    `json:"component,omitempty"`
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

// normalize folds one API event into the allow-listed marker. The marker's
// time is the latest observation available — series.lastObservedTime and
// eventTime/lastTimestamp are the rollup-aware ones, creationTimestamp is
// the always-present fallback. Count prefers the rollup series. Events with
// no parseable timestamp are dropped (they can't be placed on a timeline).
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
	c.Time = parseChangeTime(e.Metadata.CreationTimestamp)
	for _, ts := range []string{e.FirstTimestamp, e.LastTimestamp, e.EventTime} {
		if t := parseChangeTime(ts); t.After(c.Time) {
			c.Time = t
		}
	}
	if e.Series != nil {
		if t := parseChangeTime(e.Series.LastObservedTime); t.After(c.Time) {
			c.Time = t
		}
	}
	if c.Time.IsZero() {
		return changeEvent{}, false
	}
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

// listChangeEvents GETs one namespace's events, paging under a hard cap. It
// returns the normalized markers plus whether the list was cut short (the
// API still had more pages when changeEventMaxPages was reached).
func listChangeEvents(ctx context.Context, r *resolver, namespace string) ([]changeEvent, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, changeFetchTimeout)
	defer cancel()
	base := "/api/v1/namespaces/" + url.PathEscape(namespace) + "/events"
	var events []changeEvent
	cont := ""
	for range changeEventMaxPages {
		q := url.Values{"limit": {strconv.Itoa(changeEventPageSize)}}
		if cont == "" {
			// Same watch-cache trick as the enrichment lists: the first page
			// can be served straight from the API server's cache. Only valid
			// without a continue token (see listSelected).
			q.Set("resourceVersion", "0")
		} else {
			q.Set("continue", cont)
		}
		var list struct {
			Metadata struct {
				Continue string `json:"continue"`
			} `json:"metadata"`
			Items []kubeEvent `json:"items"`
		}
		status, err := r.getJSON(ctx, base+"?"+q.Encode(), "", &list)
		if err != nil {
			return nil, false, changeFetchError(status, err)
		}
		for _, it := range list.Items {
			if c, ok := it.normalize(); ok {
				events = append(events, c)
			}
		}
		cont = list.Metadata.Continue
		if cont == "" {
			return events, false, nil
		}
	}
	return events, true, nil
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
	Error     string        `json:"error,omitempty"`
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
		if window.contains(e.Time) {
			matches = append(matches, e)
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
