package hub

import (
	"cmp"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/pablocolson/k8shark/pkg/api"
)

type diffWindows struct {
	Baseline queryWindow `json:"baseline"`
	Current  queryWindow `json:"current"`
}

type diffCoverage struct {
	Baseline string `json:"baseline"`
	Current  string `json:"current"`
}

type diffMetrics struct {
	Count          int64   `json:"count"`
	Errors         int64   `json:"errors"`
	ErrorRate      float64 `json:"errorRate"`
	P50            int64   `json:"p50"`
	P95            int64   `json:"p95"`
	LatencySamples int     `json:"latencySamples"`
}

type diffGroup struct {
	Key                     string      `json:"key"`
	Baseline                diffMetrics `json:"baseline"`
	Current                 diffMetrics `json:"current"`
	Delta                   diffMetrics `json:"delta"`
	LatencyDeltaUnavailable bool        `json:"latencyDeltaUnavailable,omitempty"`
	Novelty                 string      `json:"novelty"`
}

type diffResponse struct {
	Windows     diffWindows  `json:"windows"`
	Coverage    diffCoverage `json:"coverage"`
	Groups      []diffGroup  `json:"groups"`
	TotalGroups int          `json:"totalGroups"`
	Truncated   bool         `json:"truncated"`
}

func trafficDiffWindows(q url.Values, now time.Time) (diffWindows, error) {
	if q.Has("lookback") {
		if q.Has("baselineSince") || q.Has("baselineUntil") || q.Has("currentSince") || q.Has("currentUntil") {
			return diffWindows{}, fmt.Errorf("use lookback or explicit windows")
		}
		d, err := time.ParseDuration(q.Get("lookback"))
		if err != nil || d <= 0 {
			return diffWindows{}, fmt.Errorf("invalid lookback: want a positive duration such as 10m")
		}
		split := now.Add(-d)
		return diffWindows{
			Baseline: queryWindow{Since: split.Add(-d), Until: split},
			Current:  queryWindow{Since: split, Until: now},
		}, nil
	}
	baseline, err := parseQueryWindow(q, "baselineSince", "baselineUntil", now)
	if err != nil {
		return diffWindows{}, err
	}
	current, err := parseQueryWindow(q, "currentSince", "currentUntil", now)
	if err != nil {
		return diffWindows{}, err
	}
	if baseline.Since.IsZero() || baseline.Until.IsZero() || current.Since.IsZero() || current.Until.IsZero() {
		return diffWindows{}, fmt.Errorf("baselineSince, baselineUntil, currentSince and currentUntil are required without lookback")
	}
	return diffWindows{Baseline: baseline, Current: current}, nil
}

func (s *Server) handleTrafficDiff(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	groupBy := q.Get("groupBy")
	if groupBy == "" {
		groupBy = "workload"
	}
	// Canonicalize before validation so the "ns" alias groups exactly like
	// "namespace" (endpoint union over both endpoints).
	groupBy = canonicalGroupBy(groupBy)
	if !validGroupBy(groupBy) {
		http.Error(w, "unknown groupBy field: "+groupBy, http.StatusBadRequest)
		return
	}
	rank := q.Get("rank")
	switch rank {
	case "", "errorRateDelta", "p95Delta", "volumeDelta":
	default:
		http.Error(w, "unknown diff rank: "+rank, http.StatusBadRequest)
		return
	}
	limit, err := positiveQueryInt(q, "limit", 20)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	limit = min(limit, 500)
	minCount, err := positiveQueryInt(q, "minCount", 1)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	windows, err := trafficDiffWindows(q, time.Now().UTC())
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	pred, err := CompileFilter(q.Get("filter"))
	if err != nil {
		http.Error(w, "invalid filter: "+err.Error(), http.StatusBadRequest)
		return
	}

	ctx := r.Context()
	key := aggregateKey(r, "groupBy", "rank", "limit", "minCount", "filter", "lookback", "baselineSince", "baselineUntil", "currentSince", "currentUntil")
	body, err := s.cachedAgg(ctx, key, func() ([]byte, error) {
		entries := s.store.snapshotEntries(s.store.capacity)
		res := compareTraffic(entries, whileActive(ctx, pred), windows, groupBy, rank, int64(minCount))
		res.Truncated = res.TotalGroups > limit
		res.Groups = res.Groups[:min(res.TotalGroups, limit)]
		return json.Marshal(res)
	})
	if err != nil {
		writeAggregateError(w, r, "traffic diff", err)
		return
	}
	writeCachedJSON(w, body)
}

func compareTraffic(entries []*api.Entry, pred Predicate, windows diffWindows, groupBy, rank string, minCount int64) diffResponse {
	var retained retainedRange
	var baseline, current []*api.Entry
	for _, e := range entries {
		retained.observe(e)
		inBaseline := windows.Baseline.contains(e.Timestamp)
		inCurrent := windows.Current.contains(e.Timestamp)
		if (!inBaseline && !inCurrent) || !pred(e) {
			continue
		}
		if inBaseline {
			baseline = append(baseline, e)
		}
		if inCurrent {
			current = append(current, e)
		}
	}
	coverage := diffCoverage{Baseline: retained.coverage(windows.Baseline), Current: retained.coverage(windows.Current)}

	byKey := map[string]diffGroup{}
	for _, g := range aggregateGroups(baseline, groupBy) {
		byKey[g.Key] = diffGroup{Key: g.Key, Baseline: summaryMetrics(g)}
	}
	for _, g := range aggregateGroups(current, groupBy) {
		d := byKey[g.Key]
		d.Key = g.Key
		d.Current = summaryMetrics(g)
		byKey[g.Key] = d
	}

	groups := make([]diffGroup, 0, len(byKey))
	for _, d := range byKey {
		b, c := d.Baseline, d.Current
		if max(b.Count, c.Count) < minCount {
			continue
		}
		d.Delta = diffMetrics{
			Count: c.Count - b.Count, Errors: c.Errors - b.Errors, ErrorRate: c.ErrorRate - b.ErrorRate,
			LatencySamples: c.LatencySamples - b.LatencySamples,
		}
		d.LatencyDeltaUnavailable = b.LatencySamples == 0 || c.LatencySamples == 0
		if !d.LatencyDeltaUnavailable {
			d.Delta.P50 = c.P50 - b.P50
			d.Delta.P95 = c.P95 - b.P95
		}
		switch {
		case coverage.Baseline == "none" || coverage.Current == "none":
			d.Novelty = "unknown"
		case b.Count == 0:
			d.Novelty = "appeared"
		case c.Count == 0:
			d.Novelty = "disappeared"
		default:
			d.Novelty = "both"
		}
		groups = append(groups, d)
	}

	slices.SortFunc(groups, func(a, b diffGroup) int {
		switch rank {
		case "p95Delta":
			if n := compareP95Delta(a, b); n != 0 {
				return n
			}
		case "volumeDelta":
			if n := cmp.Compare(b.Delta.Count, a.Delta.Count); n != 0 {
				return n
			}
		}
		if n := cmp.Compare(b.Delta.ErrorRate, a.Delta.ErrorRate); n != 0 {
			return n
		}
		if n := compareP95Delta(a, b); n != 0 {
			return n
		}
		if n := cmp.Compare(b.Delta.Count, a.Delta.Count); n != 0 {
			return n
		}
		return cmp.Compare(a.Key, b.Key)
	})
	return diffResponse{Windows: windows, Coverage: coverage, Groups: groups, TotalGroups: len(groups)}
}

func compareP95Delta(a, b diffGroup) int {
	if a.LatencyDeltaUnavailable != b.LatencyDeltaUnavailable {
		if a.LatencyDeltaUnavailable {
			return 1
		}
		return -1
	}
	return cmp.Compare(b.Delta.P95, a.Delta.P95)
}

func summaryMetrics(g GroupSummary) diffMetrics {
	return diffMetrics{Count: g.Count, Errors: g.Errors, ErrorRate: g.errorRate(), P50: g.P50Ms, P95: g.P95Ms, LatencySamples: g.LatencySamples}
}
