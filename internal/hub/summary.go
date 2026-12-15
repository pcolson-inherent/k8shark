package hub

import (
	"cmp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/pablocolson/k8shark/pkg/api"
)

// GroupSummary is one row of /api/summary: the buffered traffic aggregated
// over one value of the group-by key. Latency percentiles come from ElapsedMs.
type GroupSummary struct {
	Key            string    `json:"key"`
	Count          int64     `json:"count"`
	Errors         int64     `json:"errors"`
	Warnings       int64     `json:"warnings"`
	Protocols      []string  `json:"protocols,omitempty"`
	LatencySamples int       `json:"latencySamples"` // zero means the percentiles are unavailable
	P50Ms          int64     `json:"p50Ms"`
	P95Ms          int64     `json:"p95Ms"`
	MaxMs          int64     `json:"maxMs"`
	FirstSeen      time.Time `json:"firstSeen"`
	LastSeen       time.Time `json:"lastSeen"`
}

type summaryResponse struct {
	GroupBy            string         `json:"groupBy"`
	Total              int            `json:"total"`
	TotalContributions int64          `json:"totalContributions"`
	GroupCountMode     string         `json:"groupCountMode"`
	TotalGroups        int            `json:"totalGroups"`
	Truncated          bool           `json:"truncated"`
	Groups             []GroupSummary `json:"groups"`
}

// TimelineBucket is one fixed-width slice of /api/timeline.
type TimelineBucket struct {
	Start    time.Time `json:"start"`
	Entries  int64     `json:"entries"`
	Errors   int64     `json:"errors"`
	Warnings int64     `json:"warnings"`
}

// A compact timeline of this many buckets fits in the MCP text budget even
// with 19-digit counts in every row.
const maxTimelineBuckets = 750

// validGroupBy reports whether key is usable with summarize: one of the
// built-in grouping keys, or any real IFL field.
func validGroupBy(key string) bool {
	if key == "workload" || key == "namespace" || key == "http_route" {
		return true
	}
	return fieldGetter(key) != nil
}

// canonicalGroupBy maps accepted groupBy spellings onto the canonical key
// summarize groups by. "ns" is the alias IFL already resolves alongside
// "namespace" (both spellings hit the same either-side field), and grouping
// must not depend on which one a caller used: left to the scalar fieldGetter
// fallback, groupBy=ns would silently drop destination namespaces from
// cross-namespace traffic. Case-insensitive like IFL field names; every other
// key passes through unchanged for fieldGetter's own resolution (the
// directional src.ns/dst.ns fields included).
func canonicalGroupBy(key string) string {
	switch strings.ToLower(key) {
	case "ns", "namespace":
		return "namespace"
	}
	return key
}

// groupKeys returns the group key(s) an entry contributes to. groupBy arrives
// canonical: canonicalGroupBy maps the accepted "ns" alias onto "namespace" at
// the request entry points, so both spellings aggregate identically here.
//
// Two pseudo-fields aggregate over both endpoints (deduped per entry, so a
// self-call counts once): "namespace" groups by the k8s namespaces the entry
// touches, and "workload" by the graph node label (see nodeLabel, graph.go):
// "namespace/workload" with a workload -> pod/svc name -> IP fallback so it
// degrades gracefully outside a cluster. "http_route" uses the same destination
// label and the HTTP request target without its query string.
func groupKeys(e *api.Entry, groupBy string) []string {
	switch groupBy {
	case "namespace":
		return endpointUnion(e, func(ep *api.Endpoint) string { return ep.Namespace })
	case "workload":
		return endpointUnion(e, nodeLabel)
	case "http_route":
		if key := httpRouteKey(e); key != "" {
			return []string{key}
		}
		return nil
	default:
		get := fieldGetter(groupBy)
		if get == nil {
			return nil
		}
		if v := get(e); v != "" {
			return []string{v}
		}
		return nil
	}
}

func httpRouteKey(e *api.Entry) string {
	if e.Protocol != api.ProtocolHTTP || e.Request.Method == "" {
		return ""
	}
	path, _, _ := strings.Cut(e.Request.Path, "?")
	dst := nodeLabel(&e.Destination)
	if dst == "" || path == "" {
		return ""
	}
	return dst + " " + e.Request.Method + " " + path
}

// endpointUnion applies key to both endpoints, deduping the pair.
func endpointUnion(e *api.Entry, key func(*api.Endpoint) string) []string {
	src, dst := key(&e.Source), key(&e.Destination)
	switch {
	case src == "" && dst == "":
		return nil
	case src == "" || src == dst:
		return []string{dst}
	case dst == "":
		return []string{src}
	default:
		return []string{src, dst}
	}
}

// summarize aggregates entries per groupBy key and ranks every group.
func summarize(entries []*api.Entry, groupBy, sortBy string, desc bool) []GroupSummary {
	groups := aggregateGroups(entries, groupBy)
	rankSummary(groups, sortBy, desc)
	return groups
}

func aggregateGroups(entries []*api.Entry, groupBy string) []GroupSummary {
	type acc struct {
		GroupSummary
		protocols map[string]struct{}
		elapsed   []int64
	}
	groups := map[string]*acc{}
	for _, e := range entries {
		for _, key := range groupKeys(e, groupBy) {
			a := groups[key]
			if a == nil {
				a = &acc{GroupSummary: GroupSummary{Key: key}, protocols: map[string]struct{}{}}
				a.FirstSeen = e.Timestamp
				groups[key] = a
			}
			a.Count++
			switch e.Status {
			case "error":
				a.Errors++
			case "warning":
				a.Warnings++
			}
			a.protocols[string(e.Protocol)] = struct{}{}
			if e.HasLatency() {
				a.elapsed = append(a.elapsed, e.ElapsedMs)
			}
			if e.Timestamp.Before(a.FirstSeen) {
				a.FirstSeen = e.Timestamp
			}
			if e.Timestamp.After(a.LastSeen) {
				a.LastSeen = e.Timestamp
			}
		}
	}

	out := make([]GroupSummary, 0, len(groups))
	for _, a := range groups {
		for p := range a.protocols {
			a.Protocols = append(a.Protocols, p)
		}
		sort.Strings(a.Protocols)
		sort.Slice(a.elapsed, func(i, j int) bool { return a.elapsed[i] < a.elapsed[j] })
		a.LatencySamples = len(a.elapsed)
		a.P50Ms = percentile(a.elapsed, 50)
		a.P95Ms = percentile(a.elapsed, 95)
		if n := len(a.elapsed); n > 0 {
			a.MaxMs = a.elapsed[n-1]
		}
		out = append(out, a.GroupSummary)
	}
	return out
}

func rankSummary(groups []GroupSummary, sortBy string, desc bool) {
	slices.SortFunc(groups, func(a, b GroupSummary) int {
		if (sortBy == "p50" || sortBy == "p95") && (a.LatencySamples == 0) != (b.LatencySamples == 0) {
			if a.LatencySamples == 0 {
				return 1
			}
			return -1
		}
		var n int
		switch sortBy {
		case "count":
			n = cmp.Compare(a.Count, b.Count)
		case "errors":
			n = cmp.Compare(a.Errors, b.Errors)
		case "errorRate":
			n = cmp.Compare(a.errorRate(), b.errorRate())
		case "p95":
			n = cmp.Compare(a.P95Ms, b.P95Ms)
		case "p50":
			n = cmp.Compare(a.P50Ms, b.P50Ms)
		}
		if n != 0 {
			if desc {
				return -n
			}
			return n
		}
		if n = cmp.Compare(b.Count, a.Count); n != 0 {
			return n
		}
		if n = cmp.Compare(b.Errors, a.Errors); n != 0 {
			return n
		}
		return cmp.Compare(a.Key, b.Key)
	})
}

func (g GroupSummary) errorRate() float64 {
	if g.Count == 0 {
		return 0
	}
	return float64(g.Errors) / float64(g.Count)
}

// percentile reads the p-th percentile (nearest-rank) from a sorted slice.
func percentile(sorted []int64, p int) int64 {
	if len(sorted) == 0 {
		return 0
	}
	rank := (len(sorted)*p + 99) / 100
	if rank < 1 {
		rank = 1
	}
	if rank > len(sorted) {
		rank = len(sorted)
	}
	return sorted[rank-1]
}

// timeline buckets entries into fixed steps across [since, until]. Enlarge
// the bucket width if needed to keep the whole range within the result cap.
func timeline(entries []*api.Entry, since, until time.Time, requested time.Duration) ([]TimelineBucket, int64) {
	bucket := int64(requested / time.Second)
	start := since.UTC().Truncate(requested)
	n := (until.Unix()-start.Unix())/bucket + 1
	if n > maxTimelineBuckets {
		span := until.Unix() - since.Unix()
		bucket *= span/(bucket*(maxTimelineBuckets-1)) + 1
		start = since.UTC().Truncate(time.Duration(bucket) * time.Second)
		n = (until.Unix()-start.Unix())/bucket + 1
	}
	if start.Year() < 0 {
		start = time.Date(0, time.January, 1, 0, 0, 0, 0, time.UTC)
		n = (until.Unix()-start.Unix())/bucket + 1
	}
	buckets := make([]TimelineBucket, n)
	for i := range buckets {
		buckets[i].Start = time.Unix(start.Unix()+int64(i)*bucket, 0).UTC()
	}
	for _, e := range entries {
		if e.Timestamp.Before(since) || e.Timestamp.After(until) {
			continue
		}
		i := (e.Timestamp.Unix() - start.Unix()) / bucket
		if i < 0 || i >= n {
			continue
		}
		buckets[i].Entries++
		switch e.Status {
		case "error":
			buckets[i].Errors++
		case "warning":
			buckets[i].Warnings++
		}
	}
	return buckets, bucket
}
