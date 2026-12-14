package hub

import (
	"fmt"
	"net/url"
	"sort"
	"strconv"

	"github.com/pablocolson/k8shark/pkg/api"
)

const (
	defaultGraphLimit = 50
	maxGraphLimit     = 500
)

type graphResponse struct {
	Edges      []GraphEdge `json:"edges"`
	TotalEdges int         `json:"totalEdges"`
	Truncated  bool        `json:"truncated"`
	// FocusCandidates lists the distinct nodes a non-exact focus matched
	// when it matched more than one (e.g. "api" in two namespaces), so a
	// caller can disambiguate instead of reading merged edges.
	FocusCandidates []FocusCandidate `json:"focusCandidates,omitempty"`
}

// FocusCandidate is one node a focus name resolved to, with how many
// matching entries touched it.
type FocusCandidate struct {
	Label string `json:"label"`
	Count int64  `json:"count"`
}

// graphOptions are /api/graph's query knobs beyond filter/since/until/limit.
type graphOptions struct {
	focus      string
	rank       string // "" | volume | errors | p95
	exactFocus bool
	// direction keeps edges leaving (outbound) or entering (inbound) the
	// focus node; "" or "both" keeps either.
	direction string
	examples  bool
}

func parseGraphOptions(q url.Values) (graphOptions, error) {
	o := graphOptions{focus: q.Get("focus"), rank: q.Get("rank"), direction: q.Get("direction"), exactFocus: q.Get("exactFocus") == "true"}
	switch o.rank {
	case "", "volume", "errors", "p95":
	default:
		return o, fmt.Errorf("rank must be volume, errors or p95")
	}
	switch o.direction {
	case "", "both":
	case "outbound", "inbound":
		if o.focus == "" {
			return o, fmt.Errorf("direction %s requires focus", o.direction)
		}
	default:
		return o, fmt.Errorf("direction must be outbound, inbound or both")
	}
	if v := q.Get("examples"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return o, fmt.Errorf("examples must be a boolean")
		}
		o.examples = b
	}
	return o, nil
}

// GraphEdge is one row of /api/graph: all buffered traffic from one source
// node to one destination node, with latency percentiles from ElapsedMs.
type GraphEdge struct {
	Src            string `json:"src"`
	Dst            string `json:"dst"`
	Count          int64  `json:"count"`
	Errors         int64  `json:"errors"`
	Warnings       int64  `json:"warnings"`
	LatencySamples int    `json:"latencySamples"` // zero means the percentiles are unavailable
	P50Ms          int64  `json:"p50Ms"`
	P95Ms          int64  `json:"p95Ms"`
	MaxMs          int64  `json:"maxMs"`
	// Protocols counts the edge's entries per protocol.
	Protocols map[api.Protocol]int64 `json:"protocols,omitempty"`
	// ExampleID (only with examples=true) is the newest error entry on the
	// edge, else its newest entry.
	ExampleID string `json:"exampleId,omitempty"`
}

// nodeLabel names a graph node: the stable workload, then the pod/service
// name, then the raw IP, namespace-qualified when both parts are known — so
// it degrades gracefully outside a cluster. Shared with the "workload"
// summary grouping (groupKeys), keeping graph nodes and summary keys aligned.
func nodeLabel(ep *api.Endpoint) string {
	label := ep.Workload
	if label == "" {
		label = ep.Name
	}
	if label == "" {
		label = ep.IP
	}
	if label != "" && ep.Namespace != "" {
		label = ep.Namespace + "/" + label
	}
	return label
}

// focusMatches reports whether focus names ep: its bare workload, its bare
// pod/service name, or its namespace-qualified node label (which also covers
// the IP fallback for unresolved endpoints).
func focusMatches(ep *api.Endpoint, focus string) bool {
	return focus == ep.Workload || focus == ep.Name || focus == nodeLabel(ep)
}

// serviceGraph aggregates entries into src→dst call-graph edges, sorted by
// rank, defaulting to count descending (errors, then src/dst, as tiebreaks). Unlike the summary's endpoint-union grouping, direction is kept:
// a→b and b→a are distinct edges, and a self-call is one a→a edge. focus,
// when non-empty, keeps only edges with a matching endpoint (see
// focusMatches) — the "who calls X, and what does X call" view.
func serviceGraph(entries []*api.Entry, focus, rank string, exactFocus bool) []GraphEdge {
	edges, _ := buildGraph(entries, graphOptions{focus: focus, rank: rank, exactFocus: exactFocus})
	return edges
}

// buildGraph is serviceGraph with every option, also returning the focus
// candidates when a non-exact focus resolved to more than one node.
func buildGraph(entries []*api.Entry, o graphOptions) ([]GraphEdge, []FocusCandidate) {
	type acc struct {
		GraphEdge
		elapsed     []int64
		exampleSeq  int64
		exampleErr  bool
		exampleTime int64
	}
	matches := func(ep *api.Endpoint, label string) bool {
		return label == o.focus || (!o.exactFocus && focusMatches(ep, o.focus))
	}
	edges := map[[2]string]*acc{}
	candidates := map[string]int64{}
	for _, e := range entries {
		src, dst := nodeLabel(&e.Source), nodeLabel(&e.Destination)
		if src == "" || dst == "" {
			continue // an edge with an unnameable end says nothing useful
		}
		if o.focus != "" {
			srcHit, dstHit := matches(&e.Source, src), matches(&e.Destination, dst)
			switch o.direction {
			case "outbound":
				dstHit = false
			case "inbound":
				srcHit = false
			}
			if !srcHit && !dstHit {
				continue
			}
			if srcHit {
				candidates[src]++
			}
			if dstHit && (!srcHit || dst != src) {
				candidates[dst]++
			}
		}
		key := [2]string{src, dst}
		a := edges[key]
		if a == nil {
			a = &acc{GraphEdge: GraphEdge{Src: src, Dst: dst, Protocols: map[api.Protocol]int64{}}}
			edges[key] = a
		}
		a.Count++
		a.Protocols[e.Protocol]++
		isErr := false
		switch e.Status {
		case "error":
			a.Errors++
			isErr = true
		case "warning":
			a.Warnings++
		}
		if o.examples && (a.ExampleID == "" || isErr && !a.exampleErr ||
			isErr == a.exampleErr && (e.Seq > a.exampleSeq || e.Seq == a.exampleSeq && e.Timestamp.UnixNano() > a.exampleTime)) {
			a.ExampleID, a.exampleErr, a.exampleSeq, a.exampleTime = e.ID, isErr, e.Seq, e.Timestamp.UnixNano()
		}
		if e.HasLatency() {
			a.elapsed = append(a.elapsed, e.ElapsedMs)
		}
	}

	out := make([]GraphEdge, 0, len(edges))
	for _, a := range edges {
		sort.Slice(a.elapsed, func(i, j int) bool { return a.elapsed[i] < a.elapsed[j] })
		a.LatencySamples = len(a.elapsed)
		a.P50Ms = percentile(a.elapsed, 50)
		a.P95Ms = percentile(a.elapsed, 95)
		if n := len(a.elapsed); n > 0 {
			a.MaxMs = a.elapsed[n-1]
		}
		out = append(out, a.GraphEdge)
	}
	sort.Slice(out, func(i, j int) bool {
		if o.rank == "errors" && out[i].Errors != out[j].Errors {
			return out[i].Errors > out[j].Errors
		}
		if o.rank == "p95" {
			if (out[i].LatencySamples == 0) != (out[j].LatencySamples == 0) {
				return out[i].LatencySamples > 0
			}
			if out[i].P95Ms != out[j].P95Ms {
				return out[i].P95Ms > out[j].P95Ms
			}
		}
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		if out[i].Errors != out[j].Errors {
			return out[i].Errors > out[j].Errors
		}
		if out[i].Src != out[j].Src {
			return out[i].Src < out[j].Src
		}
		return out[i].Dst < out[j].Dst
	})
	var cands []FocusCandidate
	if len(candidates) > 1 {
		for label, n := range candidates {
			cands = append(cands, FocusCandidate{Label: label, Count: n})
		}
		sort.Slice(cands, func(i, j int) bool {
			if cands[i].Count != cands[j].Count {
				return cands[i].Count > cands[j].Count
			}
			return cands[i].Label < cands[j].Label
		})
	}
	return out, cands
}
