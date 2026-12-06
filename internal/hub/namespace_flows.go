package hub

import (
	"cmp"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/pablocolson/k8shark/pkg/api"
)

const (
	namespaceEdgeLimit = 500
	crossingExamples   = 3
)

type namespaceEdge struct {
	Src       string               `json:"src"`
	Dst       string               `json:"dst"`
	Via       string               `json:"via"`
	Expected  bool                 `json:"expected"`
	Signals   []string             `json:"signals"`
	Count     int                  `json:"count"`
	Protocols map[api.Protocol]int `json:"protocols"`
	FirstSeen time.Time            `json:"firstSeen"`
	LastSeen  time.Time            `json:"lastSeen"`
	Verdicts  struct {
		Forwarded int `json:"forwarded"`
		Dropped   int `json:"dropped"`
		Audit     int `json:"audit"`
	} `json:"ciliumVerdicts"`
	ExampleIDs []string `json:"exampleIds"`
}

type namespaceFlowCoverage struct {
	Enabled                 bool         `json:"enabled"`
	Hubble                  hubbleStatus `json:"hubble"`
	HubbleAlwaysOn          bool         `json:"hubbleAlwaysOn"`
	CaptureActive           bool         `json:"captureActive"`
	CapturedEntries         int          `json:"capturedEntries"`
	HubbleEntries           int          `json:"hubbleEntries"`
	KnownEndpointNamespaces int          `json:"knownEndpointNamespaces"`
	AmbiguousIngressEntries int          `json:"ambiguousIngressEntries"`
	TotalEdges              int          `json:"totalEdges"`
	RetainedSince           *time.Time   `json:"retainedSince,omitempty"`
	RetainedUntil           *time.Time   `json:"retainedUntil,omitempty"`
	UnexpectedForwarded     int          `json:"unexpectedForwarded"`
	UnexpectedAudit         int          `json:"unexpectedAudit"`
	IngressObservations     int          `json:"ingressObservations"`
}

type namespaceFlows struct {
	Edges      []namespaceEdge       `json:"edges"`
	Namespaces []string              `json:"namespaces"`
	Coverage   namespaceFlowCoverage `json:"coverage"`
	Inventory  struct {
		Ready  bool     `json:"ready"`
		Hosts  int      `json:"hosts"`
		Errors []string `json:"errors"`
	} `json:"inventory"`
}

func summarizeNamespaceFlows(entries []*api.Entry, pred Predicate, scoped, unexpectedOnly bool, window queryWindow) namespaceFlows {
	result := namespaceFlows{Edges: []namespaceEdge{}, Namespaces: []string{}}
	edges := map[crossingKey]*namespaceEdge{}
	cov := &result.Coverage
	var retained retainedRange
	for _, e := range entries {
		retained.observe(e)
		if !window.contains(e.Timestamp) {
			continue
		}
		matches := false
		if !scoped || len(e.Crossings) == 0 {
			matches = pred(e)
			if !matches {
				continue
			}
		}
		for _, c := range e.Crossings {
			if scoped && !crossingMatches(e, c, pred) {
				continue
			}
			matches = true
			if unexpectedOnly && c.Expected {
				continue
			}
			k := edgeKey(c)
			row := edges[k]
			if row == nil {
				row = &namespaceEdge{Src: c.Src, Dst: c.Dst, Via: c.Via, Expected: c.Expected,
					Protocols: map[api.Protocol]int{}, FirstSeen: e.Timestamp, LastSeen: e.Timestamp}
				edges[k] = row
			}
			row.add(e, c)
			if c.Via == crossingIngress {
				cov.IngressObservations++
			} else if !c.Expected && e.Policy != nil && e.Protocol == api.ProtocolCilium {
				switch e.Policy.Verdict {
				case "FORWARDED":
					cov.UnexpectedForwarded++
				case "AUDIT":
					cov.UnexpectedAudit++
				}
			}
		}
		if !matches {
			continue
		}
		if e.Protocol == api.ProtocolCilium {
			cov.HubbleEntries++
		} else {
			cov.CapturedEntries++
		}
		if e.IngressAmbiguous {
			cov.AmbiguousIngressEntries++
		}
		if validNamespace(e.Source.Namespace) && validNamespace(e.Destination.Namespace) {
			cov.KnownEndpointNamespaces++
		}
	}
	cov.RetainedSince, cov.RetainedUntil = retained.Oldest, retained.Newest
	var rows []*namespaceEdge
	for _, row := range edges {
		slices.Sort(row.Signals)
		rows = append(rows, row)
	}
	slices.SortFunc(rows, func(a, b *namespaceEdge) int {
		if a.Expected != b.Expected {
			if a.Expected {
				return 1
			}
			return -1
		}
		return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(a.Src, b.Src), cmp.Compare(a.Dst, b.Dst), cmp.Compare(a.Via, b.Via))
	})
	cov.TotalEdges = len(rows)
	namespaces := map[string]bool{}
	for _, row := range rows[:min(len(rows), namespaceEdgeLimit)] {
		result.Edges = append(result.Edges, *row)
		namespaces[row.Src], namespaces[row.Dst] = true, true
	}
	result.Namespaces = sortedKeys(namespaces)
	return result
}

func (row *namespaceEdge) add(e *api.Entry, c api.NamespaceCrossing) {
	row.Count++
	row.Protocols[e.Protocol]++
	for _, signal := range c.Signals {
		if !slices.Contains(row.Signals, signal) {
			row.Signals = append(row.Signals, signal)
		}
	}
	if e.Timestamp.Before(row.FirstSeen) {
		row.FirstSeen = e.Timestamp
	}
	if e.Timestamp.After(row.LastSeen) {
		row.LastSeen = e.Timestamp
	}
	if len(row.ExampleIDs) < crossingExamples {
		row.ExampleIDs = append(row.ExampleIDs, e.ID)
	}
	if e.Protocol == api.ProtocolCilium && e.Policy != nil {
		switch e.Policy.Verdict {
		case "FORWARDED":
			row.Verdicts.Forwarded++
		case "DROPPED":
			row.Verdicts.Dropped++
		case "AUDIT":
			row.Verdicts.Audit++
		}
	}
}

func (s *Server) handleNamespaceFlows(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	pred, scoped, err := compileFilter(q.Get("filter"))
	if err != nil {
		http.Error(w, "invalid filter: "+err.Error(), http.StatusBadRequest)
		return
	}
	window, err := parseQueryWindow(q, "since", "until", time.Now())
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	unexpectedOnly := false
	if v := q.Get("unexpectedOnly"); v != "" {
		if unexpectedOnly, err = strconv.ParseBool(v); err != nil {
			http.Error(w, "unexpectedOnly must be a boolean", http.StatusBadRequest)
			return
		}
	}

	ctx := r.Context()
	key := aggregateKey(r, "filter", "since", "until", "unexpectedOnly")
	body, err := s.cachedAgg(ctx, key, func() ([]byte, error) {
		var entries []*api.Entry
		if s.isolation != nil {
			entries = s.store.snapshotEntries(s.store.capacity)
		}
		res := summarizeNamespaceFlows(entries, whileActive(ctx, pred), scoped, unexpectedOnly, window)
		res.Inventory.Errors = []string{}
		if s.isolation != nil {
			i := s.isolation.inv.Load()
			res.Inventory.Hosts, res.Inventory.Errors, res.Inventory.Ready = len(i.hosts), i.errors, i.ready
			res.Coverage.Enabled = true
			res.Coverage.Hubble = s.hubble.status()
			res.Coverage.HubbleAlwaysOn = s.hubble != nil && s.hubble.opts.AlwaysOn
			for _, worker := range s.workerSnapshot() {
				res.Coverage.CaptureActive = res.Coverage.CaptureActive ||
					(worker.Connected && !worker.CapturePaused && (worker.CaptureLive || worker.CaptureTLS))
			}
		}
		return json.Marshal(res)
	})
	if err != nil {
		writeAggregateError(w, r, "namespace flows", err)
		return
	}
	writeCachedJSON(w, body)
}
