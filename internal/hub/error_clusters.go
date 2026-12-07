package hub

import (
	"cmp"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"time"

	"github.com/pablocolson/k8shark/pkg/api"
)

const clusterSignatureVersion = 1

// Keep the digit normalization used by the original MCP clustering tool.
var clusterDigits = regexp.MustCompile(`\d+`)

type clusterKey struct {
	protocol                             api.Protocol
	namespace, workload, status, summary string
	code                                 int
}

func errorClusterKey(e *api.Entry) clusterKey {
	return clusterKey{
		protocol: e.Protocol, namespace: e.Destination.Namespace, workload: e.Destination.Workload,
		status: e.Status, code: e.StatusCode, summary: clusterDigits.ReplaceAllString(e.Response.Summary, "#"),
	}
}

type errorCluster struct {
	Signature        string       `json:"signature"`
	SignatureVersion int          `json:"signatureVersion"`
	Protocol         api.Protocol `json:"protocol"`
	DstNamespace     string       `json:"dstNamespace"`
	DstWorkload      string       `json:"dstWorkload"`
	Status           string       `json:"status"`
	StatusCode       int          `json:"statusCode"`
	Summary          string       `json:"summary"`
	Count            int          `json:"count"`
	BaselineCount    int          `json:"baselineCount"`
	BaselineStatus   string       `json:"baselineStatus"`
	FirstSeen        time.Time    `json:"firstSeen"`
	LastSeen         time.Time    `json:"lastSeen"`
	ExampleIDs       []string     `json:"exampleIds"`
}

type errorClustersResponse struct {
	Clusters       []errorCluster `json:"clusters"`
	TotalClusters  int            `json:"totalClusters"`
	Truncated      bool           `json:"truncated"`
	ScannedEntries int            `json:"scannedEntries"`
	Coverage       retainedRange  `json:"coverage"`
}

func (s *Server) handleErrorClusters(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	rank := q.Get("rank")
	switch rank {
	case "", "count", "new", "increase":
	default:
		http.Error(w, "unknown cluster rank: "+rank, http.StatusBadRequest)
		return
	}
	limit, err := positiveQueryInt(q, "limit", 20)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	limit = min(limit, 500)
	pred, err := CompileFilter(q.Get("filter"))
	if err != nil {
		http.Error(w, "invalid filter: "+err.Error(), http.StatusBadRequest)
		return
	}
	now := time.Now()
	current, err := parseQueryWindow(q, "since", "until", now)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	baseline, err := parseQueryWindow(q, "baselineSince", "baselineUntil", now)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if baseline.Since.IsZero() != baseline.Until.IsZero() {
		http.Error(w, "baselineSince and baselineUntil must be supplied together", http.StatusBadRequest)
		return
	}

	ctx := r.Context()
	key := aggregateKey(r, "rank", "limit", "filter", "since", "until", "baselineSince", "baselineUntil")
	body, err := s.cachedAgg(ctx, key, func() ([]byte, error) {
		entries := s.store.snapshotEntries(s.store.capacity)
		result := clusterErrors(entries, whileActive(ctx, pred), current, baseline, rank)
		result.Truncated = result.TotalClusters > limit
		result.Clusters = result.Clusters[:min(result.TotalClusters, limit)]
		return json.Marshal(result)
	})
	if err != nil {
		writeAggregateError(w, r, "error clusters", err)
		return
	}
	writeCachedJSON(w, body)
}

func clusterErrors(entries []*api.Entry, pred Predicate, current, baseline queryWindow, rank string) errorClustersResponse {
	groups := map[clusterKey]*errorCluster{}
	baselineCounts := map[clusterKey]int{}
	var coverage retainedRange
	hasBaseline := !baseline.Since.IsZero()
	for _, e := range entries {
		coverage.observe(e)
		if e.Status != "error" && e.Status != "warning" {
			continue
		}
		inCurrent := current.contains(e.Timestamp)
		inBaseline := hasBaseline && baseline.contains(e.Timestamp)
		if (!inCurrent && !inBaseline) || !pred(e) {
			continue
		}
		key := errorClusterKey(e)
		if inBaseline {
			baselineCounts[key]++
		}
		if !inCurrent {
			continue
		}
		cluster := groups[key]
		if cluster == nil {
			cluster = &errorCluster{
				Protocol: key.protocol, DstNamespace: key.namespace, DstWorkload: key.workload,
				Status: key.status, StatusCode: key.code, Summary: key.summary,
				FirstSeen: e.Timestamp, LastSeen: e.Timestamp,
			}
			groups[key] = cluster
		}
		cluster.Count++
		if e.Timestamp.Before(cluster.FirstSeen) {
			cluster.FirstSeen = e.Timestamp
		}
		if e.Timestamp.After(cluster.LastSeen) {
			cluster.LastSeen = e.Timestamp
		}
		if len(cluster.ExampleIDs) < 3 {
			cluster.ExampleIDs = append(cluster.ExampleIDs, e.ID)
		}
	}

	fullBaseline := hasBaseline && coverage.coverage(baseline) == "full"
	out := make([]errorCluster, 0, len(groups))
	for key, cluster := range groups {
		cluster.Signature = fmt.Sprintf("%q|%q|%q|%d|%q", key.protocol,
			key.namespace+"/"+key.workload, key.status, key.code, key.summary)
		cluster.SignatureVersion = clusterSignatureVersion
		cluster.BaselineCount = baselineCounts[key]
		switch {
		case !fullBaseline:
			cluster.BaselineStatus = "unknown"
		case cluster.BaselineCount > 0:
			cluster.BaselineStatus = "seen"
		default:
			cluster.BaselineStatus = "absent_in_retained_baseline"
		}
		out = append(out, *cluster)
	}
	slices.SortFunc(out, func(a, b errorCluster) int {
		switch rank {
		case "new":
			if n := b.FirstSeen.Compare(a.FirstSeen); n != 0 {
				return n
			}
		case "increase":
			if n := cmp.Compare(b.Count-b.BaselineCount, a.Count-a.BaselineCount); n != 0 {
				return n
			}
		}
		if n := cmp.Compare(b.Count, a.Count); n != 0 {
			return n
		}
		return cmp.Compare(a.Signature, b.Signature)
	})
	return errorClustersResponse{Clusters: out, TotalClusters: len(out), ScannedEntries: len(entries), Coverage: coverage}
}
