package hub

// GET /api/entry/{id}/comparison pairs a failing HTTP entry with the nearest
// retained successful call to the same route, so an agent can diff the two
// instead of guessing what "normal" looks like.

import (
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/pablocolson/k8shark/pkg/api"
)

// httpExample is the compact record both sides of a comparison use.
type httpExample struct {
	ID             string    `json:"id"`
	Timestamp      time.Time `json:"timestamp"`
	Src            string    `json:"src"`
	Dst            string    `json:"dst"`
	Method         string    `json:"method"`
	Host           string    `json:"host,omitempty"`
	Path           string    `json:"path"`
	StatusCode     int       `json:"statusCode"`
	Status         string    `json:"status"`
	ElapsedMs      int64     `json:"elapsedMs"`
	LatencyUnknown bool      `json:"latencyUnknown,omitempty"`
	Pairing        string    `json:"pairing,omitempty"`
	RequestSize    int       `json:"requestSize,omitempty"`
	ContentType    string    `json:"responseContentType,omitempty"`
	Response       string    `json:"response,omitempty"`
	TraceID        string    `json:"traceId,omitempty"`
}

type comparisonDifferences struct {
	Query          []string `json:"query,omitempty"`  // [failure, success] when the query strings differ
	Caller         []string `json:"caller,omitempty"` // source workloads, when they differ (ports ignored)
	StatusCode     []int    `json:"statusCode"`
	ElapsedMs      []int64  `json:"elapsedMs"`
	LatencyUnknown [2]bool  `json:"latencyUnknown"`
	RequestSize    []int    `json:"requestSize,omitempty"`
	// Header names present on only one side (values are not compared).
	RequestHeadersOnlyInFailure  []string `json:"requestHeadersOnlyInFailure,omitempty"`
	RequestHeadersOnlyInSuccess  []string `json:"requestHeadersOnlyInSuccess,omitempty"`
	ResponseHeadersOnlyInFailure []string `json:"responseHeadersOnlyInFailure,omitempty"`
	ResponseHeadersOnlyInSuccess []string `json:"responseHeadersOnlyInSuccess,omitempty"`
}

type comparisonCoverage struct {
	Window        windowJSON `json:"window"`
	RetainedSince *time.Time `json:"retainedSince"`
	RetainedUntil *time.Time `json:"retainedUntil"`
	// SameRoute counts retained entries in the window with the failure's
	// destination, host, method and path (and caller with sameCaller),
	// excluding the failure itself.
	SameRoute             int `json:"sameRoute"`
	SameRouteSuccesses    int `json:"sameRouteSuccesses"`
	SameRouteFailures     int `json:"sameRouteFailures"`
	SameRouteInconclusive int `json:"sameRouteInconclusive"`
}

type comparisonResponse struct {
	Failure     httpExample            `json:"failure"`
	Success     *httpExample           `json:"success"`
	MatchedOn   []string               `json:"matchedOn"`
	TimeDeltaMs *int64                 `json:"timeDeltaMs"`
	Differences *comparisonDifferences `json:"differences,omitempty"`
	Reason      string                 `json:"reason,omitempty"`
	Coverage    comparisonCoverage     `json:"coverage"`
}

func (s *Server) handleEntryComparison(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	failure := s.store.get(r.PathValue("id"))
	if failure == nil {
		http.Error(w, "entry not found (evicted from the ring buffer or never existed)", http.StatusNotFound)
		return
	}
	if failure.Protocol != api.ProtocolHTTP {
		http.Error(w, "comparison supports HTTP entries only (entry is "+string(failure.Protocol)+")", http.StatusBadRequest)
		return
	}
	window, err := parseQueryWindow(q, "since", "until", time.Now())
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	sameCaller := false
	if v := q.Get("sameCaller"); v != "" {
		if sameCaller, err = strconv.ParseBool(v); err != nil {
			http.Error(w, "sameCaller must be a boolean", http.StatusBadRequest)
			return
		}
	}
	writeJSON(w, compareHTTP(s.store.snapshotEntries(s.store.capacity), failure, window, sameCaller))
}

func pathWithoutQuery(p string) string {
	path, _, _ := strings.Cut(p, "?")
	return path
}

func queryOf(p string) string {
	_, query, _ := strings.Cut(p, "?")
	return query
}

type httpOutcome int

const (
	httpInconclusive httpOutcome = iota
	httpSuccess
	httpFailure
)

func httpStatusCode(e *api.Entry) int {
	if e.Response.StatusCode != 0 {
		return e.Response.StatusCode
	}
	return e.StatusCode
}

func comparisonHTTPOutcome(e *api.Entry) httpOutcome {
	if e.Pairing != "" || e.HTTPResponseOpen() {
		return httpInconclusive
	}
	if h2 := e.HTTP2; h2 != nil {
		if h2.Outcome != "complete" {
			return httpInconclusive
		}
		if grpc := h2.GRPC; grpc != nil {
			if grpc.Status == nil {
				return httpInconclusive
			}
			if *grpc.Status != 0 {
				return httpFailure
			}
		}
	}
	code := httpStatusCode(e)
	switch {
	case code >= 400 && code < 600:
		return httpFailure
	case e.Status == "success" && (code == http.StatusSwitchingProtocols || (code >= 200 && code < 400)):
		return httpSuccess
	default:
		return httpInconclusive
	}
}

func compareHTTP(entries []*api.Entry, failure *api.Entry, window queryWindow, sameCaller bool) comparisonResponse {
	res := comparisonResponse{Failure: compactHTTP(failure), MatchedOn: []string{"dst", "host", "method", "path"}}
	if sameCaller {
		res.MatchedOn = append(res.MatchedOn, "src")
	}
	res.Coverage.Window = windowOut(window)
	dst, src := nodeLabel(&failure.Destination), nodeLabel(&failure.Source)
	path := pathWithoutQuery(failure.Request.Path)
	var retained retainedRange
	var best *api.Entry
	var bestDelta time.Duration
	for _, e := range entries {
		retained.observe(e)
		if e == failure || e.ID == failure.ID || e.Protocol != api.ProtocolHTTP || !window.contains(e.Timestamp) ||
			nodeLabel(&e.Destination) != dst || e.Request.Host != failure.Request.Host ||
			e.Request.Method != failure.Request.Method || pathWithoutQuery(e.Request.Path) != path ||
			(sameCaller && nodeLabel(&e.Source) != src) {
			continue
		}
		res.Coverage.SameRoute++
		switch comparisonHTTPOutcome(e) {
		case httpFailure:
			res.Coverage.SameRouteFailures++
			continue
		case httpInconclusive:
			res.Coverage.SameRouteInconclusive++
			continue
		case httpSuccess:
			res.Coverage.SameRouteSuccesses++
		}
		d := e.Timestamp.Sub(failure.Timestamp).Abs()
		if best == nil || d < bestDelta || (d == bestDelta && e.Seq > best.Seq) {
			best, bestDelta = e, d
		}
	}
	res.Coverage.RetainedSince, res.Coverage.RetainedUntil = retained.Oldest, retained.Newest
	if best == nil {
		switch {
		case res.Coverage.SameRouteInconclusive > 0:
			res.Reason = "no confirmed success among retained same-route calls in the window (" +
				strconv.Itoa(res.Coverage.SameRouteFailures) + " other failures, " +
				strconv.Itoa(res.Coverage.SameRouteInconclusive) + " inconclusive)"
		case res.Coverage.SameRoute > 0:
			res.Reason = "every retained call to this route in the window failed (" +
				strconv.Itoa(res.Coverage.SameRouteFailures) + " other failures, no success)"
		default:
			res.Reason = "no other retained call to this destination, host, method and path in the window"
		}
		if sameCaller {
			res.Reason += "; retry without same_caller to compare against other callers"
		}
		return res
	}
	success := compactHTTP(best)
	res.Success = &success
	delta := best.Timestamp.Sub(failure.Timestamp).Milliseconds()
	res.TimeDeltaMs = &delta
	diff := &comparisonDifferences{
		StatusCode:     []int{res.Failure.StatusCode, success.StatusCode},
		ElapsedMs:      []int64{failure.ElapsedMs, best.ElapsedMs},
		LatencyUnknown: [2]bool{res.Failure.LatencyUnknown, success.LatencyUnknown},
	}
	if fq, sq := queryOf(failure.Request.Path), queryOf(best.Request.Path); fq != sq {
		diff.Query = []string{fq, sq}
	}
	if bestSrc := nodeLabel(&best.Source); bestSrc != src {
		diff.Caller = []string{src, bestSrc}
	}
	if failure.Request.Size != best.Request.Size {
		diff.RequestSize = []int{failure.Request.Size, best.Request.Size}
	}
	diff.RequestHeadersOnlyInFailure, diff.RequestHeadersOnlyInSuccess = headerNameDiff(failure.Request.Headers, best.Request.Headers)
	diff.ResponseHeadersOnlyInFailure, diff.ResponseHeadersOnlyInSuccess = headerNameDiff(failure.Response.Headers, best.Response.Headers)
	res.Differences = diff
	return res
}

func compactHTTP(e *api.Entry) httpExample {
	return httpExample{
		ID: e.ID, Timestamp: e.Timestamp, Src: endpointText(e.Source), Dst: endpointText(e.Destination),
		Method: e.Request.Method, Host: e.Request.Host, Path: capRunes(e.Request.Path, 512), StatusCode: httpStatusCode(e),
		Status: e.Status, ElapsedMs: e.ElapsedMs, LatencyUnknown: !e.HasLatency(), Pairing: e.Pairing, RequestSize: e.Request.Size,
		ContentType: e.Response.ContentType, Response: capRunes(e.Response.Summary, 256), TraceID: e.TraceID,
	}
}

// headerNameDiff returns the lower-cased header names only in a and only in
// b, sorted and capped so a header-heavy entry stays compact.
func headerNameDiff(a, b map[string]string) (onlyA, onlyB []string) {
	const maxNames = 20
	norm := func(h map[string]string) map[string]bool {
		out := make(map[string]bool, len(h))
		for k := range h {
			out[strings.ToLower(k)] = true
		}
		return out
	}
	na, nb := norm(a), norm(b)
	for k := range na {
		if !nb[k] {
			onlyA = append(onlyA, k)
		}
	}
	for k := range nb {
		if !na[k] {
			onlyB = append(onlyB, k)
		}
	}
	slices.Sort(onlyA)
	slices.Sort(onlyB)
	return onlyA[:min(len(onlyA), maxNames)], onlyB[:min(len(onlyB), maxNames)]
}

func capRunes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}
