package hub

import (
	"fmt"
	"net/http"
	"net/url"
	"time"
)

const coveragePath = "/api/coverage"

func parseCoverageQuery(raw string, now time.Time) (coverageQuery, error) {
	if len(raw) > 4096 {
		return coverageQuery{}, fmt.Errorf("coverage query is too long")
	}
	params, err := url.ParseQuery(raw)
	if err != nil {
		return coverageQuery{}, fmt.Errorf("invalid coverage query")
	}
	for key, values := range params {
		switch key {
		case "since", "until", "node", "source", "limit", "token":
		default:
			return coverageQuery{}, fmt.Errorf("unknown coverage parameter")
		}
		if len(values) != 1 || values[0] == "" {
			return coverageQuery{}, fmt.Errorf("expected one non-empty value per coverage parameter")
		}
	}
	window, err := parseQueryWindow(params, "since", "until", now)
	if err != nil {
		return coverageQuery{}, err
	}
	if params.Has("since") && window.Since.IsZero() || params.Has("until") && window.Until.IsZero() {
		return coverageQuery{}, fmt.Errorf("coverage bounds cannot be a zero timestamp")
	}
	if window.Until.IsZero() {
		window.Until = now
	}
	if window.Since.IsZero() {
		window.Since = window.Until.Add(-5 * time.Minute)
	}
	window.Since, window.Until = window.Since.UTC(), window.Until.UTC()
	if window.Since.Year() < 0 || window.Until.Year() > 9999 {
		return coverageQuery{}, fmt.Errorf("coverage bounds must be in UTC years 0000-9999")
	}
	if window.Until.After(now) || !window.Since.Before(window.Until) || window.Since.Before(window.Until.Add(-coverageRetention)) {
		return coverageQuery{}, fmt.Errorf("coverage window must be increasing, at most 30 minutes, and not in the future")
	}
	limit, err := positiveQueryInt(params, "limit", coverageReplyPointCap)
	if err != nil || limit > coverageReplyPointCap {
		return coverageQuery{}, fmt.Errorf("limit must be between 1 and %d", coverageReplyPointCap)
	}
	node, source := params.Get("node"), params.Get("source")
	if source != "" && source != coverageWorker && source != coverageHubble {
		return coverageQuery{}, fmt.Errorf("source must be worker or hubble")
	}
	if node != "" && (!validWorkerNode(node) || source == coverageHubble) {
		return coverageQuery{}, fmt.Errorf("node must be a valid worker node name and cannot be used with source=hubble")
	}
	return coverageQuery{queryWindow: window, node: node, source: source, limit: limit}, nil
}

type coverageEntryBuffer struct {
	ObservedAt time.Time `json:"observedAt"`
	Entries    int       `json:"entries"`
	Capacity   int       `json:"capacity"`
	Bytes      int64     `json:"bytes"`
	ByteBudget int64     `json:"byteBudget"`
}

func (s *Server) handleCoverage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if s.apiToken == "" {
		http.Error(w, "coverage requires a configured API token", http.StatusServiceUnavailable)
		return
	}
	now := time.Now()
	q, err := parseCoverageQuery(r.URL.RawQuery, now)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	report := s.coverage.report(q, now)
	s.store.mu.RLock()
	buffer := coverageEntryBuffer{
		ObservedAt: time.Now(), Entries: s.store.live, Capacity: s.store.capacity,
		Bytes: s.store.retainedBytes, ByteBudget: s.store.byteBudget,
	}
	s.store.mu.RUnlock()
	writeJSON(w, struct {
		coverageReport
		EntryBuffer coverageEntryBuffer `json:"entryBuffer"`
	}{report, buffer})
}
