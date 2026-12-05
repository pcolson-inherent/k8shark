package hub

import (
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/pablocolson/k8shark/pkg/api"
)

const explanationWindow = 10 * time.Second

type errorExplanation struct {
	ID           string     `json:"id"`
	StatusCode   int        `json:"statusCode"`
	Timestamp    time.Time  `json:"timestamp"`
	BackendReset *time.Time `json:"backendReset,omitempty"`
}

func (s *Server) handleEntryExplanation(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	entry := s.store.get(r.PathValue("id"))
	if entry == nil {
		http.NotFound(w, r)
		return
	}
	code := observedHTTPStatus(entry)
	if entry.Pairing == "unpaired-request" || entry.Protocol != api.ProtocolHTTP || code < 500 || code >= 600 {
		http.Error(w, "explanation requires an observed HTTP 5xx", http.StatusBadRequest)
		return
	}
	result := errorExplanation{ID: entry.ID, StatusCode: code, Timestamp: entry.Timestamp}
	if entry.TraceID != "" && entry.Destination.IP != "" && !entry.Timestamp.IsZero() {
		result.BackendReset = s.findBackendReset(entry)
	}
	writeJSON(w, result)
}

func observedHTTPStatus(entry *api.Entry) int {
	if entry.Response.StatusCode != 0 {
		return entry.Response.StatusCode
	}
	return entry.StatusCode
}

type explanationTuple struct {
	node, src, dst   string
	srcPort, dstPort int
}

func explanationConnection(e *api.Entry) explanationTuple {
	return explanationTuple{e.Node, e.Source.IP, e.Destination.IP, e.Source.Port, e.Destination.Port}
}

func (s *Server) findBackendReset(anchor *api.Entry) *time.Time {
	window := queryWindow{Since: anchor.Timestamp.Add(-explanationWindow), Until: anchor.Timestamp.Add(explanationWindow)}
	// A trace alone can be reused. Require a downstream HTTP observation from
	// the selected destination, then match the capturing node and full tuple.
	legs := s.store.recent(32, func(e *api.Entry) bool {
		return e.ID != anchor.ID && e.Protocol == api.ProtocolHTTP && e.TraceID == anchor.TraceID &&
			e.Source.IP == anchor.Destination.IP && e.Destination.IP != "" &&
			e.Node != "" && e.Source.Port > 0 && e.Destination.Port > 0 && window.contains(e.Timestamp)
	})
	connections := make(map[explanationTuple]time.Time, len(legs))
	for _, leg := range legs {
		// Workers can attach the reset flags directly to a decoded HTTP leg
		// instead of emitting a separate TCP entry.
		if hasBackendReset(leg) {
			return &leg.Timestamp
		}
		key := explanationConnection(leg)
		if connections[key].Before(leg.Timestamp) {
			connections[key] = leg.Timestamp
		}
	}
	if len(connections) == 0 {
		return nil
	}
	resets := s.store.recent(1, func(e *api.Entry) bool {
		if e.Protocol != api.ProtocolTCP || !hasBackendReset(e) || e.L4.DurationMs < 0 ||
			e.L4.DurationMs > int64((1<<63-1)/time.Millisecond) {
			return false
		}
		requestTime, found := connections[explanationConnection(e)]
		resetTime := e.Timestamp.Add(time.Duration(e.L4.DurationMs) * time.Millisecond)
		return found && !requestTime.Before(e.Timestamp) && !resetTime.Before(requestTime) && window.contains(resetTime)
	})
	if len(resets) == 0 {
		return nil
	}
	reset := resets[0]
	return &reset.Timestamp
}

func hasBackendReset(e *api.Entry) bool {
	return e.L4 != nil && slices.Contains(strings.Split(e.L4.ServerTCPFlags, ","), "RST")
}
