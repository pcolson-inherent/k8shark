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

// findBackendReset looks for a server-side TCP reset on a downstream HTTP leg
// of the selected request. The reset is only taken from the leg's own L4
// snapshot: once a connection carries a dissected L7 request the worker marks
// it L7 and never emits it again as a generic TCP flow, so a separate TCP
// entry for the same tuple is not live evidence and is deliberately ignored.
// Nothing is inferred from temporal proximity alone.
func (s *Server) findBackendReset(anchor *api.Entry) *time.Time {
	window := queryWindow{Since: anchor.Timestamp.Add(-explanationWindow), Until: anchor.Timestamp.Add(explanationWindow)}
	// A trace alone can be reused. Require a downstream HTTP observation from
	// the selected destination, captured on a known node with a full tuple,
	// whose own L4 snapshot records the server's RST.
	legs := s.store.recent(32, func(e *api.Entry) bool {
		return e.ID != anchor.ID && e.Protocol == api.ProtocolHTTP && e.TraceID == anchor.TraceID &&
			e.Source.IP == anchor.Destination.IP && e.Destination.IP != "" &&
			e.Node != "" && e.Source.Port > 0 && e.Destination.Port > 0 && window.contains(e.Timestamp)
	})
	for _, leg := range legs {
		if hasBackendReset(leg) {
			return &leg.Timestamp
		}
	}
	return nil
}

func hasBackendReset(e *api.Entry) bool {
	return e.L4 != nil && slices.Contains(strings.Split(e.L4.ServerTCPFlags, ","), "RST")
}
