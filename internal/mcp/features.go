package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
)

// handleGetNamespaceFlows relays /api/namespaces/flows, capping the edge list
// MCP-side (the hub returns up to 500) and saying so when the isolation
// feature is off instead of returning a bare empty list. Truncation is
// computed from coverage.totalEdges, which counts every matching edge before
// the hub's own 500-edge cap, so edges the hub already omitted are not hidden.
func (s *Server) handleGetNamespaceFlows(ctx context.Context, args map[string]any) (string, error) {
	q := url.Values{}
	if f := argString(args, "filter"); f != "" {
		q.Set("filter", f)
	}
	setTimeArgs(q, args)
	if v, ok := args["unexpected_only"].(bool); ok && v {
		q.Set("unexpectedOnly", "true")
	}
	var flows map[string]json.RawMessage
	if err := s.getJSON(ctx, "/api/namespaces/flows?"+q.Encode(), &flows); err != nil {
		return "", err
	}
	var cov struct {
		Enabled    bool `json:"enabled"`
		TotalEdges *int `json:"totalEdges"`
	}
	_ = json.Unmarshal(flows["coverage"], &cov)
	if !cov.Enabled {
		return marshalPretty(map[string]any{
			"enabled": false,
			"edges":   []any{},
			"reason":  "namespace isolation analysis is disabled on the hub (--isolation / Helm isolation.enabled); no crossings are classified",
		}, "namespace flows")
	}
	var edges []json.RawMessage
	if err := json.Unmarshal(flows["edges"], &edges); err != nil {
		return "", fmt.Errorf("decoding namespace flows: %w", err)
	}
	limit := min(max(argInt(args, "limit", 50), 1), 500)
	returned := min(len(edges), limit)
	// coverage.totalEdges counts all matching edges before the hub's 500-edge
	// cap; older hubs omit it, so the received array is the best total then.
	total, hubCapped := len(edges), false
	if cov.TotalEdges != nil {
		total, hubCapped = max(*cov.TotalEdges, len(edges)), *cov.TotalEdges > len(edges)
	}
	out := map[string]any{
		"enabled":    true,
		"edges":      edges[:returned],
		"totalEdges": total,
		"truncated":  total > returned,
		"namespaces": flows["namespaces"],
		"coverage":   flows["coverage"],
		"inventory":  flows["inventory"],
	}
	if total > returned {
		note := "edges sorted unexpected-first then by count; " + strconv.Itoa(total-returned) + " more omitted"
		if hubCapped {
			note += " (the hub caps this endpoint at 500 edges; narrow the filter to see more)"
		} else {
			note += " (raise limit or narrow filter)"
		}
		out["note"] = note
	}
	return marshalPretty(out, "namespace flows")
}

// handleGetAppSecStatus relays /api/appsec with an explicit disabled reason.
func (s *Server) handleGetAppSecStatus(ctx context.Context, _ map[string]any) (string, error) {
	var st map[string]any
	if err := s.getJSON(ctx, "/api/appsec", &st); err != nil {
		return "", err
	}
	if enabled, _ := st["enabled"].(bool); !enabled {
		st["reason"] = "CrowdSec AppSec mirroring is disabled on the hub (Helm crowdsec.appsec.enabled); entries carry no appsec verdicts"
	}
	return marshalPretty(st, "appsec status")
}
