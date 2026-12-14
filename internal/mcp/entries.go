package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/pablocolson/k8shark/pkg/api"
)

// Room for the object fields, separators and two int64s in the cursor.
const entryPageOverhead = 100

type entriesPage struct {
	Entries    []json.RawMessage `json:"entries"`
	NextCursor string            `json:"nextCursor"`
	Truncated  bool              `json:"truncated"`
}

func (s *Server) handleListEntries(ctx context.Context, args map[string]any) (string, error) {
	limit := min(max(argInt(args, "limit", 20), 1), 200)
	slowest := argString(args, "sort") == "slowest"
	q := url.Values{"sort": {"seq"}, "order": {"desc"}, "limit": {strconv.Itoa(limit + 1)}}
	if slowest {
		q.Set("sort", "elapsedMs")
	}
	if f := argString(args, "filter"); f != "" {
		q.Set("filter", f)
	}
	setTimeArgs(q, args)
	if err := setEntryCursor(q, args, slowest); err != nil {
		return "", err
	}
	var entries []api.Entry
	if err := s.getJSON(ctx, "/api/entries?"+q.Encode(), &entries); err != nil {
		return "", err
	}

	page := entriesPage{Entries: make([]json.RawMessage, 0, min(len(entries), limit))}
	used := entryPageOverhead
	for _, e := range entries[:min(len(entries), limit)] {
		record, err := listEntryRecord(e)
		if err != nil {
			return "", err
		}
		if used+len(record)+1 > maxToolTextBytes {
			break
		}
		used += len(record) + 1 // JSON plus the comma separating it from its neighbor
		page.Entries = append(page.Entries, record)
		page.NextCursor = strconv.FormatInt(e.Seq, 10)
		if slowest {
			page.NextCursor = strconv.FormatInt(e.ElapsedMs, 10) + ":" + page.NextCursor
		}
	}
	page.Truncated = len(page.Entries) < len(entries)
	if !page.Truncated {
		page.NextCursor = ""
	}
	b, err := json.Marshal(page)
	if err != nil {
		return "", fmt.Errorf("encoding entry page: %w", err)
	}
	return string(b), nil
}

func setEntryCursor(q url.Values, args map[string]any, slowest bool) error {
	cursor, hasCursor := args["cursor"].(string)
	before, hasBefore := args["before_seq"]
	switch {
	case hasCursor && hasBefore:
		return fmt.Errorf("use cursor or before_seq")
	case hasBefore && slowest:
		return fmt.Errorf("slowest order requires the nextCursor from a slowest page")
	case hasBefore:
		q.Set("before_seq", fmt.Sprint(before))
	case hasCursor:
		if slowest {
			elapsed, seq, ok := strings.Cut(cursor, ":")
			if _, err := strconv.ParseInt(elapsed, 10, 64); !ok || err != nil {
				return fmt.Errorf("invalid cursor for slowest order")
			}
			q.Set("before_elapsed_ms", elapsed)
			cursor = seq
		}
		if seq, err := strconv.ParseInt(cursor, 10, 64); err != nil || seq < 1 {
			return fmt.Errorf("invalid entry cursor")
		}
		q.Set("before_seq", cursor)
	}
	return nil
}

func listEntryRecord(e api.Entry) ([]byte, error) {
	rec := map[string]any{
		"id": e.ID, "seq": e.Seq, "protocol": e.Protocol, "time": e.Timestamp,
		"src": endpointLabel(e.Source), "dst": endpointLabel(e.Destination), "summary": e.Request.Summary,
		"status": e.Status, "statusCode": e.StatusCode, "elapsedMs": e.ElapsedMs,
	}
	if e.Response.Summary != "" {
		rec["response"] = e.Response.Summary
	}
	if !e.HasLatency() {
		rec["latencyUnknown"] = true
	}
	if e.Pairing != "" {
		rec["pairing"] = e.Pairing
	}
	if e.PairingReason != "" {
		rec["pairingReason"] = e.PairingReason
	}
	if h := e.Response.HTTP; h != nil && h.BodyState != "" {
		rec["responseBodyState"] = h.BodyState
	}
	b, err := json.Marshal(rec)
	if err != nil || len(b) <= maxToolTextBytes-entryPageOverhead-1 {
		return b, err
	}

	// A record with exceptionally large display fields still needs to fit on
	// an empty page. Keep the sequence and counters, and shorten its previews.
	for _, key := range []string{"id", "src", "dst", "summary", "status", "response", "pairing", "pairingReason"} {
		if v, ok := rec[key].(string); ok {
			rec[key] = capTextAt(v, 1024)
		}
	}
	rec["protocol"] = capTextAt(string(e.Protocol), 1024)
	if state, ok := rec["responseBodyState"].(api.HTTPBodyState); ok {
		rec["responseBodyState"] = capTextAt(string(state), 1024)
	}
	rec["previewTruncated"] = true
	return json.Marshal(rec)
}
