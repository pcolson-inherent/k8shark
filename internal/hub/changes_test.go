package hub

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// /api/changes tests drive a fake kube-apiserver with canned JSON only — no
// live cluster. The interesting contracts are the status vocabulary (disabled
// vs unavailable vs partial vs empty vs ok), the allow-list (free-text fields
// must never reach the response), and the bounds (window, limit, pages).

// changeBase anchors fixture timestamps to a fixed second so RFC3339 params
// and event timestamps line up exactly.
func changeBase() time.Time {
	return time.Now().UTC().Truncate(time.Second)
}

func changeTS(t time.Time) string { return t.Format(time.RFC3339) }

// newChangesServer builds a gated hub pointed at the fake API server.
func newChangesServer(t *testing.T, handler http.HandlerFunc) (*Server, *httptest.Server) {
	t.Helper()
	kube := httptest.NewServer(handler)
	t.Cleanup(kube.Close)
	s := New(discardLogger(), Options{ChangeTimeline: true})
	s.resolver.api = kube.URL
	s.resolver.client = kube.Client()
	return s, kube
}

func getChanges(t *testing.T, s *Server, query string) (int, string) {
	t.Helper()
	rec := httptest.NewRecorder()
	s.handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/changes"+query, nil))
	return rec.Code, rec.Body.String()
}

func decodeChanges(t *testing.T, body string) changeTimelineResponse {
	t.Helper()
	var resp changeTimelineResponse
	if err := json.Unmarshal([]byte(body), &resp); err != nil {
		t.Fatalf("decoding response: %v (%s)", err, body)
	}
	return resp
}

func changeQuery(base time.Time, sinceOffset, untilOffset time.Duration) string {
	return fmt.Sprintf("?namespace=shop&since=%s&until=%s",
		changeTS(base.Add(sinceOffset)), changeTS(base.Add(untilOffset)))
}

func TestChangeTimelineDisabledByDefault(t *testing.T) {
	var hits int
	var mu sync.Mutex
	kube := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		hits++
		mu.Unlock()
		_, _ = io.WriteString(w, `{"items":[]}`)
	}))
	defer kube.Close()
	s := New(discardLogger(), Options{}) // no ChangeTimeline
	s.resolver.api = kube.URL
	s.resolver.client = kube.Client()

	code, body := getChanges(t, s, changeQuery(changeBase(), -10*time.Minute, time.Hour))
	if code != http.StatusOK {
		t.Fatalf("disabled status = %d (%s), want 200", code, body)
	}
	resp := decodeChanges(t, body)
	if resp.Enabled || resp.Status != "disabled" || len(resp.Changes) != 0 {
		t.Errorf("disabled response = %+v", resp)
	}
	mu.Lock()
	defer mu.Unlock()
	if hits != 0 {
		t.Errorf("disabled endpoint listed events %d times", hits)
	}
}

func TestChangeTimelineNormalizesAllowlistedFields(t *testing.T) {
	base := changeBase()
	// One event per interesting shape: full operator free-text (message,
	// annotations-ish uids, fieldPath, source host), a rolled-up series, a
	// timestamp-less event, and one outside the window.
	list := map[string]any{"items": []map[string]any{
		{
			"metadata": map[string]any{"name": "api.1", "namespace": "shop", "creationTimestamp": changeTS(base.Add(-8 * time.Minute)), "uid": "meta-uid-secret"},
			"involvedObject": map[string]any{
				"kind": "Pod", "namespace": "shop", "name": "api",
				"uid": "obj-uid-secret", "fieldPath": "spec.containers{api}",
			},
			"reason":         "Pulled",
			"type":           "Normal",
			"count":          1,
			"source":         map[string]any{"component": "kubelet", "host": "node-secret"},
			"message":        `pulled image containing password=hunter2-secret`,
			"firstTimestamp": changeTS(base.Add(-8 * time.Minute)),
		},
		{
			"metadata":       map[string]any{"name": "api.2", "namespace": "shop", "creationTimestamp": changeTS(base.Add(-9 * time.Minute))},
			"involvedObject": map[string]any{"kind": "Pod", "namespace": "shop", "name": "api"},
			"reason":         "BackOff",
			"type":           "Warning",
			"count":          3,
			"source":         map[string]any{"component": "kubelet"},
			"firstTimestamp": changeTS(base.Add(-9 * time.Minute)),
			"lastTimestamp":  changeTS(base.Add(-5 * time.Minute)),
			"series":         map[string]any{"count": 7, "lastObservedTime": changeTS(base.Add(-2 * time.Minute))},
		},
		{ // no parseable timestamp anywhere: dropped, cannot be placed on a timeline
			"metadata":       map[string]any{"name": "api.3", "namespace": "shop"},
			"involvedObject": map[string]any{"kind": "Pod", "namespace": "shop", "name": "api"},
			"reason":         "Scheduled",
			"type":           "Normal",
		},
		{ // outside the requested window
			"metadata":       map[string]any{"name": "api.4", "namespace": "shop", "creationTimestamp": changeTS(base.Add(-20 * time.Minute))},
			"involvedObject": map[string]any{"kind": "Pod", "namespace": "shop", "name": "api"},
			"reason":         "Killing",
			"type":           "Warning",
			"firstTimestamp": changeTS(base.Add(-20 * time.Minute)),
		},
	}}
	body, err := json.Marshal(list)
	if err != nil {
		t.Fatalf("building fixture: %v", err)
	}
	var mu sync.Mutex
	var queries []string
	s, _ := newChangesServer(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		queries = append(queries, r.URL.RawQuery)
		mu.Unlock()
		if !strings.HasPrefix(r.URL.Path, "/api/v1/namespaces/shop/events") {
			http.Error(w, "unexpected path "+r.URL.Path, http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	})

	code, respBody := getChanges(t, s, changeQuery(base, -10*time.Minute, time.Hour))
	if code != http.StatusOK {
		t.Fatalf("status = %d (%s)", code, respBody)
	}
	resp := decodeChanges(t, respBody)
	if resp.Status != "ok" || resp.Truncated || resp.Namespace != "shop" {
		t.Fatalf("response = %+v", resp)
	}
	if len(resp.Changes) != 2 {
		t.Fatalf("want 2 in-window timestamped markers, got %d: %+v", len(resp.Changes), resp.Changes)
	}
	// Newest first: the rollup (last observed -2m) outranks the -8m pull.
	first, second := resp.Changes[0], resp.Changes[1]
	if first.Reason != "BackOff" || first.Count != 7 || !first.Time.Equal(base.Add(-2*time.Minute)) {
		t.Errorf("rollup marker = %+v, want BackOff count=7 at -2m (series wins over lastTimestamp)", first)
	}
	if second.Reason != "Pulled" || second.Count != 1 || !second.Time.Equal(base.Add(-8*time.Minute)) {
		t.Errorf("pull marker = %+v, want Pulled count=1 at -8m", second)
	}
	if first.Kind != "Pod" || first.Name != "api" || first.Namespace != "shop" || first.Type != "Warning" {
		t.Errorf("marker identity fields = %+v", first)
	}
	if first.Component != "kubelet" {
		t.Errorf("component = %q, want kubelet", first.Component)
	}
	// The allow-list: none of the free-text fixture values may leak.
	lowered := strings.ToLower(respBody)
	for _, forbidden := range []string{"hunter2", "secret", "fieldpath"} {
		if strings.Contains(lowered, forbidden) {
			t.Errorf("response leaks %q: %s", forbidden, respBody)
		}
	}
	// One bounded page: limit=500, never the watch cache (resourceVersion=0
	// lets an API server ignore limit), no continue.
	mu.Lock()
	defer mu.Unlock()
	if len(queries) != 1 {
		t.Fatalf("want one list request, got %d: %v", len(queries), queries)
	}
	if !strings.Contains(queries[0], "limit=500") || strings.Contains(queries[0], "resourceVersion") {
		t.Errorf("first page must be bounded and not watch-cache served: %s", queries[0])
	}
	if strings.Contains(queries[0], "continue=") {
		t.Errorf("first page must not carry a continue token: %s", queries[0])
	}
}

func TestChangeTimelineStatusVocabulary(t *testing.T) {
	base := changeBase()
	q := changeQuery(base, -10*time.Minute, time.Hour)

	t.Run("empty", func(t *testing.T) {
		s, _ := newChangesServer(t, func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, `{"items":[]}`)
		})
		code, body := getChanges(t, s, q)
		resp := decodeChanges(t, body)
		if code != http.StatusOK || resp.Status != "empty" || resp.Truncated || len(resp.Changes) != 0 {
			t.Fatalf("empty list = %d %+v", code, resp)
		}
	})

	t.Run("rbac-forbidden-is-unavailable-not-empty", func(t *testing.T) {
		s, _ := newChangesServer(t, func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, `{"reason":"Forbidden"}`, http.StatusForbidden)
		})
		code, body := getChanges(t, s, q)
		resp := decodeChanges(t, body)
		if code != http.StatusOK {
			t.Fatalf("status = %d (%s)", code, body)
		}
		if resp.Status != "unavailable" || !strings.Contains(resp.Error, "RBAC") || len(resp.Changes) != 0 {
			t.Fatalf("403 must read unavailable-with-reason, not empty: %+v", resp)
		}
	})

	t.Run("server-error-is-unavailable", func(t *testing.T) {
		s, _ := newChangesServer(t, func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "boom", http.StatusInternalServerError)
		})
		_, body := getChanges(t, s, q)
		resp := decodeChanges(t, body)
		if resp.Status != "unavailable" || resp.Error == "" {
			t.Fatalf("500 must read unavailable with a reason: %+v", resp)
		}
	})

	t.Run("failure-is-not-cached", func(t *testing.T) {
		var n int
		var mu sync.Mutex
		s, _ := newChangesServer(t, func(w http.ResponseWriter, _ *http.Request) {
			mu.Lock()
			n++
			first := n == 1
			mu.Unlock()
			if first {
				http.Error(w, "boom", http.StatusInternalServerError)
				return
			}
			_, _ = io.WriteString(w, `{"items":[{"metadata":{"name":"e","namespace":"shop","creationTimestamp":"`+changeTS(base.Add(-time.Minute))+`"},"involvedObject":{"kind":"Pod","namespace":"shop","name":"api"},"reason":"Pulled","type":"Normal","firstTimestamp":"`+changeTS(base.Add(-time.Minute))+`"}]}`)
		})
		if resp := decodeChanges(t, mustGet(t, s, q)); resp.Status != "unavailable" {
			t.Fatalf("first attempt = %+v", resp)
		}
		resp := decodeChanges(t, mustGet(t, s, q))
		if resp.Status != "ok" || len(resp.Changes) != 1 {
			t.Fatalf("recovered attempt = %+v", resp)
		}
	})

	t.Run("gate-on-but-no-cluster-access", func(t *testing.T) {
		s := New(discardLogger(), Options{ChangeTimeline: true})
		s.resolver.client = nil // force off-cluster
		resp := decodeChanges(t, mustGet(t, s, q))
		if resp.Status != "unavailable" || !strings.Contains(resp.Error, "in-cluster") {
			t.Fatalf("off-cluster with gate on must be unavailable: %+v", resp)
		}
	})

	t.Run("success-is-cached", func(t *testing.T) {
		var hits int
		var mu sync.Mutex
		s, _ := newChangesServer(t, func(w http.ResponseWriter, _ *http.Request) {
			mu.Lock()
			hits++
			mu.Unlock()
			_, _ = io.WriteString(w, `{"items":[]}`)
		})
		for range 2 {
			if resp := decodeChanges(t, mustGet(t, s, q)); resp.Status != "empty" {
				t.Fatalf("cached list = %+v", resp)
			}
		}
		mu.Lock()
		defer mu.Unlock()
		if hits != 1 {
			t.Errorf("within the cache TTL the API must be listed once, got %d", hits)
		}
	})
}

func mustGet(t *testing.T, s *Server, q string) string {
	t.Helper()
	code, body := getChanges(t, s, q)
	if code != http.StatusOK {
		t.Fatalf("status = %d (%s)", code, body)
	}
	return body
}

func TestChangeTimelinePartialAtPageCap(t *testing.T) {
	base := changeBase()
	var mu sync.Mutex
	var queries []string
	s, _ := newChangesServer(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		queries = append(queries, r.URL.RawQuery)
		mu.Unlock()
		// Every page keeps a continue token: the cap must cut the walk off.
		_, _ = io.WriteString(w, `{"metadata":{"continue":"next"},"items":[{"metadata":{"name":"e","namespace":"shop","creationTimestamp":"`+changeTS(base.Add(-time.Minute))+`"},"involvedObject":{"kind":"Pod","namespace":"shop","name":"api"},"reason":"Pulled","type":"Normal","firstTimestamp":"`+changeTS(base.Add(-time.Minute))+`"}]}`)
	})
	code, body := getChanges(t, s, changeQuery(base, -10*time.Minute, time.Hour))
	resp := decodeChanges(t, body)
	if code != http.StatusOK || resp.Status != "partial" || !resp.Truncated {
		t.Fatalf("capped walk = %d %+v", code, resp)
	}
	if len(resp.Changes) == 0 {
		t.Errorf("partial must still carry what was read: %+v", resp)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(queries) != changeEventMaxPages {
		t.Fatalf("want exactly %d pages, got %d", changeEventMaxPages, len(queries))
	}
	for i, q := range queries {
		if strings.Contains(q, "resourceVersion") {
			t.Errorf("page %d must not carry resourceVersion: %s", i, q)
		}
		if i > 0 && !strings.Contains(q, "continue=next") {
			t.Errorf("page %d must follow the continue token: %s", i, q)
		}
	}
}

func TestChangeTimelineBounds(t *testing.T) {
	base := changeBase()
	s, _ := newChangesServer(t, func(w http.ResponseWriter, _ *http.Request) {
		items := make([]map[string]any, 0, 3)
		for i := range 3 {
			items = append(items, map[string]any{
				"metadata":       map[string]any{"name": fmt.Sprintf("e%d", i), "namespace": "shop", "creationTimestamp": changeTS(base.Add(time.Duration(i) * time.Minute))},
				"involvedObject": map[string]any{"kind": "Pod", "namespace": "shop", "name": "api"},
				"reason":         "Pulled",
				"type":           "Normal",
				"firstTimestamp": changeTS(base.Add(time.Duration(i) * time.Minute)),
			})
		}
		body, _ := json.Marshal(map[string]any{"items": items})
		_, _ = w.Write(body)
	})

	t.Run("requires-namespace", func(t *testing.T) {
		for _, q := range []string{
			fmt.Sprintf("?since=%s&until=%s", changeTS(base.Add(-time.Hour)), changeTS(base)),
			fmt.Sprintf("?namespace=Bad_NS&since=%s&until=%s", changeTS(base.Add(-time.Hour)), changeTS(base)),
		} {
			rec := httptest.NewRecorder()
			s.handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/changes"+q, nil))
			if rec.Code != http.StatusBadRequest {
				t.Errorf("%q = %d, want 400", q, rec.Code)
			}
		}
	})

	t.Run("requires-bounded-window", func(t *testing.T) {
		for _, q := range []string{
			"?namespace=shop",
			fmt.Sprintf("?namespace=shop&since=%s", changeTS(base.Add(-time.Hour))),
			fmt.Sprintf("?namespace=shop&until=%s", changeTS(base)),
			// Wider than maxChangeWindow.
			fmt.Sprintf("?namespace=shop&since=%s&until=%s", changeTS(base.Add(-25*time.Hour)), changeTS(base)),
			// Inverted bounds.
			fmt.Sprintf("?namespace=shop&since=%s&until=%s", changeTS(base), changeTS(base.Add(-time.Hour))),
		} {
			rec := httptest.NewRecorder()
			s.handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/changes"+q, nil))
			if rec.Code != http.StatusBadRequest {
				t.Errorf("%q = %d, want 400", q, rec.Code)
			}
		}
	})

	t.Run("limit", func(t *testing.T) {
		q := changeQuery(base, -10*time.Minute, time.Hour)
		if resp := decodeChanges(t, mustGet(t, s, q)); len(resp.Changes) != 3 {
			t.Fatalf("default limit dropped events: %+v", resp)
		}
		if resp := decodeChanges(t, mustGet(t, s, q+"&limit=2")); len(resp.Changes) != 2 {
			t.Fatalf("limit=2 = %+v", resp)
		}
		for _, bad := range []string{"limit=0", "limit=-1", "limit=abc"} {
			rec := httptest.NewRecorder()
			s.handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/changes"+q+"&"+bad, nil))
			if rec.Code != http.StatusBadRequest {
				t.Errorf("%s = %d, want 400", bad, rec.Code)
			}
		}
	})

	t.Run("method", func(t *testing.T) {
		rec := httptest.NewRecorder()
		s.handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/changes", nil))
		if rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("POST = %d, want 405", rec.Code)
		}
	})
}

func TestChangeEventNormalize(t *testing.T) {
	// creationTimestamp anchors when nothing better exists.
	older := changeBase().Add(-time.Hour)
	newer := changeBase()
	ev := kubeEvent{Reason: "Pulled", Type: "Normal"}
	ev.Metadata.CreationTimestamp = changeTS(older)
	if c, ok := ev.normalize(); !ok || !c.Time.Equal(older) {
		t.Fatalf("creationTimestamp fallback = %+v ok=%v", c, ok)
	}
	ev.LastTimestamp = changeTS(newer)
	if c, ok := ev.normalize(); !ok || !c.Time.Equal(newer) || !c.first.Equal(newer) {
		t.Fatalf("latest observation must win: %+v ok=%v", c, ok)
	}
	ev.Metadata.CreationTimestamp = changeTS(newer.Add(time.Minute))
	c, ok := ev.normalize()
	window := queryWindow{Since: newer.Add(time.Second), Until: newer.Add(2 * time.Minute)}
	if _, placed, spans := c.placeIn(window); !ok || placed || spans {
		t.Fatalf("delayed creation is not an observation: %+v ok=%v placed=%v spans=%v", c, ok, placed, spans)
	}
	// No parseable timestamp anywhere: dropped, not zero-time on the timeline.
	ev2 := kubeEvent{Reason: "Unknown"}
	if _, ok := ev2.normalize(); ok {
		t.Fatalf("timestamp-less event must be dropped: %+v", ev2)
	}
	// A malformed timestamp is ignored, not fatal.
	ev3 := kubeEvent{Reason: "Unknown"}
	ev3.Metadata.CreationTimestamp = "yesterday-ish"
	if _, ok := ev3.normalize(); ok {
		t.Fatalf("unparseable timestamp must drop the event: %+v", ev3)
	}
}

// changeItem renders one minimal Pulled event observed at ts.
func changeItem(name string, ts time.Time) map[string]any {
	return map[string]any{
		"metadata":       map[string]any{"name": name, "namespace": "shop", "creationTimestamp": changeTS(ts)},
		"involvedObject": map[string]any{"kind": "Pod", "namespace": "shop", "name": name},
		"reason":         "Pulled",
		"type":           "Normal",
		"firstTimestamp": changeTS(ts),
	}
}

// Some API servers ignore limit (historically any list served from the watch
// cache) and return everything in one page without a continue token. The
// item cap must still hold while streaming, and the list must read partial,
// never empty or ok-as-complete.
func TestChangeTimelineCapsServerIgnoringLimit(t *testing.T) {
	base := changeBase()
	items := make([]map[string]any, 0, changeEventMaxItems+100)
	for i := range changeEventMaxItems {
		items = append(items, changeItem(fmt.Sprintf("old%d", i), base.Add(-time.Hour)))
	}
	// Only items past the cap fall in the window: decoding them would be a
	// bound violation, and the response must not call the window empty.
	for i := range 100 {
		items = append(items, changeItem(fmt.Sprintf("late%d", i), base.Add(-time.Minute)))
	}
	body, err := json.Marshal(map[string]any{"metadata": map[string]any{}, "items": items})
	if err != nil {
		t.Fatal(err)
	}
	var hits int
	var mu sync.Mutex
	s, _ := newChangesServer(t, func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		hits++
		mu.Unlock()
		_, _ = w.Write(body) // limit ignored, no continue token
	})
	resp := decodeChanges(t, mustGet(t, s, changeQuery(base, -10*time.Minute, time.Hour)))
	if resp.Status != "partial" || !resp.Truncated || len(resp.Changes) != 0 {
		t.Fatalf("over-cap single page = %+v, want partial with no decoded late items", resp)
	}
	cached, trunc, err := s.changes.get(t.Context(), s.resolver, "shop", time.Now())
	if err != nil || !trunc || len(cached) != changeEventMaxItems {
		t.Fatalf("cached %d items (trunc=%v, err=%v), want exactly %d", len(cached), trunc, err, changeEventMaxItems)
	}
	mu.Lock()
	defer mu.Unlock()
	if hits != 1 {
		t.Errorf("want one list request, got %d", hits)
	}

	t.Run("under-cap-single-page-is-complete", func(t *testing.T) {
		small, _ := json.Marshal(map[string]any{"items": items[changeEventMaxItems-10:]})
		s, _ := newChangesServer(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(small) })
		resp := decodeChanges(t, mustGet(t, s, changeQuery(base, -10*time.Minute, time.Hour)))
		if resp.Status != "ok" || resp.Truncated || len(resp.Changes) != 100 {
			t.Fatalf("complete page = status %s truncated %v changes %d", resp.Status, resp.Truncated, len(resp.Changes))
		}
	})

	t.Run("byte-budget-is-partial", func(t *testing.T) {
		// Each item carries a 3 MiB free-text message the decoder must still
		// read past; the third crosses the fetch byte budget.
		big := strings.Repeat("x", 3<<20)
		var parts []map[string]any
		for i := range 3 {
			it := changeItem(fmt.Sprintf("big%d", i), base.Add(-time.Minute))
			it["message"] = big
			parts = append(parts, it)
		}
		raw, _ := json.Marshal(map[string]any{"items": parts})
		s, _ := newChangesServer(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(raw) })
		resp := decodeChanges(t, mustGet(t, s, changeQuery(base, -10*time.Minute, time.Hour)))
		if resp.Status != "partial" || !resp.Truncated || len(resp.Changes) != 2 {
			t.Fatalf("byte-capped page = status %s truncated %v changes %d, want partial with 2",
				resp.Status, resp.Truncated, len(resp.Changes))
		}
	})
}

// A rolled-up event records only its first and last observation. The marker
// must sit on a recorded instant inside the window, never an out-of-window
// time, and a rollup with no recorded instant inside is not fabricated.
func TestChangeTimelineAggregateWindowEdges(t *testing.T) {
	base := changeBase()
	since, until := base.Add(-10*time.Minute), base
	rollup := func(name string, first, last time.Time) map[string]any {
		return map[string]any{
			"metadata":       map[string]any{"name": name, "namespace": "shop", "creationTimestamp": changeTS(first)},
			"involvedObject": map[string]any{"kind": "Pod", "namespace": "shop", "name": name},
			"reason":         "BackOff",
			"type":           "Warning",
			"count":          12,
			"firstTimestamp": changeTS(first),
			"lastTimestamp":  changeTS(last),
		}
	}
	newStyle := map[string]any{ // events.k8s.io shape: eventTime + series
		"metadata":       map[string]any{"name": "probe", "namespace": "shop", "creationTimestamp": changeTS(base.Add(-5 * time.Minute))},
		"involvedObject": map[string]any{"kind": "Pod", "namespace": "shop", "name": "probe"},
		"reason":         "Unhealthy",
		"type":           "Warning",
		"eventTime":      base.Add(-5 * time.Minute).Format(time.RFC3339Nano),
		"series":         map[string]any{"count": 4, "lastObservedTime": changeTS(base.Add(30 * time.Minute))},
	}
	items := []map[string]any{
		rollup("starts-inside", base.Add(-3*time.Minute), base.Add(40*time.Minute)),
		rollup("ends-inside", base.Add(-50*time.Minute), base.Add(-2*time.Minute)),
		rollup("spans", base.Add(-50*time.Minute), base.Add(50*time.Minute)),
		newStyle,
	}
	body, _ := json.Marshal(map[string]any{"items": items})
	s, _ := newChangesServer(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(body) })
	q := fmt.Sprintf("?namespace=shop&since=%s&until=%s", changeTS(since), changeTS(until))
	raw := mustGet(t, s, q)
	resp := decodeChanges(t, raw)
	if resp.Status != "ok" || resp.UnplacedAggregates != 1 || len(resp.Changes) != 3 {
		t.Fatalf("aggregate edges = %+v", resp)
	}
	byName := map[string]changeEvent{}
	for _, c := range resp.Changes {
		byName[c.Name] = c
		if c.Time.Before(since) || !c.Time.Before(until) {
			t.Errorf("%s marker at %s is outside [%s, %s)", c.Name, c.Time, since, until)
		}
	}
	if c := byName["starts-inside"]; !c.Time.Equal(base.Add(-3*time.Minute)) || c.ObservedBeforeWindow || !c.ObservedAfterWindow || c.Count != 12 {
		t.Errorf("starts-inside = %+v, want first observation with observedAfterWindow", c)
	}
	if c := byName["ends-inside"]; !c.Time.Equal(base.Add(-2*time.Minute)) || !c.ObservedBeforeWindow || c.ObservedAfterWindow {
		t.Errorf("ends-inside = %+v, want last observation with observedBeforeWindow", c)
	}
	if c := byName["probe"]; !c.Time.Equal(base.Add(-5*time.Minute)) || !c.ObservedAfterWindow || c.Count != 4 {
		t.Errorf("series probe = %+v, want eventTime with observedAfterWindow", c)
	}
	if _, ok := byName["spans"]; ok {
		t.Error("a rollup with no recorded instant in the window must not get a marker")
	}
	for _, out := range []time.Time{base.Add(40 * time.Minute), base.Add(30 * time.Minute), base.Add(-50 * time.Minute), base.Add(50 * time.Minute)} {
		if strings.Contains(raw, changeTS(out)) {
			t.Errorf("response exposes out-of-window time %s: %s", changeTS(out), raw)
		}
	}

	t.Run("only-spanning-is-empty-with-unplaced", func(t *testing.T) {
		only, _ := json.Marshal(map[string]any{"items": items[2:3]})
		s, _ := newChangesServer(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(only) })
		resp := decodeChanges(t, mustGet(t, s, q))
		if resp.Status != "empty" || resp.UnplacedAggregates != 1 || len(resp.Changes) != 0 {
			t.Fatalf("spanning-only = %+v", resp)
		}
	})
}
