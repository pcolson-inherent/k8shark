package mcp

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestGetCaptureStatus(t *testing.T) {
	const twoWorkers = `[{"connected":true,"captureLive":true},{"connected":true,"capturePaused":true,"captureLive":true},{"connected":false}]`
	for _, tc := range []struct {
		name, sessionBody, workers string
		sessionStatus              int
		wantMode, wantState        string
		wantCapturing              bool
		wantNote, wantErr          string
	}{
		{name: "continuous", sessionStatus: 404, sessionBody: "on-demand capture is not enabled\n", workers: twoWorkers,
			wantMode: "continuous", wantState: "always-on", wantCapturing: true, wantNote: "Capture is active"},
		{name: "continuous without workers", sessionStatus: 404, workers: `[]`,
			wantMode: "continuous", wantState: "always-on", wantNote: "No worker is connected"},
		{name: "on-demand running", sessionStatus: 200, workers: twoWorkers,
			sessionBody: `{"enabled":true,"state":"running","expiresAt":"2026-12-05T10:00:00Z","desiredWorkers":2,"readyWorkers":2,"idleTimeout":"30m0s"}`,
			wantMode:    "on-demand", wantState: "running", wantCapturing: true},
		{name: "partial startup", sessionStatus: 200, workers: `[{"connected":true,"captureLive":true},{"connected":true,"captureLive":true}]`,
			sessionBody: `{"state":"starting","desiredWorkers":3,"readyWorkers":2}`,
			wantMode:    "on-demand", wantState: "starting", wantCapturing: true, wantNote: "coverage may be partial"},
		{name: "startup without active workers", sessionStatus: 200, workers: `[{"connected":true,"capturePaused":true,"captureLive":true}]`,
			sessionBody: `{"state":"starting","desiredWorkers":3,"readyWorkers":1}`,
			wantMode:    "on-demand", wantState: "starting", wantNote: "starting"},
		{name: "stopping with active workers", sessionStatus: 200, workers: `[{"connected":true,"captureTls":true}]`,
			sessionBody: `{"state":"stopping","desiredWorkers":0,"readyWorkers":1}`,
			wantMode:    "on-demand", wantState: "stopping", wantCapturing: true, wantNote: "coverage may be partial"},
		{name: "stopping without active workers", sessionStatus: 200, workers: `[]`,
			sessionBody: `{"state":"stopping","desiredWorkers":0,"readyWorkers":1}`,
			wantMode:    "on-demand", wantState: "stopping", wantNote: "stopping"},
		{name: "on-demand stopped", sessionStatus: 200, workers: `[]`,
			sessionBody: `{"enabled":true,"state":"stopped","expiresAt":"0001-01-01T00:00:00Z"}`,
			wantMode:    "on-demand", wantState: "stopped", wantNote: "not running"},
		{name: "on-demand broken", sessionStatus: 503, workers: `[]`,
			sessionBody: `{"enabled":true,"state":"stopped","error":"forbidden"}`,
			wantMode:    "on-demand", wantState: "unavailable", wantNote: "unavailable"},
		{name: "unavailable with active workers", sessionStatus: 503, workers: twoWorkers,
			sessionBody: `{"enabled":true,"error":"forbidden"}`,
			wantMode:    "on-demand", wantState: "unavailable", wantCapturing: true, wantNote: "unavailable"},
		{name: "hub failure", sessionStatus: 500, sessionBody: "boom", workers: `[]`, wantErr: "hub returned 500"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, ts := fakeHub(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/api/capture/session":
					w.WriteHeader(tc.sessionStatus)
					_, _ = io.WriteString(w, tc.sessionBody)
				case "/api/workers":
					_, _ = io.WriteString(w, tc.workers)
				default:
					t.Errorf("unexpected hub path %s", r.URL.Path)
				}
			}, "")
			defer ts.Close()
			m, isErr := callToolResult(t, s, "get_capture_status", nil)
			text := resultText(t, m)
			if tc.wantErr != "" {
				if !isErr || !strings.Contains(text, tc.wantErr) {
					t.Fatalf("isErr=%v text=%s, want error containing %q", isErr, text, tc.wantErr)
				}
				return
			}
			var got captureStatus
			if err := json.Unmarshal([]byte(text), &got); isErr || err != nil {
				t.Fatalf("isErr=%v err=%v text=%s", isErr, err, text)
			}
			if got.Mode != tc.wantMode || got.State != tc.wantState || got.Capturing != tc.wantCapturing {
				t.Errorf("got %+v, want mode=%s state=%s capturing=%v", got, tc.wantMode, tc.wantState, tc.wantCapturing)
			}
			if !strings.Contains(got.Note, tc.wantNote) {
				t.Errorf("note %q, want it to contain %q", got.Note, tc.wantNote)
			}
			if (tc.wantState == "starting" || tc.wantState == "stopping") && strings.Contains(got.Note, "start a session") {
				t.Errorf("unexpected start advice: %q", got.Note)
			}
			if tc.name == "partial startup" && (got.Workers.Capturing != 2 || *got.DesiredWorkers != 3 || *got.ReadyWorkers != 2) {
				t.Errorf("partial rollout details lost: %+v", got)
			}
			if tc.wantState == "stopped" && got.ExpiresAt != "" {
				t.Errorf("zero expiry leaked: %q", got.ExpiresAt)
			}
			if tc.name == "on-demand running" && (got.ExpiresAt == "" || *got.ReadyWorkers != 2 || got.Workers.Paused != 1 || got.Workers.Known != 3) {
				t.Errorf("session details lost: %+v workers=%+v", got, got.Workers)
			}
			if tc.name == "on-demand broken" && (got.Error != "forbidden" || got.DesiredWorkers != nil || got.ReadyWorkers != nil) {
				t.Errorf("error = %q", got.Error)
			}
		})
	}
}
