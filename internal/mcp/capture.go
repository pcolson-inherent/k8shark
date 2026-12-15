package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

// captureStatus is get_capture_status's result: the hub's capture mode plus a
// per-worker rollup, so an agent can tell "no traffic happened" from "nothing
// was being captured".
type captureStatus struct {
	Mode           string        `json:"mode"` // "on-demand" | "continuous"
	State          string        `json:"state"`
	Capturing      bool          `json:"capturing"`
	ExpiresAt      string        `json:"expiresAt,omitempty"`
	IdleTimeout    string        `json:"idleTimeout,omitempty"`
	DesiredWorkers *int          `json:"desiredWorkers,omitempty"`
	ReadyWorkers   *int          `json:"readyWorkers,omitempty"`
	Error          string        `json:"error,omitempty"`
	Workers        workersRollup `json:"workers"`
	Note           string        `json:"note"`
}

type workersRollup struct {
	Known     int `json:"known"`
	Connected int `json:"connected"`
	Capturing int `json:"capturing"` // connected, not paused, with a live AF_PACKET or TLS source
	Paused    int `json:"paused"`
}

func (s *Server) handleGetCaptureStatus(ctx context.Context, _ map[string]any) (string, error) {
	var out captureStatus
	body, status, err := s.get(ctx, "/api/capture/session")
	if err != nil {
		return "", err
	}
	switch status {
	case http.StatusNotFound:
		// The hub answers 404 when on-demand capture is disabled: workers
		// run continuously as a DaemonSet and are never stopped by the hub.
		out.Mode, out.State = "continuous", "always-on"
	case http.StatusOK, http.StatusServiceUnavailable:
		var session struct {
			State          string `json:"state"`
			ExpiresAt      string `json:"expiresAt"`
			IdleTimeout    string `json:"idleTimeout"`
			DesiredWorkers *int   `json:"desiredWorkers"`
			ReadyWorkers   *int   `json:"readyWorkers"`
			Error          string `json:"error"`
		}
		if err := json.Unmarshal(body, &session); err != nil {
			return "", fmt.Errorf("hub returned %d: %s", status, strings.TrimSpace(string(body)))
		}
		out.Mode, out.State, out.Error = "on-demand", session.State, session.Error
		if status == http.StatusServiceUnavailable {
			out.State = "unavailable"
		} else {
			out.DesiredWorkers, out.ReadyWorkers = session.DesiredWorkers, session.ReadyWorkers
		}
		out.IdleTimeout = session.IdleTimeout
		if session.ExpiresAt != "" && !strings.HasPrefix(session.ExpiresAt, "0001-") {
			out.ExpiresAt = session.ExpiresAt
		}
	default:
		return "", fmt.Errorf("hub returned %d: %s", status, strings.TrimSpace(string(body)))
	}

	var workers []struct {
		Connected     bool `json:"connected"`
		CaptureLive   bool `json:"captureLive"`
		CaptureTLS    bool `json:"captureTls"`
		CapturePaused bool `json:"capturePaused"`
	}
	if err := s.getJSON(ctx, "/api/workers", &workers); err != nil {
		return "", err
	}
	for _, w := range workers {
		out.Workers.Known++
		if !w.Connected {
			continue
		}
		out.Workers.Connected++
		switch {
		case w.CapturePaused:
			out.Workers.Paused++
		case w.CaptureLive || w.CaptureTLS:
			out.Workers.Capturing++
		}
	}
	out.Capturing = out.Workers.Capturing > 0
	switch {
	case out.State == "unavailable":
		out.Note = "Capture session state is unavailable; worker observations are reported separately."
	case out.Capturing && out.Mode == "on-demand" && out.State == "starting":
		out.Note = "Capture is active on some workers while the session is starting; coverage may be partial. Missing traffic is not evidence that nothing happened."
	case out.Capturing && out.Mode == "on-demand" && out.State == "stopping":
		out.Note = "Capture is still active on some workers while the session is stopping; coverage may be partial. Missing traffic is not evidence that nothing happened."
	case out.Capturing:
		out.Note = "Capture is active on reporting workers; missing traffic is not evidence that nothing happened on other nodes."
	case out.Mode == "on-demand" && out.State == "stopped":
		out.Note = "On-demand capture is not running: missing traffic does not mean nothing happened. A human can start a session from the dashboard."
	case out.Mode == "on-demand" && out.State == "starting":
		out.Note = "The session is starting, but no worker reports active capture yet; missing traffic is not evidence that nothing happened."
	case out.Mode == "on-demand" && out.State == "stopping":
		out.Note = "The session is stopping and no worker reports active capture; missing traffic is not evidence that nothing happened."
	case out.Workers.Connected == 0:
		out.Note = "No worker is connected: nothing is being captured. Check get_workers and the worker DaemonSet."
	default:
		out.Note = "Workers are connected but none reports a live, unpaused capture source (demo mode, paused, or capture failed); check get_workers."
	}
	return marshalPretty(out, "capture status")
}
