package probe

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestDefaultHTTPGetClosesBodylessConnection(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	closed := make(chan struct{})
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateClosed {
			close(closed)
		}
	}
	server.Start()
	defer server.Close()

	status, err := defaultHTTPGet(t.Context(), server.Listener.Addr().String(), "")
	if err != nil || status != http.StatusNoContent {
		t.Fatalf("HTTP probe = %d, %v; want 204, nil", status, err)
	}
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("bodyless probe left the connection open")
	}
}

func TestRunDNSUsesAbsoluteServiceName(t *testing.T) {
	target := Target{Namespace: "default", Service: "web", Port: 80}
	runner, err := NewRunner(slog.Default(), Options{
		Enabled:       true,
		Allowlist:     []string{"default/web:80"},
		ClusterDomain: "cluster.local.",
	}, func(_ context.Context, got Target) (ServiceInfo, error) {
		if got != target {
			t.Fatalf("lookup selected %v, want %v", got, target)
		}
		return ServiceInfo{
			ClusterIP: "10.0.0.1",
			Selector:  map[string]string{"app": "web"},
			Ports:     []ServicePort{{Port: 80, Protocol: "TCP"}},
		}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	runner.dns = func(_ context.Context, name string) ([]string, error) {
		if want := "web.default.svc.cluster.local."; name != want {
			t.Fatalf("DNS lookup name = %q, want %q", name, want)
		}
		return []string{"10.0.0.1"}, nil
	}
	result := runner.Run(t.Context(), target, []Stage{StageDNS})
	if !result.Complete || result.Resolved == nil || result.Resolved.Port != target.Port ||
		byStage(result.Stages, StageDNS).Status != StageObserved {
		t.Fatalf("expected a matching DNS observation, got %+v", result)
	}
}

func TestRunRejectsUnlistedPortBeforeLookup(t *testing.T) {
	runner, err := NewRunner(slog.Default(), Options{
		Enabled:   true,
		Allowlist: []string{"default/web:8090"},
	}, func(context.Context, Target) (ServiceInfo, error) {
		t.Fatal("looked up a Service for a port not on the allowlist")
		return ServiceInfo{}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	result := runner.Run(t.Context(), Target{Namespace: "default", Service: "web", Port: 90}, nil)
	if result.State != StateDenied {
		t.Fatalf("expected an unlisted-port denial, got %+v", result)
	}
}

// The http stage is plaintext only, so selecting it with tls could never
// describe the path; the run must refuse before any cooldown, lookup or dial.
func TestRunRejectsTLSWithHTTPBeforeLookup(t *testing.T) {
	target := Target{Namespace: "default", Service: "web", Port: 443}
	runner, err := NewRunner(slog.Default(), Options{
		Enabled:       true,
		Allowlist:     []string{"default/web:443"},
		ClusterDomain: "cluster.local",
	}, func(context.Context, Target) (ServiceInfo, error) {
		t.Fatal("looked up a Service for an unsupported tls+http selection")
		return ServiceInfo{}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	runner.dial = func(context.Context, string, string) (net.Conn, error) {
		t.Fatal("dialed for an unsupported tls+http selection")
		return nil, nil
	}
	runner.httpGet = func(context.Context, string, string) (int, error) {
		t.Fatal("sent HTTP for an unsupported tls+http selection")
		return 0, nil
	}
	for _, stages := range [][]Stage{{StageTLS, StageHTTP}, {StageHTTP, StageDNS, StageTLS}} {
		result := runner.Run(t.Context(), target, stages)
		if result.State != StateInvalid || result.Complete || result.Resolved != nil ||
			!strings.Contains(result.Error, "plaintext only") {
			t.Fatalf("stages %v: expected an invalid tls+http rejection, got %+v", stages, result)
		}
	}
	// The rejection must not consume the run slot or start the cooldown.
	runner.lookup = func(context.Context, Target) (ServiceInfo, error) { return ServiceInfo{}, ErrServiceNotFound }
	if got := runner.Run(t.Context(), target, []Stage{StageTCP}); got.State == StateBusy {
		t.Fatalf("rejected selection consumed the cooldown: %+v", got)
	}
}
