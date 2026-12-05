package probe

import (
	"context"
	"log/slog"
	"testing"
)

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
