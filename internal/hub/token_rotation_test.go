package hub

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestKubernetesRequestsUseRotatedToken(t *testing.T) {
	tokenFile := filepath.Join(t.TempDir(), "token")
	var requests []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests = append(requests, r.Method+" "+r.Header.Get("Authorization"))
		_, _ = w.Write([]byte(`{}`))
	}))
	defer server.Close()
	r := &resolver{api: server.URL, client: server.Client(), token: "stale", tokenFile: tokenFile}
	m := &captureManager{api: server.URL, client: server.Client(), token: "stale", tokenFile: tokenFile, namespace: "ns", name: "worker"}
	ctx := context.Background()
	for _, token := range []string{"first", "rotated"} {
		if err := os.WriteFile(tokenFile, []byte(token), 0600); err != nil {
			t.Fatal(err)
		}
		var out map[string]any
		if _, err := r.getJSON(ctx, "/inventory", "", &out); err != nil {
			t.Fatal(err)
		}
		if _, err := r.getScopeJSON(ctx, "/scope", &out); err != nil {
			t.Fatal(err)
		}
		if _, err := m.get(ctx); err != nil {
			t.Fatal(err)
		}
		if err := m.patch(ctx, daemonSet{}, "stopped", nil, true); err != nil {
			t.Fatal(err)
		}
	}
	want := []string{"GET Bearer first", "GET Bearer first", "GET Bearer first", "PATCH Bearer first", "GET Bearer rotated", "GET Bearer rotated", "GET Bearer rotated", "PATCH Bearer rotated"}
	if len(requests) != len(want) {
		t.Fatalf("requests = %v", requests)
	}
	for i := range want {
		if requests[i] != want[i] {
			t.Errorf("request %d = %q, want %q", i, requests[i], want[i])
		}
	}
	if err := os.Remove(tokenFile); err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if _, err := r.getJSON(ctx, "/inventory", "", &out); err == nil {
		t.Error("getJSON accepted missing token")
	}
	if _, err := r.getScopeJSON(ctx, "/scope", &out); err == nil {
		t.Error("getScopeJSON accepted missing token")
	}
	if _, err := m.get(ctx); err == nil {
		t.Error("capture GET accepted missing token")
	}
	if err := m.patch(ctx, daemonSet{}, "stopped", nil, true); err == nil {
		t.Error("capture PATCH accepted missing token")
	}
	if len(requests) != len(want) {
		t.Errorf("requests sent with missing token: %v", requests[len(want):])
	}
}
