package hub

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeDaemonSet is a Kubernetes API holding one worker DaemonSet, counting
// GETs and applying the capture-state patches it receives.
type fakeDaemonSet struct {
	gets, patches atomic.Int64
	fail          atomic.Bool

	mu     sync.Mutex
	state  string
	expiry string
}

func (f *fakeDaemonSet) RoundTrip(r *http.Request) (*http.Response, error) {
	respond := func(code int, body string) (*http.Response, error) {
		return &http.Response{StatusCode: code, Status: http.StatusText(code), Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Method == http.MethodPatch {
		f.patches.Add(1)
		b, _ := io.ReadAll(r.Body)
		if strings.Contains(string(b), `"k8shark.io/capture-state":"running"`) {
			f.state, f.expiry = "running", time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
		} else {
			f.state, f.expiry = "stopped", ""
		}
		return respond(200, `{}`)
	}
	f.gets.Add(1)
	if f.fail.Load() {
		return respond(403, `forbidden`)
	}
	if f.state == "running" {
		return respond(200, `{"metadata":{"annotations":{"k8shark.io/capture-state":"running","k8shark.io/capture-expiry":"`+f.expiry+`"}},`+
			`"spec":{"template":{"spec":{"nodeSelector":{}}}},"status":{"desiredNumberScheduled":3,"numberReady":3,"currentNumberScheduled":3}}`)
	}
	return respond(200, `{"metadata":{"annotations":{"k8shark.io/capture-state":"stopped"}},`+
		`"spec":{"template":{"spec":{"nodeSelector":{"k8shark.io/capture-disabled":"true"}}}},"status":{}}`)
}

func captureServerWith(f *fakeDaemonSet) *Server {
	s := New(discardLogger(), Options{})
	s.capture = &captureManager{
		client: &http.Client{Transport: f}, api: "https://kube.test", token: "token", namespace: "ns", name: "k8shark-worker",
		defaultDuration: 15 * time.Minute, maxDuration: time.Hour,
	}
	return s
}

func getSession(t *testing.T, s *Server) (int, string) {
	t.Helper()
	w := httptest.NewRecorder()
	s.handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/capture/session", nil))
	return w.Code, w.Body.String()
}

// pollConcurrently has viewers dashboards each poll the session once.
func pollConcurrently(t *testing.T, s *Server, viewers int) {
	t.Helper()
	var wg sync.WaitGroup
	for range viewers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			getSession(t, s)
		}()
	}
	wg.Wait()
}

// Viewers must not multiply Kubernetes API calls: after a reconcile pass,
// polling the session costs no GET at all.
func TestCaptureSessionPollsDoNotReachKubernetes(t *testing.T) {
	f := &fakeDaemonSet{state: "running", expiry: time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}
	s := captureServerWith(f)
	s.captureTick(context.Background(), time.Now())
	after := f.gets.Load()
	pollConcurrently(t, s, 50)
	if got := f.gets.Load() - after; got != 0 {
		t.Fatalf("50 viewers caused %d DaemonSet GETs, want 0", got)
	}
}

// fakeClock is a settable captureManager clock.
type fakeClock struct{ at atomic.Int64 }

func (c *fakeClock) now() time.Time          { return time.Unix(0, c.at.Load()) }
func (c *fakeClock) advance(d time.Duration) { c.at.Add(int64(d)) }

func clockedCaptureServer(f *fakeDaemonSet) (*Server, *fakeClock) {
	s := captureServerWith(f)
	c := &fakeClock{}
	c.at.Store(time.Now().UnixNano())
	s.capture.now = c.now
	return s, c
}

func running(expiry time.Time) *fakeDaemonSet {
	return &fakeDaemonSet{state: "running", expiry: expiry.UTC().Format(time.RFC3339)}
}

func sessionOf(t *testing.T, s *Server) CaptureSession {
	t.Helper()
	code, body := getSession(t, s)
	var sess CaptureSession
	if err := json.Unmarshal([]byte(body), &sess); code != http.StatusOK || err != nil {
		t.Fatalf("session = %d %s (%v)", code, body, err)
	}
	return sess
}

// One simulated minute: reconcile every 5s, each viewer polling every 2s.
func TestCaptureGetsDoNotScaleWithViewers(t *testing.T) {
	for _, viewers := range []int{0, 1, 10, 100} {
		f := running(time.Now().Add(time.Hour))
		s, clock := clockedCaptureServer(f)
		for sec := range 60 {
			if sec%int(captureReconcileInterval/time.Second) == 0 {
				s.captureTick(context.Background(), clock.now())
			}
			if sec%2 == 0 {
				pollConcurrently(t, s, viewers)
			}
			clock.advance(time.Second)
		}
		t.Logf("%d viewers: %d DaemonSet GETs/min", viewers, f.gets.Load())
		if got := f.gets.Load(); got != 12 {
			t.Errorf("%d viewers: %d GETs, want the reconcile loop's 12", viewers, got)
		}
	}
}

// A missing or too-old snapshot costs one live read, shared by all waiters.
func TestCaptureSnapshotStalenessBound(t *testing.T) {
	f := running(time.Now().Add(time.Hour))
	s, clock := clockedCaptureServer(f)

	pollConcurrently(t, s, 20) // no snapshot yet
	if got := f.gets.Load(); got != 1 {
		t.Fatalf("cold start: %d GETs, want 1", got)
	}
	observed := sessionOf(t, s).ObservedAt
	if !observed.Equal(clock.now()) {
		t.Fatalf("observedAt = %v, want %v", observed, clock.now())
	}

	clock.advance(captureMaxStale - time.Millisecond)
	if got := sessionOf(t, s).ObservedAt; !got.Equal(observed) || f.gets.Load() != 1 {
		t.Fatalf("within the bound: observedAt %v, %d GETs", got, f.gets.Load())
	}
	clock.advance(time.Millisecond)
	pollConcurrently(t, s, 20)
	if got := f.gets.Load(); got != 2 {
		t.Fatalf("past the bound: %d GETs, want 2", got)
	}
}

// A failing API must not turn every viewer poll into a request either.
func TestCaptureSnapshotFailedReadsAreShared(t *testing.T) {
	f := running(time.Now().Add(time.Hour))
	f.fail.Store(true)
	s, clock := clockedCaptureServer(f)

	pollConcurrently(t, s, 20)
	if code, body := getSession(t, s); code != http.StatusServiceUnavailable || !strings.Contains(body, "forbidden") || f.gets.Load() != 1 {
		t.Fatalf("response = %d %s after %d GETs", code, body, f.gets.Load())
	}
	f.fail.Store(false)
	clock.advance(captureReconcileInterval)
	sessionOf(t, s)
	if got := f.gets.Load(); got != 2 {
		t.Fatalf("recovery: %d GETs, want 2", got)
	}
}

func TestCaptureMutationsRefreshTheSnapshot(t *testing.T) {
	f := &fakeDaemonSet{state: "stopped"}
	s, _ := clockedCaptureServer(f)
	s.captureTick(context.Background(), time.Now())
	if got := sessionOf(t, s).State; got != "stopped" {
		t.Fatalf("state = %q", got)
	}
	for _, step := range []struct{ path, want string }{
		{"/api/capture/session/start", "running"},
		{"/api/capture/session/stop", "stopped"},
	} {
		before := f.gets.Load()
		w := httptest.NewRecorder()
		s.handler().ServeHTTP(w, httptest.NewRequest(http.MethodPost, step.path, nil))
		if w.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", step.path, w.Code, w.Body)
		}
		// Decision read plus the read-back: both live, though a snapshot existed.
		if got := f.gets.Load() - before; got != 2 {
			t.Errorf("%s made %d GETs, want 2", step.path, got)
		}
		before = f.gets.Load()
		if got := sessionOf(t, s).State; got != step.want || f.gets.Load() != before {
			t.Errorf("after %s: state %q (%d extra GETs), want %q at no cost", step.path, got, f.gets.Load()-before, step.want)
		}
	}
}

// Once the expiry passes, a snapshot that still says "running" is not served,
// and the reconcile pass that enforces it publishes the new state.
func TestCaptureSnapshotExpiry(t *testing.T) {
	expiry := time.Now().Add(3 * time.Second).Truncate(time.Second)
	f := running(expiry)
	s, clock := clockedCaptureServer(f)
	s.captureTick(context.Background(), clock.now())
	if got := sessionOf(t, s).State; got == "stopped" || got == "stopping" {
		t.Fatalf("state before expiry = %q", got)
	}

	clock.at.Store(expiry.UnixNano())
	before := f.gets.Load()
	pollConcurrently(t, s, 20)
	if got := sessionOf(t, s).State; got != "stopping" || f.gets.Load()-before != 1 {
		t.Fatalf("at expiry: state %q after %d GETs, want stopping after 1", got, f.gets.Load()-before)
	}

	s.captureTick(context.Background(), clock.now())
	before = f.gets.Load()
	if got := sessionOf(t, s).State; got != "stopped" || f.patches.Load() != 1 || f.gets.Load() != before {
		t.Fatalf("after reconcile: state %q, %d patches", got, f.patches.Load())
	}
}

func TestCaptureSessionReadFailureAndRecovery(t *testing.T) {
	f := running(time.Now().Add(time.Hour))
	s, clock := clockedCaptureServer(f)
	if got := sessionOf(t, s).State; got != "running" {
		t.Fatalf("initial state=%s", got)
	}
	f.fail.Store(true)
	clock.advance(captureMaxStale)
	code, body := getSession(t, s)
	if code != http.StatusServiceUnavailable || !strings.Contains(body, `"state":"unavailable"`) {
		t.Fatalf("failure=%d %s", code, body)
	}
	f.fail.Store(false)
	clock.advance(captureReconcileInterval)
	if got := sessionOf(t, s).State; got != "running" {
		t.Fatalf("recovered state=%s", got)
	}
}
