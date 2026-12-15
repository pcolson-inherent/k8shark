// Package hub is the central aggregator. Workers stream reconstructed entries
// into it over WebSocket; front-end clients subscribe (also over WebSocket) and
// receive a live, server-side-filtered feed plus periodic stats. A REST API
// exposes recent history for cold loads and for the CLI/MCP.
package hub

import (
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
	"github.com/pablocolson/k8shark/internal/capturescope"
	"github.com/pablocolson/k8shark/internal/config"
	"github.com/pablocolson/k8shark/pkg/api"
)

// Options configures a hub. The zero value is a working local-dev hub.
type Options struct {
	CaptureNamespaces  []string
	CapturePod         string
	CapturePodSelector string
	// UIDir, when non-empty, is a directory whose static files are served at
	// "/" (used for local runs; in-cluster the front is a separate nginx pod).
	UIDir string
	// APIToken, when non-empty, requires `Authorization: Bearer <token>` (or,
	// for browser WebSockets that cannot set headers, a
	// `Sec-WebSocket-Protocol: bearer.<token>` subprotocol or a ?token= query
	// param — prefer the subprotocol: a token in the URL leaks into access
	// logs, browser history and Referer headers) on /api/* and the WebSocket
	// endpoints. Empty keeps the API open (local dev, trusted clusters).
	APIToken string
	// WorkerToken, when non-empty, is required on /ws/worker instead of
	// APIToken — so a leaked read token can't inject forged entries into the
	// dashboard, and a worker credential can't read captured traffic. Empty
	// falls back to APIToken (single-token setups keep working).
	WorkerToken string
	// AdminToken, when non-empty, is required on mutating /api calls (e.g.
	// POST /api/workers/capture, which pauses capture cluster-wide) instead
	// of APIToken; it also grants read access. Empty falls back to APIToken.
	AdminToken string
	// BufferSize overrides the in-memory entry ring size (0 = default).
	BufferSize  int
	BufferBytes int64
	// AllowedOrigins lists extra browser Origins granted API/WebSocket access
	// and CORS headers, on top of the same-origin default (Origin host ==
	// request Host). "*" restores the old allow-any behavior.
	AllowedOrigins []string
	// TLSCert/TLSKey are PEM file paths; when both are set the hub serves
	// HTTPS/wss instead of plain HTTP/ws, so captured traffic (including
	// eBPF-decrypted TLS bodies) and bearer tokens stop crossing the cluster
	// network in clear text. Empty keeps plain HTTP (local dev, or a service
	// mesh already providing mTLS).
	TLSCert string
	TLSKey  string
	// ExportFile / ExportWebhook (EXT-4) opt into the export sink: a copy of
	// every ingested entry is fanned out to a rotating JSONL file and/or a
	// batched webhook, for a SIEM/data-lake/log pipeline. Both empty (default)
	// disable it entirely (see internal/hub/export.go). ExportFileMaxBytes and
	// ExportWebhookInterval override the rotation/flush defaults (0 = default).
	ExportFile            string
	ExportFileMaxBytes    int64
	ExportWebhook         string
	ExportWebhookInterval time.Duration
	// OnDemandCapture enables Kubernetes-backed worker lifecycle sessions.
	// It is opt-in; the zero value retains the continuous DaemonSet behavior.
	OnDemandCapture        bool
	CaptureNamespace       string
	CaptureDaemonSet       string
	CaptureDefaultDuration time.Duration
	CaptureMaxDuration     time.Duration
	// CaptureIdleTimeout stops a running on-demand session once nobody has
	// used the dashboard, REST API or MCP for this long (0 disables), so a
	// forgotten session doesn't keep a privileged pod on every node.
	CaptureIdleTimeout time.Duration
	// Hubble, when Relay is set, streams Cilium policy verdicts from
	// hubble-relay into the entry stream (see hubble.go).
	Hubble    HubbleOptions
	AppSec    AppSecOptions
	Isolation IsolationOptions
	// ChangeTimeline enables GET /api/changes: a namespace-scoped timeline
	// of Kubernetes rollout/pod lifecycle events. Opt-in; needs list on core
	// v1 events (see changes.go for the allow-listed response).
	ChangeTimeline bool
}

// Server is the hub. Construct with New and start with Run.
type Server struct {
	scope         *captureScope
	scopeErr      error
	aggMu         sync.Mutex
	aggInFlight   map[string]chan struct{}
	pcapInFlight  atomic.Int32
	frontSlots    atomic.Int32
	frontBytes    atomic.Int64
	aggCache      map[string]aggCacheEntry
	aggCacheBytes int
	store         *store
	startedAt     time.Time
	log           *slog.Logger
	upgrader      websocket.Upgrader
	apiToken      string
	workerToken   string
	adminToken    string
	captureToken  string
	allowOrigins  []string
	tlsCert       string
	tlsKey        string

	mu           sync.RWMutex
	frontClients map[*frontClient]struct{}
	workerCount  int32
	// frontCount mirrors len(frontClients), maintained at the register and
	// unregister sites so the per-entry broadcast fast path can test "is
	// anyone listening?" without taking mu. See broadcast for why reading it
	// lock-free is safe.
	frontCount atomic.Int32

	// lastViewer is when a viewer (dashboard, REST or MCP client — never a
	// worker, a probe or a metrics scrape) last reached the hub, unix nanos.
	// captureStopped mirrors the last observed on-demand session state; while
	// true the hub idles (no k8s enrichment re-list). See captureLoop.
	lastViewer     atomic.Int64
	captureStopped atomic.Bool
	idleTimeout    time.Duration

	// wmu guards workers (the per-node registry behind /api/workers) and
	// workerConns (live connections' send channels, used to deliver
	// pause/resume commands). Separate from mu so per-entry bookkeeping
	// never contends with the broadcast path.
	wmu         sync.Mutex
	workers     map[string]*workerEntry
	workerConns map[string]chan []byte

	// wmu also protects upgraded workers before hello and gates shutdown.
	workerSockets map[*websocket.Conn]chan struct{}
	workersClosed bool

	coverage observationHistory

	broadcastDropped int64 // entries dropped during live fan-out (atomic)

	// bmu guards pending, the entries accumulated between fan-out flushes.
	// broadcast appends here and arms a one-shot flush timer; flushBroadcast
	// drains it into one MsgEntryBatch frame per client (see broadcast).
	bmu          sync.Mutex
	pending      []pendingEntry
	pendingBytes int
	// flushMu keeps one flush's frames from overtaking the previous one's, and
	// correctMu keeps corrections queued in revision order.
	flushMu   sync.Mutex
	correctMu sync.Mutex

	resolver *resolver // k8s IP -> pod/service name enrichment (no-op off-cluster)

	// httpFinalMu keeps snapshot consumption and history completion together
	// so a duplicate final cannot correct history ahead of the export owner.
	httpFinalMu sync.Mutex
	httpExports pendingHTTPExports
	exporter    *exporter // optional EXT-4 export sink (nil when unconfigured)
	appSec      *appSecMirror
	appSecErr   error
	capture     *captureManager
	// hubble streams Cilium policy verdicts (nil unless --hubble-relay);
	// policies counts them per policy for /api/policies.
	hubble    *hubbleClient
	policies  *policyStats
	isolation *isolation

	changeTimeline bool              // opts.ChangeTimeline gate for /api/changes
	changes        changeEventsCache // per-namespace normalized events cache

	uiDir string // optional: serve a built front from here (local dev)

	statsHistMu sync.RWMutex
	statsHist   []api.StatsPoint // rolling throughput history, capped at statsHistoryCap
}
type aggCacheEntry struct {
	body []byte
	at   time.Time
}

const (
	aggCacheTTL  = time.Second
	maxAggBuilds = 4
)

var errQueryBusy = errors.New("too many concurrent queries; retry shortly")

func aggregateKey(r *http.Request, names ...string) string {
	query, key := r.URL.Query(), make(url.Values, len(names))
	for _, name := range names {
		if value := query.Get(name); value != "" {
			key.Set(name, value)
		}
	}
	return r.URL.Path + "?" + key.Encode()
}

func whileActive(ctx context.Context, pred Predicate) Predicate {
	return func(e *api.Entry) bool { return ctx.Err() == nil && pred(e) }
}

func (s *Server) cachedAgg(ctx context.Context, key string, build func() ([]byte, error)) ([]byte, error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		s.aggMu.Lock()
		if v, ok := s.aggCache[key]; ok && time.Since(v.at) < aggCacheTTL {
			s.aggMu.Unlock()
			return v.body, nil
		}
		if done := s.aggInFlight[key]; done != nil {
			s.aggMu.Unlock()
			select {
			case <-done:
				continue
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		if len(s.aggInFlight) >= maxAggBuilds {
			s.aggMu.Unlock()
			return nil, errQueryBusy
		}
		if s.aggInFlight == nil {
			s.aggInFlight = make(map[string]chan struct{})
		}
		done := make(chan struct{})
		s.aggInFlight[key] = done
		s.aggMu.Unlock()
		defer func() {
			s.aggMu.Lock()
			delete(s.aggInFlight, key)
			close(done)
			s.aggMu.Unlock()
		}()
		break
	}
	b, err := build()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil || len(b) > 4<<20 {
		return b, err
	}
	s.aggMu.Lock()
	defer s.aggMu.Unlock()
	if s.aggCache == nil {
		s.aggCache = map[string]aggCacheEntry{}
	}
	if old, ok := s.aggCache[key]; ok {
		s.aggCacheBytes -= len(old.body)
		delete(s.aggCache, key)
	}
	for (len(s.aggCache) >= 32 || s.aggCacheBytes+len(b) > 4<<20) && len(s.aggCache) > 0 {
		for k := range s.aggCache {
			s.aggCacheBytes -= len(s.aggCache[k].body)
			delete(s.aggCache, k)
			break
		}
	}
	s.aggCache[key] = aggCacheEntry{b, time.Now()}
	s.aggCacheBytes += len(b)
	return b, nil
}
func writeCachedJSON(w http.ResponseWriter, b []byte) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(b)
}

func writeAggregateError(w http.ResponseWriter, r *http.Request, operation string, err error) {
	if r.Context().Err() != nil {
		return
	}
	if errors.Is(err, errQueryBusy) {
		w.Header().Set("Retry-After", "1")
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	http.Error(w, "encode "+operation+": "+err.Error(), http.StatusInternalServerError)
}

// statsHistoryCap bounds the rolling stats history: at the statsLoop's 2s
// sample interval this covers 10 minutes, enough for a "requests/sec" trend
// sparkline without unbounded growth.
const statsHistoryCap = 300

// workerGCTTL bounds how long a disconnected worker's row survives in the
// registry after it was last seen. Without this, an autoscaling or spot-node
// cluster that churns through node names accumulates stale rows (and their
// per-node Prometheus series) in /api/workers forever. A currently-connected
// worker is never pruned regardless of LastSeen; the window is kept
// generous enough that "the worker was here, went away N minutes ago" stays
// answerable during an incident.
const workerGCTTL = time.Hour

// workerReadLimit bounds the per-message allocation on a worker connection.
// It is deliberately larger than the front-end limit: a worker coalesces
// whatever is already queued into one MsgEntryBatch frame (see
// sinkBatchMaxBytes in internal/worker/sink.go, currently 512 KiB), and a frame
// over this limit doesn't get truncated — gorilla fails the read and the
// connection dies, so an undersized limit here reads as a worker that
// reconnects forever under load. The margin over the worker's own budget covers
// a single pathological entry, which the worker always includes rather than
// dropping captured traffic to stay under budget.
const workerReadLimit = 4 << 20

// New builds a hub.
func New(log *slog.Logger, opts Options) *Server {
	if opts.BufferBytes < 0 {
		opts.BufferBytes = 0
	}
	size := opts.BufferSize
	if size <= 0 {
		size = config.EntryBufferSize
	}
	s := &Server{
		store:         newStore(size, opts.BufferBytes),
		startedAt:     time.Now().UTC(),
		log:           log,
		apiToken:      opts.APIToken,
		workerToken:   opts.WorkerToken,
		adminToken:    opts.AdminToken,
		allowOrigins:  opts.AllowedOrigins,
		tlsCert:       opts.TLSCert,
		tlsKey:        opts.TLSKey,
		frontClients:  map[*frontClient]struct{}{},
		workers:       map[string]*workerEntry{},
		workerConns:   map[string]chan []byte{},
		workerSockets: make(map[*websocket.Conn]chan struct{}),
		resolver:      newResolver(log),
		uiDir:         opts.UIDir,
		// EnableCompression is deliberately left off. permessage-deflate was
		// evaluated and rejected on measurement, not on principle — recorded
		// here so it doesn't get re-litigated every time someone notices the
		// entries are JSON:
		//
		//   realistic HTTP entry, post RawView.Data:  5747 B
		//   deflated (level -1, writer reused):        749 B  (7.67x)
		//   marginal CPU, writer reused via Reset:    30.6 us/entry
		//
		// 30.6 us/entry is 6.1% of a core per subscribed client at 2000
		// entries/s — and it burns on the fan-out goroutine, i.e. exactly the
		// one being unblocked. Two viewers exceed the hub's whole 100m CPU
		// request (helm/k8shark/values.yaml). The ratio also fell from the
		// ~12x measured before RawView.Data, because the pre-rendered hexdump
		// text that used to dominate every entry was the highly compressible
		// part; shrinking the payload took most of compression's prize with it.
		// Meanwhile the genuinely large responses are the REST ones, and nginx
		// now gzips those (build/nginx.conf.template) off the hot path.
		//
		// Enabling it would also invalidate the shared-batch-bytes optimisation
		// in flushBroadcast, since gorilla mutates the payload when compressing.
		upgrader: websocket.Upgrader{
			ReadBufferSize:  4096,
			WriteBufferSize: 4096,
		},
	}
	if token := cmp.Or(opts.AdminToken, opts.APIToken); token != "" {
		// Keep in sync with the scoped credential rendered by the Helm chart.
		s.captureToken = fmt.Sprintf("%x", sha256.Sum256([]byte("k8shark-dashboard-capture:v1:"+token)))
	}
	s.exporter = newExporter(log, ExportOptions{
		File:            opts.ExportFile,
		FileMaxBytes:    opts.ExportFileMaxBytes,
		Webhook:         opts.ExportWebhook,
		WebhookInterval: opts.ExportWebhookInterval,
	})
	s.appSec, s.appSecErr = newAppSecMirror(log, opts.AppSec, s.applyAppSecVerdict)
	if opts.OnDemandCapture {
		s.capture = newCaptureManager(opts.CaptureNamespace, opts.CaptureDaemonSet, opts.CaptureDefaultDuration, opts.CaptureMaxDuration)
		s.capture.logf = func(format string, args ...any) { log.Warn(fmt.Sprintf(format, args...)) }
		s.idleTimeout = opts.CaptureIdleTimeout
		s.capture.idleTimeout = opts.CaptureIdleTimeout
		// Until the first reconcile says otherwise, assume capture is stopped:
		// the fresh-install default, and the cheap side to err on.
		s.captureStopped.Store(true)
		s.resolver.active = func() bool { return !s.captureStopped.Load() }
	}
	s.lastViewer.Store(time.Now().UnixNano())
	s.resolver.onResolved = s.applyLateEnrichment
	s.resolver.retained = func(id string, seq int64) bool { return s.store.lookup(id, seq) != nil }
	s.policies = newPolicyStats(s.resolver)
	s.isolation = newIsolation(s.resolver, opts.Isolation)
	s.changeTimeline = opts.ChangeTimeline
	if opts.Hubble.Relay != "" {
		s.coverage.hubbleConfigured = true
		h, err := newHubbleClient(log, opts.Hubble)
		if err != nil {
			log.Error("hubble integration disabled", "err", err)
		} else {
			if !opts.Hubble.AlwaysOn {
				h.active = s.viewerActive
			}
			h.onEntry = func(e *api.Entry) {
				s.policies.observe(e.Policy, e.Timestamp)
				s.ingest(e)
			}
			s.hubble = h
		}
	}
	s.coverage.sampleHubble(time.Now(), s.hubble.status())
	// Same-origin by default (plus the --allow-origin list): during a
	// port-forward without a token — the default — an allow-any policy would
	// let any web page open in the operator's browser open the WS and exfiltrate
	// the cluster's captured traffic. Non-browser clients send no Origin and
	// are unaffected; in-cluster the nginx front and the vite dev proxy both
	// preserve a matching Host, so same-origin holds there too.
	s.upgrader.CheckOrigin = s.originAllowed
	s.initCaptureScope(opts)
	return s
}

// handler builds the fully-wrapped HTTP handler (route mux + auth + CORS) the
// hub serves. Split out of Run so tests can mount the real route tree — WS
// endpoints included — on an httptest.Server without binding a port.
func (s *Server) handler() http.Handler {
	return s.handlerWithContext(context.Background())
}

func (s *Server) handlerWithContext(ctx context.Context) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/ws/worker", s.handleWorker)
	mux.HandleFunc("GET "+capturescope.Path, s.handleCaptureScope)
	mux.HandleFunc("/ws", s.handleFront)
	mux.HandleFunc("/api/entries", s.handleEntries)
	mux.HandleFunc("/api/entry/", s.handleEntry)
	mux.HandleFunc("GET /api/entry/{id}/comparison", s.handleEntryComparison)
	mux.HandleFunc("GET /api/entry/{id}/explanation", s.handleEntryExplanation)
	mux.HandleFunc("/api/stats", s.handleStats)
	mux.HandleFunc("/api/stats/history", s.handleStatsHistory)
	mux.HandleFunc("/api/summary", s.handleSummary)
	mux.HandleFunc("/api/error-clusters", s.handleErrorClusters)
	mux.HandleFunc("/api/traffic/diff", s.handleTrafficDiff)
	mux.HandleFunc("/api/timeline", s.handleTimeline)
	mux.HandleFunc("/api/graph", s.handleGraph)
	mux.HandleFunc("/api/pcap", s.handlePcap)
	mux.HandleFunc("/api/workers", s.handleWorkers)
	mux.HandleFunc("GET "+coveragePath, s.handleCoverage)
	mux.HandleFunc("/api/workers/capture", s.handleWorkerCapture)
	mux.HandleFunc("/api/capture/session", s.handleCaptureSession)
	mux.HandleFunc("/api/capture/session/start", s.handleCaptureStart)
	mux.HandleFunc("/api/capture/session/stop", s.handleCaptureStop)
	mux.HandleFunc("/api/policies", func(w http.ResponseWriter, r *http.Request) {
		s.handlePolicies(ctx, w, r)
	})
	mux.HandleFunc("GET /api/policy-verdicts", s.handlePolicyVerdicts)
	mux.HandleFunc("GET /api/explain-connection", s.handleExplainConnection)
	mux.HandleFunc("/api/appsec", s.handleAppSec)
	mux.HandleFunc("GET /api/changes", s.handleChangeTimeline)
	mux.HandleFunc("GET /api/namespaces/flows", s.handleNamespaceFlows)
	mux.HandleFunc("/api/fields", s.handleFields)
	mux.HandleFunc("/api/fields/", s.handleFieldValues)
	mux.HandleFunc("/metrics", s.handleMetrics)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	if s.uiDir != "" {
		mux.Handle("/", http.FileServer(http.Dir(s.uiDir)))
	}
	return s.withCORS(s.withAuth(s.trackViewers(mux)))
}

// viewerWindow is how recently a viewer must have reached the hub for
// viewer-gated work (the Hubble stream) to keep running. The dashboard polls
// every few seconds while open, so this only has to cover a short gap.
const viewerWindow = 2 * time.Minute

// viewerActive reports whether someone is watching: an open dashboard
// WebSocket, or API/MCP activity within viewerWindow.
func (s *Server) viewerActive() bool {
	return s.frontCount.Load() > 0 || time.Since(time.Unix(0, s.lastViewer.Load())) < viewerWindow
}

// trackViewers records viewer activity for the idle auto-stop: the dashboard
// (which polls /api/capture/session every few seconds while open), REST and MCP
// clients all go through /api or the front /ws. Workers (/ws/worker),
// probes, metrics scrapes and coverage reads don't count as someone watching.
func (s *Server) trackViewers(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if p := r.URL.Path; p != coveragePath && (strings.HasPrefix(p, "/api/") || p == "/ws") {
			s.lastViewer.Store(time.Now().UnixNano())
		}
		h.ServeHTTP(w, r)
	})
}

// Run serves until ctx is cancelled (e.g. SIGINT/SIGTERM), then drains
// in-flight requests via a bounded graceful shutdown.
func (s *Server) Run(ctx context.Context, addr string) error {
	return s.run(ctx, addr, func(srv *http.Server) error {
		if s.tlsCert != "" && s.tlsKey != "" {
			return srv.ListenAndServeTLS(s.tlsCert, s.tlsKey)
		}
		return srv.ListenAndServe()
	})
}

func (s *Server) run(ctx context.Context, addr string, serve func(*http.Server) error) error {
	ctx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()
	if s.exporter != nil {
		if err := validateExportWebhook(s.exporter.webhookURL); err != nil {
			return err
		}
	}
	if slices.ContainsFunc(s.allowOrigins, func(origin string) bool { return strings.TrimSpace(origin) == "*" }) {
		return errors.New("wildcard browser origins are not supported; list the trusted origins explicitly")
	}
	if s.scopeErr != nil {
		return s.scopeErr
	}
	if s.scope != nil {
		if !s.resolver.enabled() {
			return fmt.Errorf("targeted capture requires in-cluster Kubernetes pod inventory")
		}
		go s.refreshCaptureScope(ctx)
	}
	if s.appSecErr != nil {
		return s.appSecErr
	}
	if s.appSec != nil {
		mirrorCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		go s.appSec.run(mirrorCtx)
	}
	if s.isolation != nil && s.isolation.cfg.Demo && !s.isolation.demo {
		return fmt.Errorf("--isolation-demo is only supported outside Kubernetes")
	}
	go s.statsLoop(ctx)
	go s.coverageLoop(ctx)
	go s.resolver.run(ctx)
	if s.isolation != nil {
		go s.isolation.run(ctx)
	}
	if s.capture != nil {
		go s.captureLoop(ctx)
	}
	exportCtx, cancelExport := context.WithCancel(context.Background())
	defer cancelExport()
	if s.exporter != nil {
		go s.exporter.run(exportCtx)
	}
	if s.hubble != nil {
		go s.hubble.run(ctx)
	}

	useTLS := s.tlsCert != "" && s.tlsKey != ""
	s.log.Info("hub listening", "addr", addr, "ui", s.uiDir != "", "auth", s.apiToken != "", "tls", useTLS, "export", s.exporter != nil)
	s.warnIfUnauthenticated()
	srv := &http.Server{
		Addr:              addr,
		Handler:           s.handlerWithContext(ctx),
		ReadHeaderTimeout: 10 * time.Second,
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}

	errCh := make(chan error, 1)
	go func() {
		err := serve(srv)
		if err != nil && err != http.ErrServerClosed {
			errCh <- err
			return
		}
		errCh <- nil
	}()

	var serveErr error
	select {
	case serveErr = <-errCh:
	case <-ctx.Done():
	}
	cancelRun()
	s.log.Info("hub shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), exportShutdownTimeout)
	defer cancel()
	httpDone := make(chan error, 1)
	go func() { httpDone <- srv.Shutdown(shutdownCtx) }()

	s.stopWorkers(shutdownCtx)
	s.stopExporter(shutdownCtx, cancelExport)
	return errors.Join(serveErr, <-httpDone)
}

// stopWorkers closes every upgraded socket, including connections awaiting
// hello. Closing the socket interrupts both the reader and the command writer.
func (s *Server) stopWorkers(ctx context.Context) {
	s.wmu.Lock()
	s.workersClosed = true
	sockets := maps.Clone(s.workerSockets)
	s.wmu.Unlock()

	for conn := range sockets {
		_ = conn.Close()
	}
	for _, done := range sockets {
		select {
		case <-done:
		case <-ctx.Done():
			s.log.Warn("worker cleanup did not finish before shutdown deadline")
			return
		}
	}
}

// Seal after worker cleanup so entries from already accepted frames can drain.
func (s *Server) stopExporter(ctx context.Context, cancelIO context.CancelFunc) {
	if s.exporter == nil {
		return
	}
	s.exporter.seal()
	select {
	case <-s.exporter.done:
	case <-ctx.Done():
		cancelIO()
		s.exporter.abort()
		s.log.Warn("export drain did not finish before shutdown deadline")
	}
}

// --- worker channel --------------------------------------------------------

// workerInfo is one row of the /api/workers registry: a worker's lifecycle
// plus its self-reported counters, kept after disconnect so "worker was here,
// went away 2 min ago" is answerable during an incident.
type workerInfo struct {
	Node           string    `json:"node"`
	Version        string    `json:"version,omitempty"`
	Connected      bool      `json:"connected"`
	ConnectedAt    time.Time `json:"connectedAt"`
	LastSeen       time.Time `json:"lastSeen"`
	Entries        int64     `json:"entries"`       // entries the hub received from this worker
	Dropped        uint64    `json:"dropped"`       // worker-reported sink-buffer drops
	CaptureLive    bool      `json:"captureLive"`   // AF_PACKET source active on the worker
	CaptureTLS     bool      `json:"captureTls"`    // eBPF TLS capture active on the worker
	CapturePaused  bool      `json:"capturePaused"` // hub told this worker to stop turning capture into entries
	RingPackets    uint64    `json:"ringPackets"`   // AF_PACKET kernel ring: cumulative packets delivered
	RingDrops      uint64    `json:"ringDrops"`     // AF_PACKET kernel ring: cumulative packets dropped before userspace saw them
	FlowsEvicted   uint64    `json:"flowsEvicted"`  // generic L4 flows dropped by the worker's maxFlows cap
	TLSLagDrops    uint64    `json:"tlsLagDrops"`   // eBPF TLS streams truncated after a backpressure drop
	TCPLossEvents  uint64    `json:"tcpLossEvents"` // AF_PACKET TCP directions truncated after a lost segment (FIFO desync guard)
	TLSBudgetDrops uint64    `json:"tlsBudgetDrops,omitempty"`

	// Byte budgets, see api.WorkerStats.
	PendingBytesHighWater uint64 `json:"pendingBytesHighWater,omitempty"`
	PendingBudgetDrops    uint64 `json:"pendingBudgetDrops,omitempty"`
	QueueBytesHighWater   uint64 `json:"queueBytesHighWater,omitempty"`
	QueueBudgetDrops      uint64 `json:"queueBudgetDrops,omitempty"`
}

// workerEntry is the registry's internal row. The cold fields live in info,
// guarded by wmu; the two counters the ingest path touches for *every* entry
// are atomics next to it, so that path never takes a mutex. A plain
// sync.Mutex is fine at today's worker counts, but it is the wrong shape for a
// lock every worker pod's read goroutine hits per entry — at 50+ nodes the
// contention grows with the fleet even though the work is per-node bookkeeping
// that never needs to be serialised across nodes.
type workerEntry struct {
	info workerInfo // guarded by Server.wmu

	entries  atomic.Int64 // entries ingested from this worker
	lastSeen atomic.Int64 // unix nanos of the last ingested entry; 0 = none yet
}

// snapshot folds the atomics back into a plain workerInfo for JSON/metrics.
// info.Entries is *added* to rather than replaced: the ingest path only ever
// touches the atomic, so info.Entries is normally 0, but workerUpdate exposes
// the field and tests seed it directly — summing keeps both visible instead of
// silently discarding one.
func (we *workerEntry) snapshot() workerInfo {
	info := we.info
	info.Entries += we.entries.Load()
	info.LastSeen = we.lastSeenTime()
	return info
}

// lastSeenTime is the later of the wmu-guarded LastSeen (hello, worker stats,
// tests) and the ingest path's atomic one.
func (we *workerEntry) lastSeenTime() time.Time {
	if ns := we.lastSeen.Load(); ns != 0 {
		if t := time.Unix(0, ns); t.After(we.info.LastSeen) {
			return t
		}
	}
	return we.info.LastSeen
}

// ingest runs one entry through the full worker-side path: k8s enrichment,
// then the store (which assigns Seq and caches the marshaled JSON), then
// fan-out and export off that same cached JSON so neither re-marshals.
// Shared by the MsgEntry and MsgEntryBatch branches so a batched entry can
// never take a different path from an unbatched one.
func (s *Server) ingest(e *api.Entry) {
	s.ingestScoped(e, "")
}

func (s *Server) ingestScoped(e *api.Entry, generation string) {
	e.AppSec, e.Rev, e.HTTPStreamRevision = nil, 0, false // only the hub sets verdicts and revisions
	e.Compact = false
	e.HubCaptureGeneration = generation
	s.resolver.enrichEndpoints(e)
	s.isolation.annotate(e)
	raw := s.store.add(e)
	if s.exporter != nil && e.HTTPResponseOpen() {
		s.httpExports.add(e, raw)
	}
	s.broadcast(e, raw)
	// Tracked only after the original is queued, so no correction can precede it.
	if s.resolver.enabled() {
		s.resolver.trackPending(e)
	}
	if !e.HTTPResponseOpen() {
		s.exporter.export(raw) // nil-safe; no-op when export unconfigured
		s.appSec.enqueue(e)
	}
}

func (s *Server) completeHTTPStream(final *api.Entry) {
	if final == nil || final.Protocol != api.ProtocolHTTP || final.Response.HTTP == nil {
		return
	}
	switch final.Response.HTTP.BodyState {
	case api.HTTPBodyComplete, api.HTTPBodyTruncatedPreview, api.HTTPBodyIncomplete:
	default:
		return
	}
	s.httpFinalMu.Lock()
	defer s.httpFinalMu.Unlock()
	if !s.scope.accepts(final.HubCaptureGeneration) {
		return
	}
	key := httpExportIdentity(final)
	pending := s.httpExports.take(key)
	apply := func(e *api.Entry) {
		e.Response, e.ElapsedMs = final.Response, final.ElapsedMs
		e.HTTPStreamRevision = true
	}

	old := s.store.get(final.ID)
	if old != nil && (pending.seq == 0 || old.Seq == pending.seq) {
		updated, raw, err := s.correct(final.ID, old.Seq, func(e *api.Entry) bool {
			if !e.HTTPResponseOpen() || httpExportIdentity(e) != key {
				return false
			}
			apply(e)
			return true
		})
		if err != nil {
			s.log.Error("cache HTTP stream completion", "err", err)
		}
		if updated != nil {
			s.store.facets.observeHTTPBodyState(updated.Response.HTTP.BodyState)
			if pending.raw != nil {
				s.exporter.export(raw)
			}
			s.appSec.enqueue(updated)
			return
		}
	}
	if pending.raw == nil {
		return
	}

	// When history cannot be corrected, complete the original capture
	// snapshot without inserting it into history.
	var captured api.Entry
	err := json.Unmarshal(pending.raw, &captured)
	if err == nil {
		apply(&captured)
		captured.Rev++
		var raw []byte
		raw, err = json.Marshal(&captured)
		if err == nil {
			s.exporter.export(raw)
		}
	}
	if err != nil {
		s.httpExports.dropped.Add(1)
		s.log.Error("encode HTTP stream export", "err", err)
	}
}

// correct applies a late field-specific correction to the buffered entry
// (id, seq) and republishes it. It returns nil when there was nothing to do:
// no change, or the entry already left the ring.
func (s *Server) correct(id string, seq int64, apply func(*api.Entry) bool) (*api.Entry, []byte, error) {
	s.correctMu.Lock()
	defer s.correctMu.Unlock()
	prev, updated, raw, liveRaw, retained, err := s.store.updatePublished(id, seq, apply)
	if updated != nil {
		s.queueBroadcast(pendingEntry{entry: updated, raw: liveRaw, prev: prev, removed: !retained})
	}
	return updated, raw, err
}

// applyLateEnrichment names the endpoints of a buffered entry whose IP the
// resolver learned after ingest, and re-derives its namespace crossings.
func (s *Server) applyLateEnrichment(id string, seq int64) {
	var uncounted []api.NamespaceCrossing
	updated, _, err := s.correct(id, seq, func(e *api.Entry) bool {
		src, dst := e.Source, e.Destination
		s.resolver.enrichEndpoints(e)
		if e.Source == src && e.Destination == dst {
			return false
		}
		uncounted = s.isolation.reannotate(e)
		return true
	})
	if err != nil {
		s.log.Error("cache late k8s enrichment", "err", err)
	}
	if updated != nil {
		s.isolation.observe(uncounted)
	}
}

// recordWorkerEntries credits n entries to a worker's registry row. Lock-free:
// this is per-connection state that nothing needs serialised across workers.
// A nil row is a pre-hello connection, which isn't tracked at all.
func recordWorkerEntries(row *workerEntry, n int) {
	if row == nil || n == 0 {
		return
	}
	row.entries.Add(int64(n))
	row.lastSeen.Store(time.Now().UnixNano())
}

func (s *Server) handleWorker(w http.ResponseWriter, r *http.Request) {
	if s.scope != nil && r.Header.Get(capturescope.WorkerHeader) != "true" {
		http.Error(w, "targeted worker required", http.StatusForbidden)
		return
	}
	conn, err := s.upgrader.Upgrade(w, r, wsUpgradeHeader(r))
	if err != nil {
		s.log.Warn("worker upgrade failed", "err", err)
		return
	}
	socketDone := make(chan struct{})
	s.wmu.Lock()
	if s.workersClosed {
		s.wmu.Unlock()
		_ = conn.Close()
		return
	}
	s.workerSockets[conn] = socketDone
	atomic.AddInt32(&s.workerCount, 1)
	s.wmu.Unlock()
	conn.SetReadLimit(workerReadLimit)

	// send carries commands (pause/resume) down to this worker.
	send := make(chan []byte, 8)
	done := make(chan struct{})
	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		s.workerWriter(conn, send, done)
	}()

	node := ""
	// row is this connection's registry row, resolved once at hello so the
	// per-entry bookkeeping below is two atomic stores rather than a map
	// lookup under a global mutex. nil until hello arrives.
	var row *workerEntry
	defer func() {
		close(done)
		_ = conn.Close()
		<-writerDone
		s.wmu.Lock()
		// A reconnect may already own the channel and registry status.
		if row != nil && s.workerConns[node] == send {
			delete(s.workerConns, node)
			row.info.Connected = false
			s.coverage.workerConnection(node, time.Now(), coverageDisconnected)
		}
		atomic.AddInt32(&s.workerCount, -1)
		delete(s.workerSockets, conn)
		close(socketDone)
		s.wmu.Unlock()
	}()
	for {
		_, data, err := conn.ReadMessage()
		if err != nil {
			s.log.Debug("worker disconnected", "node", node, "err", err)
			return
		}
		if r.Context().Err() != nil {
			return
		}
		var env api.Envelope
		if err := json.Unmarshal(data, &env); err != nil {
			continue
		}
		if row == nil && (env.Type != api.MsgHello || env.Hello == nil || !validWorkerNode(env.Hello.Node)) ||
			row != nil && env.Type == api.MsgHello {
			_ = conn.WriteControl(websocket.CloseMessage,
				websocket.FormatCloseMessage(websocket.ClosePolicyViolation, "expected exactly one valid worker hello first"),
				time.Now().Add(time.Second))
			return
		}
		switch env.Type {
		case api.MsgHello:
			node = env.Hello.Node
			version := env.Hello.Version
			s.log.Info("worker connected", "node", node, "version", version)
			s.wmu.Lock()
			now := time.Now()
			row = s.workerRowLocked(node)
			row.info.Version = version
			row.info.Connected = true
			row.info.CaptureLive = false // wait for this connection's first report
			row.info.CaptureTLS = false
			row.info.CapturePaused = false
			row.info.ConnectedAt = now
			row.info.LastSeen = now
			s.workerConns[node] = send
			s.coverage.workerConnection(node, now, coverageNoTelemetry)
			s.wmu.Unlock()
		case api.MsgEntry:
			if env.Entry != nil && s.scope.accepts(env.CaptureGeneration) {
				env.Entry.Node = node
				s.ingestScoped(env.Entry, s.ingestGeneration(env.CaptureGeneration))
				recordWorkerEntries(row, 1)
			}
		case api.MsgEntryBatch:
			if !s.scope.accepts(env.CaptureGeneration) {
				continue
			}
			// A batch is semantically identical to its entries arriving as
			// individual MsgEntry frames, oldest first — the worker only
			// coalesces what was already queued (see sink.assembleBatch). The
			// per-connection bookkeeping is hoisted out of the loop: it is the
			// whole batch's worth of work reported once, not per entry.
			generation := s.ingestGeneration(env.CaptureGeneration)
			n := 0
			for _, e := range env.Entries {
				if e == nil {
					continue
				}
				e.Node = node
				s.ingestScoped(e, generation)
				n++
			}
			recordWorkerEntries(row, n)
			for _, e := range env.HTTPUpdates {
				if e != nil {
					e.Node = node
					e.HubCaptureGeneration = generation
					s.completeHTTPStream(e)
				}
			}
		case api.MsgWorkerStats:
			if ws := env.WorkerStats; ws != nil {
				s.wmu.Lock()
				if s.workerConns[node] == send {
					wi := &row.info
					wi.Dropped = ws.Dropped
					wi.CaptureLive = ws.CaptureLive
					wi.CaptureTLS = ws.CaptureTLS
					wi.CapturePaused = ws.CapturePaused
					wi.RingPackets = ws.RingPackets
					wi.RingDrops = ws.RingDrops
					wi.FlowsEvicted = ws.FlowsEvicted
					wi.TLSLagDrops = ws.TLSLagDrops
					wi.TLSBudgetDrops = ws.TLSBudgetDrops
					wi.TCPLossEvents = ws.TCPLossEvents
					wi.PendingBytesHighWater = ws.PendingBytesHighWater
					wi.PendingBudgetDrops = ws.PendingBudgetDrops
					wi.QueueBytesHighWater = ws.QueueBytesHighWater
					wi.QueueBudgetDrops = ws.QueueBudgetDrops
					wi.LastSeen = time.Now()
					s.coverage.workerHeartbeat(node, wi.LastSeen, ws)
				}
				s.wmu.Unlock()
			}
		}
	}
}

func validWorkerNode(node string) bool {
	if node == "" || node == "unknown" || len(node) > 253 {
		return false
	}
	for _, c := range node {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// Only done is closed: dispatch can never send on a closed command channel.
func (s *Server) workerWriter(conn *websocket.Conn, send <-chan []byte, done <-chan struct{}) {
	for {
		select {
		case <-done:
			return
		case b := <-send:
			_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
			if err := conn.WriteMessage(websocket.TextMessage, b); err != nil {
				_ = conn.Close()
				return
			}
		}
	}
}

// sendWorkerCommand delivers cmd to node's connection, or to every currently
// connected worker when node is "". Returns how many it reached — 0 for an
// unknown/disconnected node is a normal, silent no-op (the front end's
// toggle reflects registry state, not a per-call delivery guarantee).
func (s *Server) sendWorkerCommand(node string, cmd api.WorkerCommand) int {
	b, err := json.Marshal(api.Envelope{Type: api.MsgWorkerCommand, WorkerCommand: &cmd})
	if err != nil {
		return 0
	}
	s.wmu.Lock()
	defer s.wmu.Unlock()
	sent := 0
	deliver := func(ch chan []byte) {
		select {
		case ch <- b:
			sent++
		default:
			// Worker's inbound command buffer is full (very small, 8 slots) —
			// drop rather than block the caller; the next state fetch will
			// still reflect whatever the worker was last told.
		}
	}
	if node == "" {
		for _, ch := range s.workerConns {
			deliver(ch)
		}
		return sent
	}
	if ch, ok := s.workerConns[node]; ok {
		deliver(ch)
	}
	return sent
}

// handleWorkerCapture pauses or resumes capture on one worker (node) or all
// of them (node omitted/empty). Pausing doesn't stop AF_PACKET/eBPF at the
// source or drop the hub connection — the worker just stops turning what it
// reads into entries — so resuming is instant.
func (s *Server) handleWorkerCapture(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Node   string `json:"node"`
		Paused *bool  `json:"paused"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		http.Error(w, "invalid JSON body", http.StatusBadRequest)
		return
	}
	if req.Paused == nil {
		http.Error(w, "paused must be a boolean", http.StatusBadRequest)
		return
	}
	sent := s.sendWorkerCommand(req.Node, api.WorkerCommand{Paused: *req.Paused})
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]int{"sent": sent})
}

func (s *Server) captureUnavailable(w http.ResponseWriter) bool {
	if s.capture != nil {
		return false
	}
	http.Error(w, "on-demand capture is not enabled", http.StatusNotFound)
	return true
}

func (s *Server) handleCaptureSession(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.captureUnavailable(w) {
		return
	}
	session, err := s.capture.session(r.Context())
	if err != nil {
		// Keep a structured state even when the ServiceAccount/API is broken so
		// the UI can explain why its session controls cannot act.
		writeJSONStatus(w, CaptureSession{Target: s.scope.preview(), Enabled: true, State: "unavailable", Error: err.Error(), DefaultDuration: s.capture.defaultDuration.String(), MaxDuration: s.capture.maxDuration.String()}, http.StatusServiceUnavailable)
		return
	}
	session.Target = s.scope.preview()
	writeJSON(w, session)
}

func (s *Server) handleCaptureStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.captureUnavailable(w) {
		return
	}
	var req struct {
		Duration *string `json:"duration"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil && err != io.EOF {
		http.Error(w, "invalid JSON body", http.StatusBadRequest)
		return
	}
	duration := s.capture.defaultDuration
	var err error
	if req.Duration != nil {
		duration, err = time.ParseDuration(*req.Duration)
	}
	if err != nil {
		http.Error(w, "invalid duration", http.StatusBadRequest)
		return
	}
	session, err := s.capture.start(r.Context(), duration)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if s.captureStopped.Swap(false) {
		s.resolver.kick() // enrich the first entries without waiting for a tick
	}
	writeJSON(w, session)
}

func (s *Server) handleCaptureStop(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.captureUnavailable(w) {
		return
	}
	session, err := s.capture.stop(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	writeJSON(w, session)
}

func (s *Server) captureLoop(ctx context.Context) {
	s.captureTick(ctx, time.Now())
	t := time.NewTicker(captureReconcileInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			s.captureTick(ctx, now)
		}
	}
}

// captureTick reconciles the session, records whether capture is stopped (the
// hub idles its k8s enrichment while it is), and ends a session nobody is
// watching once idleTimeout has passed with no viewer activity.
func (s *Server) captureTick(ctx context.Context, now time.Time) {
	sess, ok := s.capture.reconcile(ctx)
	if !ok {
		return
	}
	stopped := sess.State == "stopped"
	if s.captureStopped.Swap(stopped) && !stopped {
		s.resolver.kick() // capture just resumed: re-list now, not in up to 20s
	}
	if stopped || sess.State == "stopping" || s.idleTimeout <= 0 || s.frontCount.Load() > 0 {
		return
	}
	idle := now.Sub(time.Unix(0, s.lastViewer.Load()))
	if idle < s.idleTimeout {
		return
	}
	s.log.Info("stopping capture session: no viewer", "idle", idle.Round(time.Second), "idleTimeout", s.idleTimeout)
	if _, err := s.capture.stop(ctx); err != nil {
		s.log.Warn("idle capture stop failed", "err", err)
	}
}

// workerUpdate applies fn to node's registry row, creating it on first sight.
// A pre-hello connection ("unknown" node) is not tracked. This is the cold
// path for periodic worker stats — the per-entry counters go
// through workerEntry's atomics instead, see handleWorker.
func (s *Server) workerUpdate(node string, fn func(*workerInfo)) {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if we := s.workerRowLocked(node); we != nil {
		fn(&we.info)
	}
}

// workerRowLocked returns or creates node's registry row under wmu. A
// pre-hello ("unknown") or empty node is not tracked.
func (s *Server) workerRowLocked(node string) *workerEntry {
	if node == "" || node == "unknown" {
		return nil
	}
	we := s.workers[node]
	if we == nil {
		we = &workerEntry{info: workerInfo{Node: node}}
		s.workers[node] = we
	}
	return we
}

// gcWorkers removes registry rows for workers disconnected for more than
// workerGCTTL. Called periodically from statsLoop, which already runs a 2s
// ticker on the hub's lifetime.
func (s *Server) gcWorkers() {
	cutoff := time.Now().Add(-workerGCTTL)
	s.wmu.Lock()
	for node, we := range s.workers {
		if !we.info.Connected && we.lastSeenTime().Before(cutoff) {
			delete(s.workers, node)
		}
	}
	s.wmu.Unlock()
}

// registeredWorkerCount counts the current command recipients, one per node.
func (s *Server) registeredWorkerCount() int {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	return len(s.workerConns)
}

// workerSnapshot copies the registry, sorted by node name.
func (s *Server) workerSnapshot() []workerInfo {
	s.wmu.Lock()
	out := make([]workerInfo, 0, len(s.workers))
	for _, we := range s.workers {
		out = append(out, we.snapshot())
	}
	s.wmu.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].Node < out[j].Node })
	return out
}

// --- front channel ---------------------------------------------------------

type frontClient struct {
	conn *websocket.Conn
	send chan []byte
	mu   sync.RWMutex
	pred Predicate
	// filterKey identifies pred for the purpose of sharing one assembled
	// batch frame between clients (see flushBroadcast). Closures cannot be
	// compared, so the key is derived from the filter source.
	//
	// The empty string is reserved for "unknown" — a frontClient built without
	// going through handleFront/frontReader, i.e. a test — and is never
	// shared: such a client always gets a group of its own, so an unset key
	// can't silently pool clients whose predicates differ. Guarded by mu
	// alongside pred.
	filterKey string
	// compact selects rows instead of full entries (?view=compact); fixed for
	// the life of the connection.
	compact bool
	// queuedBytes is the total size of the frames sitting in send, kept so the
	// queue can be bounded by bytes and not just by slot count (see trySend).
	queuedBytes atomic.Int64
	sharedBytes *atomic.Int64
}

// filterKeySource builds a frontClient.filterKey for a successfully compiled
// filter. The prefix keeps it out of the reserved "" (unknown) and
// filterKeyReject values.
func filterKeySource(filter string) string { return "f:" + filter }

// filterKeyReject is the key of the match-nothing predicate installed when a
// client's ?filter= fails to compile. No filter source can produce it, so
// those clients pool only with each other.
const filterKeyReject = "!reject"

// compileFrontFilter lets an empty filter use the store's bounded replay path.
func compileFrontFilter(source string) (Predicate, error) {
	if strings.TrimSpace(source) == "" {
		return nil, nil
	}
	return CompileFilter(source)
}

func (s *Server) handleFront(w http.ResponseWriter, r *http.Request) {
	const maxFrontClients = 64
	if s.frontSlots.Add(1) > maxFrontClients {
		s.frontSlots.Add(-1)
		w.Header().Set("Retry-After", "1")
		http.Error(w, "too many live viewers", http.StatusServiceUnavailable)
		return
	}
	defer s.frontSlots.Add(-1)
	conn, err := s.upgrader.Upgrade(w, r, wsUpgradeHeader(r))
	if err != nil {
		s.log.Warn("front upgrade failed", "err", err)
		return
	}
	defer conn.Close()
	conn.SetReadLimit(32 << 10) // a 4 KiB IFL expression fits even with JSON escaping
	// Read deadline + pong handler so the 30s ping in frontWriter actually
	// detects a dead peer: every pong pushes the deadline out; a silent client
	// trips ReadMessage in frontReader once the window elapses, which then
	// deregisters and closes the send channel.
	_ = conn.SetReadDeadline(time.Now().Add(60 * time.Second))
	conn.SetPongHandler(func(string) error {
		return conn.SetReadDeadline(time.Now().Add(60 * time.Second))
	})

	pred, filterErr := compileFrontFilter(r.URL.Query().Get("filter"))
	if filterErr != nil {
		// A bad ?filter= must not fall back to nil (which matches everything and
		// replays the whole firehose); match nothing until the client sends a
		// valid filter frame.
		s.log.Debug("front filter compile failed; using match-nothing", "err", filterErr)
		pred = func(*api.Entry) bool { return false }
	}
	c := &frontClient{
		conn:        conn,
		send:        make(chan []byte, 256),
		pred:        pred,
		filterKey:   filterKeySource(r.URL.Query().Get("filter")),
		compact:     r.URL.Query().Get("view") == viewCompact,
		sharedBytes: &s.frontBytes,
	}
	if filterErr != nil {
		c.filterKey = filterKeyReject
	}

	s.log.Debug("front client connected", "remote", r.RemoteAddr)

	// Send the hub instance boundary before any replay so a reconnecting
	// dashboard can discard old-instance state before accepting new rows.
	if stats := s.statsBytes(); len(stats) == 0 || !c.trySend(stats) {
		s.log.Debug("front closed before replay: initial stats unavailable", "remote", r.RemoteAddr)
		_ = conn.WriteControl(websocket.CloseMessage,
			websocket.FormatCloseMessage(websocket.CloseTryAgainLater, "initial stats unavailable"),
			time.Now().Add(time.Second))
		return
	}
	if filterErr != nil {
		if b, err := json.Marshal(api.Envelope{Type: api.MsgFilterError, Error: filterErr.Error()}); err == nil {
			c.trySend(b)
		}
	}

	// Snapshot history *before* registering c for live broadcast, not after:
	// store.add() always runs before broadcast() (see the MsgEntry handler
	// below), so an entry that lands in the gap between the two would
	// otherwise be caught by both — once in this replay's snapshot, once
	// again ~30ms later via the live broadcast flush once c is registered —
	// and show up as a duplicate row in the UI. Registering after avoids
	// that at the cost of a vanishingly rare single missed entry landing in
	// this now much narrower gap, which is the better trade for a live feed.
	s.replayHistory(c, pred)

	s.mu.Lock()
	s.frontClients[c] = struct{}{}
	s.frontCount.Store(int32(len(s.frontClients)))
	s.mu.Unlock()

	go s.frontReader(r.Context(), c)
	s.frontWriter(c)
	conn.Close()
	// On a failed write the reader may still own the channel. The closed
	// socket unblocks it; release reservations for all frames left queued.
	for b := range c.send {
		c.release(len(b))
	}
}

// frontReader consumes control frames from a front client (filter updates).
func (s *Server) frontReader(ctx context.Context, c *frontClient) {
	defer func() {
		s.mu.Lock()
		delete(s.frontClients, c)
		s.frontCount.Store(int32(len(s.frontClients)))
		s.mu.Unlock()
		close(c.send)
	}()
	var nextFilter time.Time
	for {
		_, data, err := c.conn.ReadMessage()
		if err != nil {
			return
		}
		var env api.Envelope
		if err := json.Unmarshal(data, &env); err != nil {
			continue
		}
		if env.Type == api.MsgFilter {
			// Backpressure the control stream without dropping the latest filter.
			if wait := time.Until(nextFilter); wait > 0 {
				timer := time.NewTimer(wait)
				select {
				case <-timer.C:
				case <-ctx.Done():
					timer.Stop()
					return
				}
			}
			nextFilter = time.Now().Add(250 * time.Millisecond)
			pred, err := compileFrontFilter(env.Filter)
			if err != nil {
				if b, merr := json.Marshal(api.Envelope{Type: api.MsgFilterError, Error: err.Error()}); merr == nil {
					c.trySend(b)
				}
				continue // keep previous filter on parse error
			}
			// Snapshot under the new predicate *before* switching c.pred over —
			// flushBroadcast() matches against whatever c.pred is at flush time
			// (up to ~30ms after an entry is queued), so swapping it first would
			// let an entry landing in the gap match both this replay and a
			// subsequent live broadcast, arriving twice. See the matching
			// comment in handleFront.
			s.replayHistory(c, pred)
			c.mu.Lock()
			c.pred = pred
			c.filterKey = filterKeySource(env.Filter)
			c.mu.Unlock()
		}
	}
}

// replayBatchSize bounds how many entries share one replay frame — chunking
// keeps individual frames modest while still collapsing a 500-entry replay
// from 500 frames into a handful.
const replayBatchSize = 100

// replayHistory resends up to 500 recent entries matching pred, oldest first
// so the UI appends chronologically, as chunked MsgEntryBatch frames
// assembled from the store's cached JSON (rows for a compact client) — no
// re-marshaling per connection or filter swap. Used on initial connect and
// after a live filter swap. pred is taken as a parameter rather than read from
// c.pred so callers can snapshot under it before c.pred (and therefore live
// broadcast matching) switches over — see the callers' comments.
func (s *Server) replayHistory(c *frontClient, pred Predicate) {
	var history [][]byte
	var rows []cachedRow
	if c.compact {
		rows = s.store.recentRows(500, pred)
	} else {
		history = s.store.recentRaw(500, pred)
	}
	// Walk chunks from the slice's tail (the oldest entries) toward its head,
	// reversing within each chunk, so the client sees strict chronological
	// order across all frames.
	for end := len(history) + len(rows); end > 0; end -= replayBatchSize {
		start := max(0, end-replayBatchSize)
		raws := make([][]byte, 0, end-start)
		captures := 0
		replaySeqs := make([]int64, 0, end-start)
		for i := end - 1; i >= start; i-- {
			if c.compact {
				raws = append(raws, rows[i].b)
				if rows[i].e.Rev == 0 {
					replaySeqs = append(replaySeqs, rows[i].e.Seq)
					captures++
				}
			} else {
				raws = append(raws, history[i])
			}
		}
		prefix := fullBatchPrefix
		if c.compact {
			seqs, _ := json.Marshal(replaySeqs)
			prefix = strings.TrimSuffix(rowBatchPrefix(len(raws), captures), `"entries":[`) + `"replaySeqs":` + string(seqs) + `,"entries":[`
		}
		size := batchWireSize(prefix, raws)
		if !c.reserve(size) || !c.sendReserved(spliceBatchSized(prefix, raws, size)) {
			atomic.AddInt64(&s.broadcastDropped, int64(len(raws)))
		}
	}
}

const fullBatchPrefix = `{"type":"entryBatch","entries":[`

// assembleBatch builds a MsgEntryBatch frame by splicing cached per-entry
// JSON into the envelope — the entries are never re-marshaled.
func assembleBatch(raws [][]byte) []byte {
	return spliceBatch(fullBatchPrefix, raws)
}

// spliceBatch joins raws into prefix's open array and closes the envelope.
func spliceBatch(prefix string, raws [][]byte) []byte {
	return spliceBatchSized(prefix, raws, batchWireSize(prefix, raws))
}

func batchWireSize(prefix string, raws [][]byte) int {
	size := len(prefix) + len(`]}`) + max(0, len(raws)-1)
	for _, r := range raws {
		size += len(r)
	}
	return size
}

func spliceBatchSized(prefix string, raws [][]byte, size int) []byte {
	b := make([]byte, 0, size)
	b = append(b, prefix...)
	for i, r := range raws {
		if i > 0 {
			b = append(b, ',')
		}
		b = append(b, r...)
	}
	return append(b, `]}`...)
}

// frontWriter drains the send channel to the socket.
func (s *Server) frontWriter(c *frontClient) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case b, ok := <-c.send:
			_ = c.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if !ok {
				_ = c.conn.WriteMessage(websocket.CloseMessage, nil)
				return
			}
			err := c.conn.WriteMessage(websocket.TextMessage, b)
			// Release the frame's byte reservation once it has left the queue,
			// whether or not the write succeeded — on failure this writer is
			// about to exit and the client is torn down anyway.
			c.release(len(b))
			if err != nil {
				return
			}
		case <-ticker.C:
			_ = c.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if err := c.conn.WriteMessage(websocket.PingMessage, nil); err != nil {
				return
			}
		}
	}
}

// frontQueueBytes bounds a front client's pending frames by size. The slot
// count alone is not a bound worth anything here: every element of send is a
// whole batch frame — around a megabyte under live load, a couple on replay —
// so 256 slots admit hundreds of megabytes against a pod that typically runs
// with a 512Mi limit. One backgrounded browser tab that stops reading is
// enough to reach that, so the queue is capped by bytes too.
//
// The floor on the value is a full history replay: handleFront queues all
// ~500 entries (replayBatchSize at a time) *before* frontWriter starts
// draining, so a budget under that would silently truncate the newest history
// on a busy hub — replayHistory sends oldest-chunk-first. 16 MiB clears that
// with headroom while still cutting the pathological case by ~20x.
const (
	frontQueueBytes       = 16 << 20
	frontSharedQueueBytes = 64 << 20
)

func (c *frontClient) release(size int) {
	c.queuedBytes.Add(-int64(size))
	if c.sharedBytes != nil {
		c.sharedBytes.Add(-int64(size))
	}
}

// trySend queues b for the client without blocking. It reports false when the
// client is too far behind — either the slot buffer is full or the queued
// bytes would exceed frontQueueBytes — so the caller can account for the drop.
func (c *frontClient) trySend(b []byte) bool {
	return c.reserve(len(b)) && c.sendReserved(b)
}

func (c *frontClient) reserve(size int) bool {
	n := int64(size)
	// Reserve first, release on failure: frontWriter decrements concurrently,
	// so incrementing only after a successful send would let the counter go
	// negative. A frame larger than the whole budget is still admitted when
	// the queue is empty (queued == n after the reservation), so an unusually
	// large batch can never permanently starve a client that is keeping up.
	if queued := c.queuedBytes.Add(n); queued > frontQueueBytes && queued != n {
		c.queuedBytes.Add(-n)
		return false
	}
	if c.sharedBytes != nil && c.sharedBytes.Add(n) > frontSharedQueueBytes {
		c.release(size)
		return false
	}
	return true
}

func (c *frontClient) sendReserved(b []byte) bool {
	select {
	case c.send <- b:
		return true
	default:
		// Slow client: drop rather than block the broadcaster.
		c.release(len(b))
		return false
	}
}

// snapshotFilter reads the client's current predicate and its grouping key in
// one lock acquisition, so flushBroadcast pays c.mu once per client per flush
// instead of once per client per entry.
func (c *frontClient) snapshotFilter() (Predicate, string) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.pred, c.filterKey
}

// pendingEntry is one not-yet-flushed live entry: the entry for per-client
// filtering plus its cached JSON for zero-marshal batch assembly.
type pendingEntry struct {
	entry *api.Entry
	raw   []byte
	// prev is the version a correction replaced (nil for a new capture).
	prev    *api.Entry
	removed bool
}

// broadcastFlushInterval is how long live entries coalesce before fan-out.
// At 2000 entries/s with 10 clients, per-entry fan-out means 20000 frames and
// syscalls per second; a 30ms window collapses that by ~60x for an added
// latency no dashboard user can perceive.
const (
	broadcastFlushInterval = 30 * time.Millisecond
	broadcastPendingLimit  = 1024
	broadcastPendingBytes  = 16 << 20
)

// broadcast queues a live entry for the next batched fan-out. raw is the
// store's cached JSON for e (a nil raw — marshal failure — is skipped). The
// first entry of a window arms a one-shot flush timer, so an idle hub runs no
// ticker and tests exercising the handler need no background loop.
func (s *Server) broadcast(e *api.Entry, raw []byte) {
	s.queueBroadcast(pendingEntry{entry: e, raw: raw})
}

func (s *Server) queueBroadcast(p pendingEntry) {
	if p.raw == nil && !p.removed {
		return
	}
	if p.removed {
		p.raw = nil
	}
	// Fast path: with no front clients, don't even queue.
	//
	// frontCount is a hint maintained at the register/unregister sites, read
	// here without a lock so the ingest path doesn't touch s.mu once per
	// entry. It is only ever trusted in the positive direction: a non-zero
	// count means "there is at least one listener, go queue", while a zero
	// falls back to confirming under the lock. That asymmetry is what keeps
	// the hint safe — a client inserted into s.frontClients directly (tests
	// do this to drive the fan-out by hand) leaves the counter at zero and is
	// still found by the fallback, and the fallback only runs on the idle
	// path, where there is no fan-out work to be saved anyway.
	if s.frontCount.Load() == 0 {
		s.mu.RLock()
		empty := len(s.frontClients) == 0
		s.mu.RUnlock()
		if empty {
			return
		}
	}
	s.bmu.Lock()
	if len(s.pending) >= broadcastPendingLimit || len(p.raw) > broadcastPendingBytes-s.pendingBytes {
		s.bmu.Unlock()
		atomic.AddInt64(&s.broadcastDropped, 1)
		return
	}
	s.pending = append(s.pending, p)
	s.pendingBytes += len(p.raw)
	first := len(s.pending) == 1
	s.bmu.Unlock()
	if first {
		time.AfterFunc(broadcastFlushInterval, s.flushBroadcast)
	}
}

// flushBroadcast drains the pending window and sends each front client one
// MsgEntryBatch frame with the subset matching its filter, assembled from the
// entries' cached JSON. A client whose send buffer is full drops the whole
// batch (counted per entry in broadcastDropped, keeping the metric's unit).
//
// Compact clients get the same matches as rows, marshaled once per entry and
// grouped apart from full clients with the same filter.
//
// Clients that share a filter share the work: the predicate is snapshotted
// once per client per flush (rather than re-locked per entry), clients with
// the same filter key are grouped, and each group runs the per-entry match
// loop and assembleBatch exactly once. On a dashboard where every open tab
// carries the same filter — the normal case — that turns O(clients × entries)
// predicate calls and O(clients) megabyte-scale frame builds into O(entries)
// and O(1).
//
// The resulting []byte is then handed to every client in the group. That is
// safe because the frame is concatenated store JSON that nothing mutates:
// frontWriter only reads it, and no WebSocket compression is negotiated.
// WARNING: re-verify this if permessage-deflate is ever enabled on the
// upgrader — gorilla's compressing writer mutates the payload buffer, and
// sharing one frame across clients would then corrupt it.
//
// A corrected entry is filtered like any other, on its corrected fields: one
// that now matches is sent (the front inserts or replaces the row by id+seq),
// and one that matched before but no longer does is named in a following
// entry batch's retractions, so a live view keeps agreeing with REST.
func (s *Server) flushBroadcast() {
	s.flushMu.Lock()
	defer s.flushMu.Unlock()
	s.bmu.Lock()
	batch := s.pending
	s.pending = nil
	s.pendingBytes = 0
	s.bmu.Unlock()
	if len(batch) == 0 {
		return
	}

	// filterGroup is the set of clients that will receive byte-identical
	// frames for this flush.
	type filterGroup struct {
		pred    Predicate
		compact bool
		clients []*frontClient
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	groups := make([]*filterGroup, 0, len(s.frontClients))
	type groupKey struct {
		filter  string
		compact bool
	}
	byKey := make(map[groupKey]*filterGroup, len(s.frontClients))
	for c := range s.frontClients {
		pred, key := c.snapshotFilter()
		group := groupKey{key, c.compact}
		if key != "" {
			if g := byKey[group]; g != nil {
				g.clients = append(g.clients, c)
				continue
			}
		}
		g := &filterGroup{pred: pred, compact: c.compact, clients: []*frontClient{c}}
		if key != "" {
			byKey[group] = g
		}
		groups = append(groups, g)
	}

	raws := make([][]byte, 0, len(batch))
	var rows [][]byte // per pending entry, shared across compact filters
	for _, g := range groups {
		raws = raws[:0]
		var removed map[int64]api.EntryRef
		captures := 0
		var maxCaptureSeq int64
		if g.compact && rows == nil {
			rows = make([][]byte, len(batch))
		}
		for i, p := range batch {
			if p.removed {
				if g.pred == nil || g.pred(p.prev) {
					if removed == nil {
						removed = make(map[int64]api.EntryRef)
					}
					removed[p.entry.Seq] = api.EntryRef{ID: p.entry.ID, Seq: p.entry.Seq, Rev: p.entry.Rev}
				}
				continue
			}
			if g.pred != nil && !g.pred(p.entry) {
				if p.prev != nil && g.pred(p.prev) {
					if removed == nil {
						removed = make(map[int64]api.EntryRef)
					}
					removed[p.entry.Seq] = api.EntryRef{ID: p.entry.ID, Seq: p.entry.Seq, Rev: p.entry.Rev}
				}
				continue
			}
			delete(removed, p.entry.Seq)
			b := p.raw
			if g.compact {
				if rows[i] == nil {
					rows[i] = s.store.rowJSON(p.entry)
					if rows[i] == nil {
						s.log.Error("marshal compact row", "id", p.entry.ID)
					}
				}
				b = rows[i]
			}
			if b != nil {
				raws = append(raws, b)
				if g.compact && p.entry.Rev == 0 {
					captures++
					maxCaptureSeq = max(maxCaptureSeq, p.entry.Seq)
				}
			}
		}
		if len(raws) == 0 && len(removed) == 0 {
			continue
		}
		var frame []byte
		if g.compact {
			prefix := strings.TrimSuffix(rowBatchPrefix(len(raws), captures), `"entries":[`) + `"maxCaptureSeq":` + strconv.FormatInt(maxCaptureSeq, 10) + `,"entries":[`
			frame = spliceBatch(prefix, raws)
		} else {
			frame = assembleBatch(raws)
		}
		if len(removed) > 0 {
			retracted := make([]api.EntryRef, 0, len(removed))
			ids := make([]string, 0, len(removed))
			for _, ref := range removed {
				retracted = append(retracted, ref)
				ids = append(ids, ref.ID)
			}
			fields, err := json.Marshal(struct {
				RemovedIDs []string       `json:"removedIds"`
				Retracted  []api.EntryRef `json:"retracted"`
			}{ids, retracted})
			if err != nil {
				s.log.Error("marshal live retractions", "err", err)
				continue
			}
			frame = append(frame[:len(frame)-1], ',')
			frame = append(frame, fields[1:]...)
		}
		s.sendGroup(g.clients, frame, len(raws)+len(removed))
	}
}

// sendGroup queues one frame carrying n entries for each client.
func (s *Server) sendGroup(clients []*frontClient, frame []byte, n int) {
	for _, c := range clients {
		if !c.trySend(frame) {
			atomic.AddInt64(&s.broadcastDropped, int64(n))
		}
	}
}

// --- stats -----------------------------------------------------------------

func (s *Server) statsLoop(ctx context.Context) {
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		s.gcWorkers()
		st := s.statsSnapshot()
		s.recordStatsPoint(st)
		b := s.marshalStats(st)
		s.mu.RLock()
		for c := range s.frontClients {
			c.trySend(b)
		}
		s.mu.RUnlock()
	}
}

// statsSnapshot returns the store's aggregate stats plus hub-level counters
// the store doesn't own (broadcastDropped is tracked on Server, see broadcast).
func (s *Server) statsSnapshot() api.Stats {
	st := s.store.stats(s.registeredWorkerCount())
	st.HubStartedAt = &s.startedAt
	st.BroadcastDropped = atomic.LoadInt64(&s.broadcastDropped)
	return st
}

// recordStatsPoint appends one sample to the rolling stats history, trimming
// the oldest entry once statsHistoryCap is exceeded.
func (s *Server) recordStatsPoint(st api.Stats) {
	s.statsHistMu.Lock()
	s.statsHist = append(s.statsHist, api.StatsPoint{
		Timestamp:     time.Now(),
		EntriesPerSec: st.EntriesPerSec,
		TotalEntries:  st.TotalEntries,
	})
	if len(s.statsHist) > statsHistoryCap {
		s.statsHist = s.statsHist[len(s.statsHist)-statsHistoryCap:]
	}
	s.statsHistMu.Unlock()
}

func (s *Server) marshalStats(st api.Stats) []byte {
	b, _ := json.Marshal(api.Envelope{Type: api.MsgStats, Stats: &st})
	return b
}

func (s *Server) statsBytes() []byte {
	return s.marshalStats(s.statsSnapshot())
}

// --- REST ------------------------------------------------------------------

func (s *Server) handleEntries(w http.ResponseWriter, r *http.Request) {
	limit := 200
	if v := r.URL.Query().Get("limit"); v != "" {
		// Invalid or non-positive keeps the default; oversized clamps to the
		// buffer instead of silently snapping back to 200.
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			limit = clampInt(n, 1, s.store.capacity)
		}
	}
	pred, err := s.queryPredicate(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	if sortField := r.URL.Query().Get("sort"); sortField != "" {
		desc, err := sortOrder(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		get := fieldGetter(sortField)
		switch {
		case sortField == "seq":
			get = func(e *api.Entry) string { return strconv.FormatInt(e.Seq, 10) }
		case !validSortField(sortField):
			http.Error(w, "unknown or non-numeric sort field: "+sortField, http.StatusBadRequest)
			return
		}
		pred, err = sortedEntryPredicate(r.URL.Query(), pred, sortField, desc)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		// The only branch that still marshals from structs: reordering needs
		// the entries themselves, so the store's cached per-entry JSON (which
		// the unsorted paths below splice in verbatim) can't be used here.
		matched := s.store.recent(s.store.capacity, pred)
		writeJSON(w, topNBySort(matched, get, desc, limit))
		return
	}

	// Preserve the bounded store path when there is no history predicate.
	q := r.URL.Query()
	if strings.TrimSpace(q.Get("filter")) == "" && q.Get("since") == "" && q.Get("until") == "" {
		pred = nil
	}
	// before_seq is the robust pagination anchor (see recentBeforeSeq): unlike
	// before (an entry ID that must still be present in the ring to locate
	// the starting point), it keeps working once the anchoring entry itself
	// has aged out, since it's a plain numeric comparison. Preferred over
	// before when both are given.
	if beforeSeq := q.Get("before_seq"); beforeSeq != "" {
		n, err := strconv.ParseInt(beforeSeq, 10, 64)
		if err != nil {
			http.Error(w, "invalid before_seq: "+err.Error(), http.StatusBadRequest)
			return
		}
		writeJSONArray(w, s.store.recentBeforeSeqRaw(n, limit, pred))
		return
	}
	if before := q.Get("before"); before != "" {
		writeJSONArray(w, s.store.recentBeforeRaw(before, limit, pred))
		return
	}
	writeJSONArray(w, s.store.recentRaw(limit, pred))
}

// sortedEntryPredicate applies the sequence cursor to sequence-sorted pages,
// or to elapsed-time pages as a tiebreaker for the elapsed-time cursor.
func sortedEntryPredicate(q url.Values, pred Predicate, field string, desc bool) (Predicate, error) {
	beforeValue := q.Get("before_elapsed_ms")
	if field != "seq" && beforeValue == "" {
		return pred, nil
	}
	if beforeValue != "" && field != "elapsedMs" {
		return nil, fmt.Errorf("before_elapsed_ms requires sort=elapsedMs")
	}
	beforeSeq := q.Get("before_seq")
	if beforeSeq == "" && field == "seq" {
		return pred, nil
	}
	seq, err := strconv.ParseInt(beforeSeq, 10, 64)
	if err != nil {
		return nil, fmt.Errorf("invalid before_seq: %w", err)
	}
	if field == "seq" {
		return func(e *api.Entry) bool {
			return (desc && e.Seq < seq || !desc && e.Seq > seq) && pred(e)
		}, nil
	}
	value, err := strconv.ParseInt(beforeValue, 10, 64)
	if err != nil {
		return nil, fmt.Errorf("invalid before_elapsed_ms: %w", err)
	}
	return func(e *api.Entry) bool {
		if e.ElapsedMs == value {
			return e.Seq < seq && pred(e)
		}
		return (desc && e.ElapsedMs < value || !desc && e.ElapsedMs > value) && pred(e)
	}, nil
}

// sortOrder parses ?order=asc|desc for handleEntries' ?sort=, defaulting to
// desc (the common "biggest/slowest first" case) when order is omitted.
func sortOrder(r *http.Request) (desc bool, err error) {
	switch v := r.URL.Query().Get("order"); v {
	case "", "desc":
		return true, nil
	case "asc":
		return false, nil
	default:
		return false, fmt.Errorf("invalid order %q (want asc or desc)", v)
	}
}

// queryPredicate compiles the shared ?filter=&since=&until= query params into
// one predicate. since/until accept RFC3339, unix seconds, or a relative
// duration meaning "that long ago" (e.g. since=15m). The end is exclusive.
func (s *Server) queryPredicate(r *http.Request) (Predicate, error) {
	pred, err := CompileFilter(r.URL.Query().Get("filter"))
	if err != nil {
		return nil, fmt.Errorf("invalid filter: %w", err)
	}
	since, until, err := timeRange(r)
	if err != nil {
		return nil, err
	}
	if since.IsZero() && until.IsZero() {
		return pred, nil
	}
	return func(e *api.Entry) bool {
		if !since.IsZero() && e.Timestamp.Before(since) {
			return false
		}
		if !until.IsZero() && !e.Timestamp.Before(until) {
			return false
		}
		return pred(e)
	}, nil
}

// timeRange parses the optional since/until query params.
func timeRange(r *http.Request) (since, until time.Time, err error) {
	if v := r.URL.Query().Get("since"); v != "" {
		if since, err = parseTimeParam(v); err != nil {
			return time.Time{}, time.Time{}, fmt.Errorf("invalid since: %w", err)
		}
	}
	if v := r.URL.Query().Get("until"); v != "" {
		if until, err = parseTimeParam(v); err != nil {
			return time.Time{}, time.Time{}, fmt.Errorf("invalid until: %w", err)
		}
	}
	return since, until, nil
}

// parseTimeParam accepts RFC3339 ("2026-07-15T14:00:00Z"), unix seconds
// ("1752588000"), or a Go duration meaning that long ago ("15m", "1h30m").
func parseTimeParam(v string) (time.Time, error) {
	return parseTimeParamAt(v, time.Now())
}

func parseTimeParamAt(v string, now time.Time) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339, v); err == nil {
		return t, nil
	}
	if secs, err := strconv.ParseInt(v, 10, 64); err == nil {
		const minUnixSecond = -62167219200 // 0000-01-01 UTC
		const maxUnixSecond = 253402300799 // 9999-12-31 UTC
		if secs < minUnixSecond || secs > maxUnixSecond {
			return time.Time{}, fmt.Errorf("unix timestamp out of range (years 0000–9999)")
		}
		return time.Unix(secs, 0).UTC(), nil
	}
	if d, err := time.ParseDuration(v); err == nil && d > 0 {
		return now.Add(-d), nil
	}
	return time.Time{}, fmt.Errorf("want RFC3339, unix seconds, or a duration like 15m: %q", v)
}

// sortedKeys returns m's keys sorted ascending, for deterministic /metrics
// output ordering.
func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func positiveQueryInt(q url.Values, key string, fallback int) (int, error) {
	if !q.Has(key) {
		return fallback, nil
	}
	n, err := strconv.Atoi(q.Get(key))
	if err != nil || n < 1 {
		return 0, fmt.Errorf("invalid %s: want a positive integer", key)
	}
	return n, nil
}

func clampInt(n, lo, hi int) int {
	if n < lo {
		return lo
	}
	if n > hi {
		return hi
	}
	return n
}

func (s *Server) handleEntry(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Path[len("/api/entry/"):]
	e := s.store.get(id)
	if e == nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	writeJSON(w, e)
}

func (s *Server) handleStats(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, s.statsSnapshot())
}

// handleStatsHistory serves the rolling throughput history (one point per
// statsLoop tick, ~10 minutes at the current 2s interval) so a freshly
// connected client can render a trend sparkline immediately instead of
// waiting to accumulate its own samples live.
func (s *Server) handleStatsHistory(w http.ResponseWriter, r *http.Request) {
	s.statsHistMu.RLock()
	out := make([]api.StatsPoint, len(s.statsHist))
	copy(out, s.statsHist)
	s.statsHistMu.RUnlock()
	writeJSON(w, out)
}

// handleSummary serves GET /api/summary?groupBy=&filter=&since=&until=&limit=,
// aggregating the buffered entries into per-group counts, error totals and
// latency percentiles. See summarize (summary.go) for the groupBy keys.
func (s *Server) handleSummary(w http.ResponseWriter, r *http.Request) {
	groupBy := r.URL.Query().Get("groupBy")
	if groupBy == "" {
		groupBy = "workload"
	}
	// Canonicalize before validation so the "ns" alias groups, reports its
	// groupCountMode metadata and echoes exactly like "namespace".
	groupBy = canonicalGroupBy(groupBy)
	if !validGroupBy(groupBy) {
		http.Error(w, "unknown groupBy field: "+groupBy, http.StatusBadRequest)
		return
	}
	limit, err := positiveQueryInt(r.URL.Query(), "limit", 50)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	limit = min(limit, 1000)
	sortBy := r.URL.Query().Get("sort")
	switch sortBy {
	case "":
		sortBy = "count"
	case "count", "errors", "errorRate", "p95", "p50":
	default:
		http.Error(w, "unknown summary sort: "+sortBy, http.StatusBadRequest)
		return
	}
	desc, err := sortOrder(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	minCount, err := positiveQueryInt(r.URL.Query(), "minCount", 1)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	pred, err := s.queryPredicate(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	ctx := r.Context()
	key := aggregateKey(r, "groupBy", "limit", "sort", "order", "minCount", "filter", "since", "until")
	body, err := s.cachedAgg(ctx, key, func() ([]byte, error) {
		entries := s.store.recent(s.store.capacity, whileActive(ctx, pred))
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		groups := summarize(entries, groupBy, sortBy, desc)
		mode := "fieldValue"
		if groupBy == "workload" || groupBy == "namespace" {
			mode = "distinctEndpoints"
		}
		var contributions int64
		for _, group := range groups {
			contributions += group.Count
		}
		if sortBy == "errorRate" || sortBy == "p95" || sortBy == "p50" {
			groups = slices.DeleteFunc(groups, func(g GroupSummary) bool { return g.Count < int64(minCount) })
		}
		return json.Marshal(summaryResponse{
			GroupBy: groupBy, Total: len(entries), TotalContributions: contributions,
			GroupCountMode: mode, TotalGroups: len(groups), Truncated: len(groups) > limit,
			Groups: groups[:min(len(groups), limit)],
		})
	})
	if err != nil {
		writeAggregateError(w, r, "summary", err)
		return
	}
	writeCachedJSON(w, body)
}

// handleTimeline serves GET /api/timeline?bucket=&filter=&since=&until=,
// bucketing matching entries into a fixed-step time series (gaps included as
// zero buckets) so "when did this start" is answerable at a glance.
func (s *Server) handleTimeline(w http.ResponseWriter, r *http.Request) {
	bucket := 60 * time.Second
	if v := r.URL.Query().Get("bucket"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			bucket = time.Duration(clampInt(n, 1, 3600)) * time.Second
		}
	}
	since, until, err := timeRange(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if until.IsZero() {
		until = time.Now()
	}
	if since.IsZero() {
		since = until.Add(-15 * time.Minute)
	}
	endExclusive := r.URL.Query().Get("endExclusive") == "true"
	if until.Before(since) || (endExclusive && until.Equal(since)) || since.Year() < 0 || until.Year() > 9999 {
		http.Error(w, "invalid timeline range", http.StatusBadRequest)
		return
	}
	pred, err := CompileFilter(r.URL.Query().Get("filter"))
	if err != nil {
		http.Error(w, "invalid filter: "+err.Error(), http.StatusBadRequest)
		return
	}
	ctx := r.Context()
	lastIncluded := until
	if endExclusive {
		lastIncluded = until.Add(-time.Nanosecond)
	}
	body, err := s.cachedAgg(ctx, aggregateKey(r, "bucket", "filter", "since", "until", "endExclusive"), func() ([]byte, error) {
		entries := s.store.recent(s.store.capacity, whileActive(ctx, func(e *api.Entry) bool {
			return !e.Timestamp.Before(since) && !e.Timestamp.After(lastIncluded) && pred(e)
		}))
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		buckets, seconds := timeline(entries, since, lastIncluded, bucket)
		return json.Marshal(map[string]any{"bucketSeconds": seconds, "buckets": buckets})
	})
	if err != nil {
		writeAggregateError(w, r, "timeline", err)
		return
	}
	writeCachedJSON(w, body)
}

// handleGraph serves GET /api/graph?filter=&since=&until=&focus=&limit=&rank=&exactFocus=&direction=&examples=, aggregating
// the buffered entries into the service call graph: one directed src→dst edge
// per node pair with counts, error/warning totals and latency percentiles.
// focus restricts to edges touching one service, matched against either
// endpoint's workload, name, or node label (only node labels with exactFocus=true).
// rank defaults to volume and is applied before the edge cap.
func (s *Server) handleGraph(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	opts, err := parseGraphOptions(query)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	limit := defaultGraphLimit
	if v := query.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			http.Error(w, "limit must be an integer", http.StatusBadRequest)
			return
		}
		limit = clampInt(n, 1, maxGraphLimit)
	}
	pred, err := s.queryPredicate(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	ctx := r.Context()
	key := aggregateKey(r, "limit", "focus", "rank", "direction", "exactFocus", "examples", "filter", "since", "until")
	body, err := s.cachedAgg(ctx, key, func() ([]byte, error) {
		entries := s.store.recent(s.store.capacity, whileActive(ctx, pred))
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		edges, candidates := buildGraph(entries, opts)
		return json.Marshal(graphResponse{
			Edges: edges[:min(len(edges), limit)], TotalEdges: len(edges), Truncated: len(edges) > limit,
			FocusCandidates: candidates,
		})
	})
	if err != nil {
		writeAggregateError(w, r, "graph", err)
		return
	}
	writeCachedJSON(w, body)
}

// handleWorkers serves GET /api/workers: every worker ever seen (connected or
// not), with self-reported drop/capture state.
func (s *Server) handleWorkers(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, s.workerSnapshot())
}

// handleMetrics emits the hub's self-metrics in Prometheus text exposition
// format, hand-rolled to avoid a client_golang dependency (stdlib only).
func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	st := s.store.stats(s.registeredWorkerCount())
	s.mu.RLock()
	frontClients := len(s.frontClients)
	s.mu.RUnlock()
	dropped := atomic.LoadInt64(&s.broadcastDropped)

	var b strings.Builder
	metric := func(name, typ, help, value string) {
		fmt.Fprintf(&b, "# HELP %s %s\n", name, help)
		fmt.Fprintf(&b, "# TYPE %s %s\n", name, typ)
		fmt.Fprintf(&b, "%s %s\n", name, value)
	}
	metric("k8shark_hub_entries_total", "counter",
		"Total entries ingested by the hub.", strconv.FormatInt(st.TotalEntries, 10))
	metric("k8shark_hub_front_clients", "gauge",
		"Currently connected front-end clients.", strconv.Itoa(frontClients))
	metric("k8shark_hub_workers", "gauge",
		"Currently connected workers.", strconv.Itoa(st.Workers))
	metric("k8shark_hub_broadcast_dropped_total", "counter",
		"Entries dropped during live fan-out.", strconv.FormatInt(dropped, 10))
	if s.exporter != nil {
		metric("k8shark_hub_export_dropped_total", "counter",
			"Entries dropped by export due to backpressure, shutdown or delivery failure.",
			strconv.FormatUint(s.exporter.drops(), 10))
		if s.exporter.filePath != "" {
			disabled := "0"
			if s.exporter.fileDisabled.Load() {
				disabled = "1"
			}
			metric("k8shark_hub_export_file_disabled", "gauge",
				"Whether an error disabled the configured file export backend.", disabled)
		}
	}
	if s.exporter != nil {
		metric("k8shark_hub_http_stream_export_dropped_total", "counter",
			"HTTP streams lost to pending export capacity or snapshot encoding errors.",
			strconv.FormatUint(s.httpExports.dropped.Load(), 10))
	}
	s.appSec.writeMetrics(&b)
	metric("k8shark_hub_entries_per_sec", "gauge",
		"Entries ingested per second, trailing 5s window.", strconv.FormatFloat(st.EntriesPerSec, 'f', -1, 64))
	metric("k8shark_hub_buffer_entries", "gauge",
		"Ring buffer slots currently filled.", strconv.Itoa(s.store.size()))
	metric("k8shark_hub_buffer_capacity", "gauge",
		"Ring buffer capacity (max entries retained).", strconv.Itoa(s.store.capacity))
	s.store.mu.RLock()
	used, budget := s.store.retainedBytes, s.store.byteBudget
	s.store.mu.RUnlock()
	metric("k8shark_hub_buffer_bytes", "gauge", "Serialized JSON bytes currently retained (not process RSS).", strconv.FormatInt(used, 10))
	metric("k8shark_hub_buffer_bytes_budget", "gauge", "Serialized JSON byte retention budget (not process RSS).", strconv.FormatInt(budget, 10))
	metric("k8shark_hub_k8s_enrich_failures_total", "counter",
		"Failed or partial k8s enrichment refresh cycles (e.g. broken RBAC).", strconv.FormatInt(s.resolver.failures(), 10))
	if s.isolation != nil {
		s.isolation.writeMetrics(&b)
	}

	if len(st.ByProtocol) > 0 {
		fmt.Fprintf(&b, "# HELP k8shark_hub_entries_by_protocol_total Entries ingested, by protocol.\n")
		fmt.Fprintf(&b, "# TYPE k8shark_hub_entries_by_protocol_total counter\n")
		for _, proto := range sortedKeys(st.ByProtocol) {
			fmt.Fprintf(&b, "k8shark_hub_entries_by_protocol_total{protocol=%s} %d\n", metricLabel(proto), st.ByProtocol[proto])
		}
	}
	if len(st.ByStatus) > 0 {
		fmt.Fprintf(&b, "# HELP k8shark_hub_entries_by_status_total Entries ingested, by normalised status.\n")
		fmt.Fprintf(&b, "# TYPE k8shark_hub_entries_by_status_total counter\n")
		for _, status := range sortedKeys(st.ByStatus) {
			fmt.Fprintf(&b, "k8shark_hub_entries_by_status_total{status=%s} %d\n", metricLabel(status), st.ByStatus[status])
		}
	}

	// Per-worker series, from the registry (self-reported drops make silent
	// capture loss visible to alerting).
	workers := s.workerSnapshot()
	if len(workers) > 0 {
		fmt.Fprintf(&b, "# HELP k8shark_worker_entries_total Entries received from each worker.\n")
		fmt.Fprintf(&b, "# TYPE k8shark_worker_entries_total counter\n")
		for _, wi := range workers {
			fmt.Fprintf(&b, "k8shark_worker_entries_total{node=%s} %d\n", metricLabel(wi.Node), wi.Entries)
		}
		fmt.Fprintf(&b, "# HELP k8shark_worker_dropped_total Worker-reported entries dropped before reaching the hub.\n")
		fmt.Fprintf(&b, "# TYPE k8shark_worker_dropped_total counter\n")
		for _, wi := range workers {
			fmt.Fprintf(&b, "k8shark_worker_dropped_total{node=%s} %d\n", metricLabel(wi.Node), wi.Dropped)
		}
		fmt.Fprintf(&b, "# HELP k8shark_worker_connected Whether the worker is currently connected.\n")
		fmt.Fprintf(&b, "# TYPE k8shark_worker_connected gauge\n")
		for _, wi := range workers {
			v := 0
			if wi.Connected {
				v = 1
			}
			fmt.Fprintf(&b, "k8shark_worker_connected{node=%s} %d\n", metricLabel(wi.Node), v)
		}
		fmt.Fprintf(&b, "# HELP k8shark_worker_capture_live Whether a connected worker reports active packet capture.\n")
		fmt.Fprintf(&b, "# TYPE k8shark_worker_capture_live gauge\n")
		for _, wi := range workers {
			v := 0
			if wi.Connected && wi.CaptureLive {
				v = 1
			}
			fmt.Fprintf(&b, "k8shark_worker_capture_live{node=%s} %d\n", metricLabel(wi.Node), v)
		}
		fmt.Fprintf(&b, "# HELP k8shark_worker_ring_drops_total AF_PACKET kernel ring packets dropped before userspace saw them.\n")
		fmt.Fprintf(&b, "# TYPE k8shark_worker_ring_drops_total counter\n")
		for _, wi := range workers {
			fmt.Fprintf(&b, "k8shark_worker_ring_drops_total{node=%s} %d\n", metricLabel(wi.Node), wi.RingDrops)
		}
		fmt.Fprintf(&b, "# HELP k8shark_worker_flows_evicted_total Generic L4 flows dropped by the worker's maxFlows cap.\n")
		fmt.Fprintf(&b, "# TYPE k8shark_worker_flows_evicted_total counter\n")
		for _, wi := range workers {
			fmt.Fprintf(&b, "k8shark_worker_flows_evicted_total{node=%s} %d\n", metricLabel(wi.Node), wi.FlowsEvicted)
		}
		fmt.Fprintf(&b, "# HELP k8shark_worker_tls_lag_drops_total eBPF TLS streams truncated after a backpressure drop.\n")
		fmt.Fprintf(&b, "# TYPE k8shark_worker_tls_lag_drops_total counter\n")
		for _, wi := range workers {
			fmt.Fprintf(&b, "k8shark_worker_tls_lag_drops_total{node=%s} %d\n", metricLabel(wi.Node), wi.TLSLagDrops)
		}
		fmt.Fprintf(&b, "# HELP k8shark_worker_tcp_loss_events_total AF_PACKET TCP stream directions truncated after a lost segment (FIFO pairing desync guard).\n")
		fmt.Fprintf(&b, "# HELP k8shark_worker_tls_budget_drops_total TLS records rejected at stream or payload limits.\n# TYPE k8shark_worker_tls_budget_drops_total counter\n")
		for _, wi := range workers {
			fmt.Fprintf(&b, "k8shark_worker_tls_budget_drops_total{node=%s} %d\n", metricLabel(wi.Node), wi.TLSBudgetDrops)
		}
		fmt.Fprintf(&b, "# TYPE k8shark_worker_tcp_loss_events_total counter\n")
		for _, wi := range workers {
			fmt.Fprintf(&b, "k8shark_worker_tcp_loss_events_total{node=%s} %d\n", metricLabel(wi.Node), wi.TCPLossEvents)
		}
		for _, m := range []struct {
			name, kind, help string
			value            func(workerInfo) uint64
		}{
			{"k8shark_worker_pending_bytes_high_water", "gauge", "Most bytes of requests awaiting a reply held since the worker started.",
				func(wi workerInfo) uint64 { return wi.PendingBytesHighWater }},
			{"k8shark_worker_pending_budget_drops_total", "counter", "Requests refused by the pairing byte budget and reported unpaired.",
				func(wi workerInfo) uint64 { return wi.PendingBudgetDrops }},
			{"k8shark_worker_queue_bytes_high_water", "gauge", "Most bytes of entries queued for the hub since the worker started.",
				func(wi workerInfo) uint64 { return wi.QueueBytesHighWater }},
			{"k8shark_worker_queue_budget_drops_total", "counter", "Entries dropped by the sink queue byte budget (included in k8shark_worker_dropped_total).",
				func(wi workerInfo) uint64 { return wi.QueueBudgetDrops }},
		} {
			fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s %s\n", m.name, m.help, m.name, m.kind)
			for _, wi := range workers {
				fmt.Fprintf(&b, "%s{node=%s} %d\n", m.name, metricLabel(wi.Node), m.value(wi))
			}
		}
	}

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	_, _ = w.Write([]byte(b.String()))
}

var metricLabelEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)

func metricLabel(value string) string {
	return `"` + metricLabelEscaper.Replace(value) + `"`
}

// --- IFL autocomplete (fields/values) ---------------------------------------

// fieldMeta is the /api/fields JSON shape for a single field.
type fieldMeta struct {
	Name      string       `json:"name"`
	Type      FieldType    `json:"type"`
	Operators []string     `json:"operators"`
	Values    []FieldValue `json:"values,omitempty"`
}

// handleFields returns the full field catalog, with current top-N observed
// values (merged with any static EnumValues) inlined for tracked fields.
func (s *Server) handleFields(w http.ResponseWriter, r *http.Request) {
	out := make([]fieldMeta, 0, len(fieldCatalog))
	for _, spec := range fieldCatalog {
		fm := fieldMeta{Name: spec.Name, Type: spec.Type, Operators: spec.Operators}
		if spec.TrackValues {
			fm.Values = s.fieldValuesFor(spec, "", facetTopN)
		}
		out = append(out, fm)
	}
	// Header field names are dynamic (any header key can appear) so they
	// aren't in the static fieldCatalog above; append one synthetic entry per
	// observed key instead, with no value list (header values are
	// effectively freetext -- see DIS-12).
	reqHeaders, respHeaders := s.store.facets.headerFieldNames()
	for _, h := range reqHeaders {
		out = append(out, fieldMeta{Name: "request.header." + h, Type: FieldTypeString, Operators: opsString})
	}
	for _, h := range respHeaders {
		out = append(out, fieldMeta{Name: "response.header." + h, Type: FieldTypeString, Operators: opsString})
	}
	writeJSON(w, map[string]any{"fields": out})
}

// handleFieldValues serves GET /api/fields/{field}/values?prefix=&limit=.
func (s *Server) handleFieldValues(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/fields/")
	field := strings.TrimSuffix(rest, "/values")
	if field == rest || field == "" {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	// 404 only for a genuinely unknown field. A known but untracked field
	// (freetext / high-cardinality, e.g. request.path) returns 200 with an empty
	// value list — "no suggestions" is a valid answer, not an error.
	spec, ok := fieldSpecByName[field]
	if !ok {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}

	limit := 50
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			switch {
			case n < 1:
				n = 1
			case n > 200:
				n = 200
			}
			limit = n
		}
	}
	prefix := r.URL.Query().Get("prefix")

	writeJSON(w, map[string]any{
		"field":  field,
		"type":   spec.Type,
		"values": s.fieldValuesFor(spec, prefix, limit),
	})
}

// fieldValuesFor returns spec's observed values (via the store's facet
// index) merged with any static EnumValues -- so an enum domain (protocol,
// status, ...) is fully suggestable even before matching traffic arrives.
// Static-only values get count 0; observed counts win when a value appears
// in both. Filtered by prefix (case-insensitive) and truncated to limit.
// Only meaningful when spec.TrackValues is true.
func (s *Server) fieldValuesFor(spec FieldSpec, prefix string, limit int) []FieldValue {
	observed, _ := s.store.facets.values(spec.Name, prefix, facetTrackCap)
	byValue := make(map[string]int64, len(observed)+len(spec.EnumValues))
	for _, v := range observed {
		byValue[v.Value] = v.Count
	}
	lowerPrefix := strings.ToLower(prefix)
	for _, ev := range spec.EnumValues {
		if _, exists := byValue[ev]; exists {
			continue
		}
		if prefix == "" || strings.HasPrefix(strings.ToLower(ev), lowerPrefix) {
			byValue[ev] = 0
		}
	}
	out := make([]FieldValue, 0, len(byValue))
	for v, c := range byValue {
		out = append(out, FieldValue{Value: v, Count: c})
	}
	sortFieldValues(out)
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONStatus(w http.ResponseWriter, v any, status int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// writeJSONArray writes raws as a JSON array without re-marshaling anything:
// the elements are the store's cached per-entry JSON, produced by the same
// encoder (and therefore the same HTML-escaping rules) writeJSON would use.
// The output is byte-for-byte what writeJSON would have emitted for the
// equivalent []*api.Entry — including the trailing newline json.Encoder adds —
// which is what TestHandleEntriesRawJSONMatchesStructs pins down. A history
// page is several MB of entries, so skipping the round-trip through reflection
// is the difference between a page being free and being the most expensive
// thing the hub does per request.
func writeJSONArray(w http.ResponseWriter, raws [][]byte) {
	size := len("[]\n") + len(raws)
	for _, r := range raws {
		size += len(r)
	}
	b := make([]byte, 0, size)
	b = append(b, '[')
	for i, r := range raws {
		if i > 0 {
			b = append(b, ',')
		}
		b = append(b, r...)
	}
	b = append(b, ']', '\n')

	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(b)
}

// withAuth enforces the optional tokens on /api/* and the WebSocket
// endpoints. Static UI assets, /healthz and /metrics stay open (the data is
// behind /api; metrics scraping is cluster-internal). Browsers cannot set
// headers on a WebSocket, so a `Sec-WebSocket-Protocol: bearer.<token>`
// subprotocol is accepted, as is a ?token= query param (deprecated: a token in
// the URL leaks into access logs, history and Referer headers).
//
// Three token classes route by path/method (see acceptedTokens): the worker
// channel, mutations, and reads. Each optional class falls back to APIToken
// when unset, so a single-token setup behaves exactly as before.
func (s *Server) withAuth(h http.Handler) http.Handler {
	if s.apiToken == "" && s.workerToken == "" && s.adminToken == "" {
		return h
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if !strings.HasPrefix(p, "/api/") && p != "/api" && p != "/ws" && !strings.HasPrefix(p, "/ws/") {
			h.ServeHTTP(w, r)
			return
		}
		accepted := s.acceptedTokens(p, r.Method)
		if len(accepted) == 0 {
			h.ServeHTTP(w, r)
			return
		}
		got := []byte(presentedToken(r))
		for _, want := range accepted {
			if subtle.ConstantTimeCompare(got, []byte(want)) == 1 {
				h.ServeHTTP(w, r)
				return
			}
		}
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	})
}

// warnIfUnauthenticated makes an open hub loud at startup (SEC-11): a direct
// `helm install` (unlike `k8shark tap`) sets no token, and an Info-level
// auth=false is easy to miss. /metrics is never authenticated, so it isn't
// covered by any token and is called out separately.
func (s *Server) warnIfUnauthenticated() {
	if s.apiToken == "" && s.workerToken == "" && s.adminToken == "" {
		s.log.Warn("hub API is UNAUTHENTICATED: anyone who can reach this port can read all captured traffic " +
			"(/api, /ws), inject entries (/ws/worker) and start/pause capture. Set --api-token " +
			"(Helm: hub.apiToken, or install via `k8shark tap`, which generates one) and/or enable networkPolicy.")
		return
	}
	if s.apiToken == "" {
		s.log.Warn("hub reads are UNAUTHENTICATED: no --api-token, so /api GETs and the front /ws stay open " +
			"even though a worker/admin token is set")
	}
}

// acceptedTokens returns the token values granting access to this request, or
// nil for open access. Classes:
//   - /ws/worker (entry injection): the worker token alone when set — a read
//     token must not let anyone forge entries, and a compromised worker
//     credential must not read captured traffic.
//   - mutating /api calls (non-GET/HEAD, e.g. POST /api/workers/capture): the
//     admin token when set, plus a scoped proxy credential for capture POSTs.
//   - reads (/api GETs, the front /ws): the API token, plus the admin token
//     (an admin can read; a worker cannot). No API token = reads stay open.
func (s *Server) acceptedTokens(path, method string) []string {
	switch {
	case path == "/ws/worker" || strings.HasPrefix(path, "/ws/worker/"):
		if s.workerToken != "" {
			return []string{s.workerToken}
		}
	case method != http.MethodGet && method != http.MethodHead && strings.HasPrefix(path, "/api"):
		if admin := cmp.Or(s.adminToken, s.apiToken); admin != "" {
			if method == http.MethodPost && s.captureToken != "" {
				switch path {
				case "/api/workers/capture", "/api/capture/session/start", "/api/capture/session/stop":
					return []string{admin, s.captureToken}
				}
			}
			return []string{admin}
		}
	default:
		if s.apiToken == "" {
			return nil
		}
		if s.adminToken != "" {
			return []string{s.apiToken, s.adminToken}
		}
	}
	if s.apiToken == "" {
		return nil
	}
	return []string{s.apiToken}
}

// presentedToken extracts the client's credential: `Authorization: Bearer`
// wins, then the `bearer.<token>` WS subprotocol, then ?token= (deprecated).
func presentedToken(r *http.Request) string {
	if auth := r.Header.Get("Authorization"); strings.HasPrefix(auth, "Bearer ") {
		return strings.TrimPrefix(auth, "Bearer ")
	}
	if proto := wsBearerProtocol(r); proto != "" {
		return strings.TrimPrefix(proto, wsBearerPrefix)
	}
	return r.URL.Query().Get("token")
}

// wsBearerPrefix marks the WebSocket subprotocol entry that carries the API
// token for browser clients (which cannot set an Authorization header on a
// WebSocket): `Sec-WebSocket-Protocol: bearer.<token>`.
const wsBearerPrefix = "bearer."

// wsBearerProtocol returns the full `bearer.<token>` entry from the request's
// Sec-WebSocket-Protocol list, or "" if none. The full entry (not just the
// token) is returned so upgrade handlers can echo it back as the selected
// subprotocol — browsers fail the connection when a requested subprotocol
// isn't acknowledged by the server.
func wsBearerProtocol(r *http.Request) string {
	for _, part := range strings.Split(r.Header.Get("Sec-WebSocket-Protocol"), ",") {
		if part = strings.TrimSpace(part); strings.HasPrefix(part, wsBearerPrefix) {
			return part
		}
	}
	return ""
}

// wsUpgradeHeader builds the response header for a WebSocket upgrade: when the
// client authenticated via the bearer subprotocol, it must be echoed as the
// selected one or browsers abort the freshly-opened connection.
func wsUpgradeHeader(r *http.Request) http.Header {
	if proto := wsBearerProtocol(r); proto != "" {
		return http.Header{"Sec-WebSocket-Protocol": {proto}}
	}
	return nil
}

// originAllowed reports whether a browser Origin may reach the API: same-origin
// (Origin host equals the request Host, the case for the nginx front, the vite
// dev proxy and a direct port-forward) or listed in --allow-origin. Requests
// without an Origin header — curl, workers, the MCP — always
// pass; this guards browsers, whose cross-site requests can't drop the header.
func (s *Server) originAllowed(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	if u, err := url.Parse(origin); err == nil && strings.EqualFold(u.Host, r.Host) {
		return true
	}
	for _, allowed := range s.allowOrigins {
		if allowed == "*" {
			continue
		}
		if strings.EqualFold(strings.TrimRight(allowed, "/"), strings.TrimRight(origin, "/")) {
			return true
		}
	}
	return false
}

// withCORS emits CORS headers only for allowed origins (echoing the origin,
// never a wildcard), so a random web page can't read API responses from an
// operator's port-forwarded hub. Same-origin requests don't need CORS headers
// but get them anyway (harmless); disallowed origins get none, which makes the
// browser block the response.
func (s *Server) withCORS(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if origin := r.Header.Get("Origin"); origin != "" && s.originAllowed(r) {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Vary", "Origin")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if crossSiteMutation(r, s.originAllowed) {
			http.Error(w, "cross-origin request refused", http.StatusForbidden)
			return
		}
		h.ServeHTTP(w, r)
	})
}

// crossSiteMutation reports a state-changing /api call (anything but
// GET/HEAD/OPTIONS) sent by a browser on behalf of another site (SEC-12).
// CORS headers only stop a page from READING a response: a "simple"
// cross-origin POST (text/plain, no preflight) still executes, so without a
// token any page open in the operator's browser during a port-forward could
// pause or start capture cluster-wide. Browsers always attach Origin to a
// cross-origin POST; Sec-Fetch-Site covers the rare ones that send
// "Origin: null" or none at all. Non-browser clients (curl, MCP) send
// neither and pass.
func crossSiteMutation(r *http.Request, originAllowed func(*http.Request) bool) bool {
	if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
		return false
	}
	if !strings.HasPrefix(r.URL.Path, "/api/") {
		return false
	}
	if r.Header.Get("Origin") != "" {
		return !originAllowed(r)
	}
	return r.Header.Get("Sec-Fetch-Site") == "cross-site"
}
