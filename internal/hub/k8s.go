package hub

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pablocolson/k8shark/pkg/api"
)

const (
	saTokenPath = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	saCAPath    = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
	// enrichInterval is how often the IP -> identity map is rebuilt.
	enrichInterval = 20 * time.Second
	// maxPendingResolve bounds the catch-up registry (see trackPending) so a
	// steady stream of external / never-cluster IPs can't grow it without limit;
	// past this the oldest record is dropped, being the first the ring evicts.
	maxPendingResolve = 8192
	// maxPendingAge is how long an entry waits for its IP to be listed before it
	// is given up on (an external IP never enters byIP).
	maxPendingAge = 2 * time.Minute
	// correctionBurst is how many late corrections are applied before pausing
	// for one fan-out window, so a large catch-up doesn't become one giant frame.
	correctionBurst = 256
)

// pendingResolve is the catch-up record of one buffered entry with a bare
// endpoint IP. It names the entry instead of pointing at it, so the registry
// never keeps an entry alive after the ring dropped it.
type pendingResolve struct {
	id    string
	seq   int64
	ips   [2]string // unresolved source / destination IP; "" once not awaited
	since time.Time
}

// ref is the resolved k8s identity behind an IP (a pod or a service).
type ref struct {
	name      string
	namespace string
	pod       bool
	// workload is the owning controller (Deployment/StatefulSet/...): a stable
	// label where name churns with every pod restart. For services it is the
	// service name itself.
	workload string
}

// resolver maps pod/service IPs to their k8s identity by periodically listing
// the in-cluster API, so captured endpoints show a workload name instead of a
// bare IP. It is dependency-free (no client-go): it reads the mounted
// service-account token/CA and polls the REST API (the same hand-rolled style
// as internal/mcp). When not running in a cluster (no token) it is a no-op, so
// the hub still runs in local dev — endpoints simply keep their ip:port.
type resolver struct {
	tokenFile string
	log       *slog.Logger
	api       string
	token     string
	client    *http.Client

	// byIP is the IP -> identity snapshot. It is only ever *replaced* wholesale
	// by refresh (never mutated in place, so a reader can safely keep reading
	// the map it loaded), which makes an atomic pointer swap the exact fit: the
	// two RWMutex RLocks enrich() used to take per entry — on the path every
	// captured packet's entry crosses — become two atomic loads with no
	// cross-core cacheline ping-pong between concurrent worker connections.
	byIP atomic.Pointer[map[string]ref]

	// pmu guards pending, and nothing else: catch-up bookkeeping must never
	// contend with the hot enrich() path (which now reads byIP lock-free).
	pmu sync.Mutex
	// pending is the catch-up registry, oldest first: entries whose endpoint IP
	// wasn't known at ingest, so a later refresh can name them once the resolver
	// learns the mapping (e.g. a pod listed after the entry was captured). See
	// trackPending / retryPending.
	pending []pendingResolve

	// onResolved, when non-nil, is told that an endpoint IP of the buffered
	// entry (id, seq) can now be named. The hub applies the correction through
	// store.update, copy-on-write (see Server.applyLateEnrichment).
	onResolved func(id string, seq int64)
	// retained, when non-nil, reports whether the ring still holds (id, seq).
	retained func(id string, seq int64) bool
	// now is the clock behind pendingResolve.since; nil means time.Now.
	now func() time.Time

	// refreshFailures counts refresh() cycles that gave up without updating
	// byIP (a failed/partial API call — see refresh), exposed via /metrics so
	// a broken RBAC binding shows up as a rising counter instead of silently
	// stale enrichment.
	refreshFailures atomic.Int64

	// resolvedLate counts endpoints the catch-up re-resolved after their
	// pod/service became known post-ingest (see retryPending).
	resolvedLate atomic.Int64

	// active, when set, gates the periodic re-list: while it reports false
	// (on-demand capture stopped, nothing being captured) the hub stops
	// listing every pod and service in the cluster. wake triggers an
	// immediate refresh when capture resumes. Nil active = always refresh.
	active func() bool
	wake   chan struct{}
}

// kick asks run for an immediate refresh (non-blocking, coalesced).
func (r *resolver) kick() {
	select {
	case r.wake <- struct{}{}:
	default:
	}
}

func newResolver(log *slog.Logger) *resolver {
	r := &resolver{log: log, wake: make(chan struct{}, 1)}
	r.setByIP(map[string]ref{})
	host, port := os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT")
	token, err := os.ReadFile(saTokenPath)
	if host == "" || err != nil {
		return r // not in-cluster: enrichment stays disabled
	}
	if port == "" {
		port = "443"
	}
	pool := x509.NewCertPool()
	if ca, caErr := os.ReadFile(saCAPath); caErr == nil {
		pool.AppendCertsFromPEM(ca)
	}
	r.api = "https://" + net.JoinHostPort(host, port)
	r.token = string(token)
	r.tokenFile = saTokenPath
	r.client = &http.Client{
		Timeout:   10 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}},
	}
	return r
}

func (r *resolver) enabled() bool { return r.client != nil }

// failures returns the count of refresh cycles that gave up without updating
// byIP, since process start.
func (r *resolver) failures() int64 { return r.refreshFailures.Load() }

// lateResolved returns how many buffered entries the catch-up registry has
// re-resolved after their pod/service became known post-ingest, since start.
func (r *resolver) lateResolved() int64 { return r.resolvedLate.Load() }

// run rebuilds the IP map every enrichInterval until ctx is cancelled. A no-op
// when the resolver is disabled (not in a cluster).
func (r *resolver) run(ctx context.Context) {
	if !r.enabled() {
		r.log.Info("k8s endpoint enrichment disabled (not running in-cluster)")
		return
	}
	r.log.Info("k8s endpoint enrichment enabled")
	isActive := func() bool { return r.active == nil || r.active() }
	if isActive() {
		r.refresh(ctx)
	}
	t := time.NewTicker(enrichInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if isActive() {
				r.refresh(ctx)
			}
		case <-r.wake:
			if isActive() {
				r.refresh(ctx)
			}
		}
	}
}

// refresh rebuilds byIP from a pods list plus a services list. On a failed or
// empty refresh it keeps the previous map rather than blanking enrichment.
//
// This is a full periodic re-list, not an incremental watch. The ROADMAP (HUB-6)
// also floats moving to the streaming watch API (?watch=true&resourceVersion=N)
// for near-zero resolution latency; that is deliberately deferred here as a much
// larger change (streaming event decode, bookmark/resourceVersion tracking,
// 410-Gone resync, and a watch goroutine per resource kind) that would not be a
// safe single-file edit. The periodic list stays as the map's source of truth;
// the catch-up registry (retryPending) closes the narrower gap the watch was
// meant to help — entries already buffered when their pod was still unknown.
func (r *resolver) refresh(ctx context.Context) {
	m := r.listPods(ctx, r.listReplicaSetOwners(ctx))
	if m == nil {
		r.refreshFailures.Add(1)
		return // request failed; keep the previous map
	}
	// Services fill ClusterIP gaps; pods win on any overlap (disjoint in practice).
	for ip, rf := range r.listServices(ctx) {
		if _, ok := m[ip]; !ok {
			m[ip] = rf
		}
	}
	r.setByIP(m)
	// Now that the map is fresh, re-run enrichment for entries that were bare at
	// ingest — a pod created between two refreshes is resolvable from this point.
	late := r.retryPending()
	r.log.Debug("k8s enrichment refreshed", "endpoints", len(m), "lateResolved", late)
}

// get performs an authenticated GET and decodes the JSON body into out. accept
// overrides the Accept header when non-empty (see metadataOnlyAccept).
func (r *resolver) get(ctx context.Context, path, accept string, out any) bool {
	if _, err := r.getJSON(ctx, path, accept, out); err != nil {
		r.log.Warn("k8s enrichment GET failed", "path", path, "err", err)
		return false
	}
	return true
}

func (r *resolver) getJSON(ctx context.Context, path, accept string, out any) (int, error) {
	token, err := serviceAccountToken(r.tokenFile, r.token)
	if err != nil {
		return 0, err
	}
	return r.getBody(ctx, path, accept, token, func(body io.Reader) error {
		return json.NewDecoder(body).Decode(out)
	})
}

func (r *resolver) getScopeJSON(ctx context.Context, path string, out any) (int, error) {
	token, err := serviceAccountToken(r.tokenFile, r.token)
	if err != nil {
		return 0, err
	}
	return r.getBody(ctx, path, "", token, func(body io.Reader) error {
		const limit = 32 << 20
		bounded := &io.LimitedReader{R: body, N: limit + 1}
		dec := json.NewDecoder(bounded)
		if err := dec.Decode(out); err != nil {
			return err
		}
		if dec.Decode(new(any)) != io.EOF || bounded.N == 0 {
			return fmt.Errorf("invalid or oversized pod inventory page")
		}
		return nil
	})
}

// serviceAccountToken reads the current projected token on each request. A
// configured but unreadable file must not fall back to a stale token.
func serviceAccountToken(path, fallback string) (string, error) {
	if path == "" {
		return fallback, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

// getBody calls read only for a successful response and closes the body afterward.
func (r *resolver) getBody(ctx context.Context, path, accept, token string, read func(io.Reader) error) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.api+path, nil)
	if err != nil {
		return 0, err
	}
	if accept == "" {
		accept = "application/json"
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", accept)
	resp, err := r.client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return resp.StatusCode, read(resp.Body)
}

// listPageSize bounds each list request so a big cluster is fetched in pages
// instead of one giant response.
const listPageSize = 500

// objMeta is the metadata subset the resolver reads off any listed object.
type objMeta struct {
	Name            string `json:"name"`
	Namespace       string `json:"namespace"`
	OwnerReferences []struct {
		Kind string `json:"kind"`
		Name string `json:"name"`
	} `json:"ownerReferences"`
}

// metadataOnlyAccept asks the apiserver to convert the response to a
// PartialObjectMetadataList — every item reduced to its ObjectMeta. The
// resolver decodes nothing but metadata (name/namespace/ownerReferences), yet a
// plain list ships each object's full spec: for ReplicaSets that means the
// entire embedded pod template on every object, megabytes per refresh cycle in
// a cluster with a few hundred of them. The trailing application/json keeps the
// full object as a fallback for an apiserver that won't do the conversion —
// both shapes decode identically here, since objMeta only ever reads
// "metadata" and the list envelope is the same either way.
const metadataOnlyAccept = "application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1,application/json"

// listAll GETs a paginated list endpoint, following the continue token, and
// returns every item. accept, when non-empty, overrides the Accept header. ok
// is false when any page failed (callers then keep their previous state rather
// than working from a partial list).
func listAll[T any](ctx context.Context, r *resolver, path, accept string) (items []T, ok bool) {
	items, _, err := listSelected[T](ctx, r, path, accept, "")
	if err != nil {
		r.log.Warn("k8s enrichment list failed", "path", path, "err", err)
	}
	return items, err == nil
}

func listSelected[T any](ctx context.Context, r *resolver, path, accept, selector string) (items []T, status int, err error) {
	var page struct {
		Metadata struct {
			Continue string `json:"continue"`
		} `json:"metadata"`
		Items []T `json:"items"`
	}
	cont := ""
	for {
		u := path + "?limit=" + strconv.Itoa(listPageSize)
		if selector != "" {
			u += "&labelSelector=" + url.QueryEscape(selector)
		}
		if cont == "" {
			// resourceVersion=0 means "any version you already have": the
			// apiserver serves the first page straight from its watch cache
			// instead of doing a quorum read against etcd. Three of those every
			// enrichInterval, per hub, is real etcd load for data that is
			// allowed to be a moment stale (a missed pod is picked up by the
			// next cycle, or by the catch-up registry). It is only valid on the
			// first page — passing it alongside a continue token is rejected
			// with 400, since the token already pins the resource version.
			u += "&resourceVersion=0"
		} else {
			u += "&continue=" + url.QueryEscape(cont)
		}
		page.Metadata.Continue = ""
		page.Items = nil
		if status, err := r.getJSON(ctx, u, accept, &page); err != nil {
			return nil, status, err
		}
		items = append(items, page.Items...)
		if page.Metadata.Continue == "" {
			return items, http.StatusOK, nil
		}
		cont = page.Metadata.Continue
	}
}

// listReplicaSetOwners maps "namespace/replicaset-name" to the owning
// Deployment's name, so pods resolve to the stable Deployment rather than a
// hash-suffixed ReplicaSet. Best effort: on failure workloadOf falls back to
// stripping the pod-template hash off the ReplicaSet name.
func (r *resolver) listReplicaSetOwners(ctx context.Context) map[string]string {
	type rs struct {
		Metadata objMeta `json:"metadata"`
	}
	items, ok := listAll[rs](ctx, r, "/apis/apps/v1/replicasets", metadataOnlyAccept)
	if !ok {
		return nil
	}
	m := make(map[string]string, len(items))
	for _, it := range items {
		for _, o := range it.Metadata.OwnerReferences {
			if o.Kind == "Deployment" {
				m[it.Metadata.Namespace+"/"+it.Metadata.Name] = o.Name
				break
			}
		}
	}
	return m
}

// workloadOf resolves a pod's owning controller name. rsOwners may be nil.
func workloadOf(meta objMeta, rsOwners map[string]string) string {
	for _, o := range meta.OwnerReferences {
		switch o.Kind {
		case "ReplicaSet":
			if d, ok := rsOwners[meta.Namespace+"/"+o.Name]; ok {
				return d
			}
			// ReplicaSet names are "<deployment>-<pod-template-hash>"; stripping
			// the last segment recovers the Deployment when the RS list failed.
			if i := strings.LastIndexByte(o.Name, '-'); i > 0 {
				return o.Name[:i]
			}
			return o.Name
		case "StatefulSet", "DaemonSet", "Job":
			return o.Name
		}
	}
	return meta.Name // bare pod: the pod is its own workload
}

func (r *resolver) listPods(ctx context.Context, rsOwners map[string]string) map[string]ref {
	type pod struct {
		Metadata objMeta `json:"metadata"`
		Spec     struct {
			HostNetwork bool `json:"hostNetwork"`
		} `json:"spec"`
		Status struct {
			PodIP  string `json:"podIP"`
			PodIPs []struct {
				IP string `json:"ip"`
			} `json:"podIPs"`
		} `json:"status"`
	}
	items, ok := listAll[pod](ctx, r, "/api/v1/pods", "")
	if !ok {
		return nil
	}
	m := make(map[string]ref, len(items))
	for _, p := range items {
		if p.Spec.HostNetwork {
			continue // shares the node IP — ambiguous, skip
		}
		rf := ref{
			name:      p.Metadata.Name,
			namespace: p.Metadata.Namespace,
			workload:  workloadOf(p.Metadata, rsOwners),
			pod:       true,
		}
		if p.Status.PodIP != "" {
			m[p.Status.PodIP] = rf
		}
		for _, ip := range p.Status.PodIPs {
			if ip.IP != "" {
				m[ip.IP] = rf
			}
		}
	}
	return m
}

func (r *resolver) listServices(ctx context.Context) map[string]ref {
	type svc struct {
		Metadata objMeta `json:"metadata"`
		Spec     struct {
			ClusterIP  string   `json:"clusterIP"`
			ClusterIPs []string `json:"clusterIPs"`
		} `json:"spec"`
	}
	items, ok := listAll[svc](ctx, r, "/api/v1/services", "")
	if !ok {
		return nil
	}
	m := make(map[string]ref, len(items))
	for _, s := range items {
		rf := ref{name: s.Metadata.Name, namespace: s.Metadata.Namespace, workload: s.Metadata.Name}
		for _, ip := range append(s.Spec.ClusterIPs, s.Spec.ClusterIP) {
			if ip != "" && ip != "None" {
				m[ip] = rf
			}
		}
	}
	return m
}

// enrichEndpoints fills Name/Namespace/Workload on the entry's endpoints from
// the IP map, when known and not already set. Safe to call when disabled.
func (r *resolver) enrichEndpoints(e *api.Entry) {
	if e == nil || !r.enabled() {
		return
	}
	r.enrichEndpoint(&e.Source)
	r.enrichEndpoint(&e.Destination)
}

// setByIP publishes a freshly built IP map. The previous snapshot stays valid
// for any reader still holding it — nothing mutates a published map.
func (r *resolver) setByIP(m map[string]ref) { r.byIP.Store(&m) }

// ipRef looks ip up in the current snapshot.
func (r *resolver) ipRef(ip string) (ref, bool) {
	m := r.byIP.Load()
	if m == nil {
		return ref{}, false // never published (zero-value resolver in a test)
	}
	rf, ok := (*m)[ip]
	return rf, ok
}

func (r *resolver) enrichEndpoint(ep *api.Endpoint) {
	if ep.IP == "" {
		return
	}
	rf, ok := r.ipRef(ep.IP)
	if !ok {
		return
	}
	if ep.Name == "" {
		ep.Name = rf.name
	}
	if ep.Namespace == "" {
		ep.Namespace = rf.namespace
	}
	if ep.Workload == "" {
		ep.Workload = rf.workload
	}
}

// endpointUnresolved reports whether ep carries an IP the resolver could still
// put a name to (an IP is set but no name was filled). External IPs also match —
// they simply never become resolvable, and the attempts cap ages them out of
// the registry.
func endpointUnresolved(ep *api.Endpoint) bool {
	return ep.IP != "" && ep.Name == ""
}

// unresolvedIPs returns the source and destination IPs of e that still have no
// name, "" for a side that needs nothing.
func unresolvedIPs(e *api.Entry) (ips [2]string) {
	if endpointUnresolved(&e.Source) {
		ips[0] = e.Source.IP
	}
	if endpointUnresolved(&e.Destination) {
		ips[1] = e.Destination.IP
	}
	return ips
}

func (r *resolver) clock() time.Time {
	if r.now != nil {
		return r.now()
	}
	return time.Now()
}

// trackPending records e in the catch-up registry when it still has a bare
// endpoint IP. Called once per entry, after store.add assigned its Seq.
func (r *resolver) trackPending(e *api.Entry) {
	// Checked *before* taking pmu, which is the only exclusive lock this adds to
	// the ingest path: in a cluster with working enrichment the overwhelming
	// majority of entries resolve at ingest and return right here.
	ips := unresolvedIPs(e)
	if ips == [2]string{} {
		return
	}
	rec := pendingResolve{id: e.ID, seq: e.Seq, ips: ips, since: r.clock()}
	r.pmu.Lock()
	defer r.pmu.Unlock()
	r.pending = capPending(append(r.pending, rec))
}

// capPending drops the oldest records past maxPendingResolve.
func capPending(p []pendingResolve) []pendingResolve {
	if over := len(p) - maxPendingResolve; over > 0 {
		clear(p[:over]) // release the strings before the array is reallocated
		return p[over:]
	}
	return p
}

// retryPending checks every tracked IP against the freshly rebuilt byIP map and
// returns how many entries gained a name this cycle. Records are dropped once
// nothing is left to resolve, once the ring no longer holds the entry, or after
// maxPendingAge.
func (r *resolver) retryPending() int {
	// Take the registry over: ingest appends to a fresh one meanwhile.
	r.pmu.Lock()
	pending := r.pending
	r.pending = nil
	r.pmu.Unlock()
	if len(pending) == 0 {
		return 0
	}

	now := r.clock()
	resolved := 0
	keep := make([]pendingResolve, 0, len(pending))
	for _, p := range pending {
		if r.retained != nil && !r.retained(p.id, p.seq) {
			continue
		}
		found := false
		for i, ip := range p.ips {
			if _, ok := r.ipRef(ip); ip != "" && ok {
				p.ips[i], found = "", true
			}
		}
		if found {
			resolved++
			r.resolvedLate.Add(1)
			if r.onResolved != nil {
				r.onResolved(p.id, p.seq)
				if resolved%correctionBurst == 0 {
					time.Sleep(broadcastFlushInterval)
				}
			}
		}
		if p.ips != [2]string{} && now.Sub(p.since) < maxPendingAge {
			keep = append(keep, p)
		}
	}

	r.pmu.Lock()
	r.pending = capPending(append(keep, r.pending...))
	r.pmu.Unlock()
	return resolved
}
