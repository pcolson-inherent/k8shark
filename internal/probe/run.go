package probe

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// httpMethod and httpPath are the fixed request the http stage sends. There is
// no way to vary them: a probe is a reachability check, never a way to drive
// an application with caller-chosen methods or paths.
const (
	httpMethod = http.MethodGet
	httpPath   = "/"
)

// ErrServiceNotFound is returned by a ServiceLookup when the cluster answers
// definitively that the Service does not exist (HTTP 404). It is distinct
// from a lookup failure (API unreachable, not in cluster): the target is
// resolved, and the answer is "there is nothing there".
var ErrServiceNotFound = errors.New("service not found")

// ServicePort is one port declared on a Service.
type ServicePort struct {
	Name     string
	Port     int32
	Protocol string // "TCP", "UDP", "SCTP"; empty means TCP (Kubernetes default)
}

// ServiceInfo is the subset of a Service object the probe validates against.
// Everything in it comes from the cluster's own Service object — never from
// the request, captured traffic or any other source.
type ServiceInfo struct {
	Type       string            // spec.type; "" means ClusterIP (Kubernetes default)
	ClusterIP  string            // spec.clusterIP ("None" for headless)
	ClusterIPs []string          // spec.clusterIPs (dual-stack families)
	Selector   map[string]string // spec.selector; empty means not selector-backed
	Ports      []ServicePort     // spec.ports
}

// ServiceLookup resolves exactly one namespace/Service from the cluster's own
// API. It is injected: the hub wires it to the in-cluster Kubernetes API with
// the hub's read-only ServiceAccount (services get/list). Returning an error
// means the lookup itself failed; returning ErrServiceNotFound means the
// Service does not exist. Either way no address is invented.
type ServiceLookup func(ctx context.Context, t Target) (ServiceInfo, error)

// DialFunc opens one connection, bounded by ctx. Injected for tests; the
// default dials with context so a deadline or a disconnected client aborts it.
type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// DNSLookupFunc resolves one absolute DNS name. Injected for tests; the
// default uses the system resolver. The name is always the Service FQDN built
// from the configured trusted cluster domain — never a caller-supplied name,
// and never resolved through search-suffix expansion (the answer is compared
// against the validated ClusterIP, so a surprise fails the stage instead of
// redirecting the run somewhere else).
type DNSLookupFunc func(ctx context.Context, name string) ([]string, error)

// HTTPGetFunc performs the fixed HTTP check against "http://<address>" and
// returns the response status. Injected for tests; the default sends one GET
// httpPath with no redirects, no proxy and no body retention. The http stage
// is plaintext only: it never runs over the tls stage's connection, which is
// why the two cannot be selected together (see normalizeStages).
type HTTPGetFunc func(ctx context.Context, address, host string) (int, error)

// Runner executes allowlisted connectivity checks. One Runner enforces one
// run at a time cluster-hub-wide, with a cooldown between runs and hard
// per-stage/total deadlines. Construct with NewRunner; the zero value is
// unusable.
type Runner struct {
	opts    Options // normalized
	allow   map[Target]struct{}
	lookup  ServiceLookup
	dial    DialFunc
	dns     DNSLookupFunc
	httpGet HTTPGetFunc
	vantage Vantage

	mu      sync.Mutex
	running bool
	lastRun time.Time
	// now is the clock behind the cooldown; nil means time.Now.
	now func() time.Time
}

// NewRunner validates the options and builds a Runner. It fails closed: an
// invalid configuration (empty allowlist behind Enabled, malformed entries,
// malformed cluster domain, inconsistent bounds) is an error, never a
// silently disabled or widened probe. lookup must be non-nil.
func NewRunner(log *slog.Logger, opts Options, lookup ServiceLookup) (*Runner, error) {
	if err := opts.Validate(); err != nil {
		return nil, err
	}
	if !opts.Enabled {
		return nil, errors.New("probe is not enabled")
	}
	if lookup == nil {
		return nil, errors.New("probe: nil service lookup")
	}
	allow, err := parseAllowlist(opts.Allowlist)
	if err != nil {
		return nil, err
	}
	r := &Runner{
		opts:    opts.normalized(),
		allow:   allow,
		lookup:  lookup,
		vantage: vantageFromEnv(),
	}
	if r.dial == nil {
		r.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, address)
		}
	}
	if r.dns == nil {
		r.dns = func(ctx context.Context, name string) ([]string, error) {
			return net.DefaultResolver.LookupHost(ctx, name)
		}
	}
	if r.httpGet == nil {
		r.httpGet = defaultHTTPGet
	}
	log.Info("connectivity probe enabled",
		"targets", len(allow),
		"clusterDomain", orUnset(r.opts.ClusterDomain),
		"stageTimeout", r.opts.StageTimeout,
		"runTimeout", r.opts.RunTimeout,
		"cooldown", r.opts.Cooldown)
	return r, nil
}

// vantageFromEnv records what the runtime knows about its own identity. The
// pod name and namespace come from the downward API when deployed with it;
// when neither is available the vantage is honestly unknown rather than
// invented.
func vantageFromEnv() Vantage {
	v := Vantage{
		Pod:       os.Getenv("POD_NAME"),
		Namespace: os.Getenv("POD_NAMESPACE"),
	}
	if v.Pod == "" && v.Namespace == "" {
		return Vantage{Unknown: true}
	}
	return v
}

func orUnset(s string) string {
	if s == "" {
		return "(unset)"
	}
	return s
}

// Run executes one connectivity check against t with the selected stages,
// and never returns a non-nil error: every outcome — including malformed
// requests and refused runs — is a Result with a state and an explanation.
// An empty stage selection means TCP only (the minimal safe step); stages are
// reported in canonical order whether attempted or not. The run is bounded by
// the run timeout, each stage by the stage timeout, and ctx cancellation
// (client disconnect) aborts everything in flight.
func (r *Runner) Run(ctx context.Context, t Target, stages []Stage) Result {
	started := r.nowOrTimeNow()
	res := Result{
		Target:    t,
		StartedAt: started.UTC(),
		Vantage:   r.vantage,
		Warning:   VantageWarning,
		Stages:    placeholderStages("run did not execute"),
	}

	// Shape, authorization and throttling are checked before any I/O.
	if err := ValidateTarget(t); err != nil {
		res.State = StateInvalid
		res.Error = err.Error()
		return res
	}
	if _, ok := r.allow[t]; !ok {
		res.State = StateDenied
		res.Error = fmt.Sprintf("%s is not in the probe allowlist", t)
		return res
	}
	sel, err := normalizeStages(stages)
	if err != nil {
		res.State = StateInvalid
		res.Error = err.Error()
		return res
	}
	if base, ok := r.enterCooldown(started, res); !ok {
		return base
	}
	defer r.exitRun()

	runCtx, cancel := context.WithTimeout(ctx, r.opts.RunTimeout)
	defer cancel()

	info, err := r.lookup(runCtx, t)
	if err != nil {
		if errors.Is(err, ErrServiceNotFound) {
			res.State = StateUnprobeable
			res.Error = fmt.Sprintf("service %s does not exist", t)
		} else {
			res.State = StateUnavailable
			res.Error = TruncateDetail(err.Error())
		}
		res.Stages = placeholderStages("target could not be resolved")
		return res
	}
	rt, reason := validateService(t, info, r.opts.ClusterDomain)
	if reason != "" {
		res.State = StateUnprobeable
		res.Error = reason
		res.Stages = placeholderStages("target is not probeable")
		return res
	}
	res.Resolved = &rt

	// The ladder: selected stages run in canonical order; the first failed
	// stage terminates it (later stages stay honestly not_attempted); a
	// stage unavailable by configuration (dns/tls without a cluster domain)
	// is recorded and skipped without terminating.
	terminated := false
	var terminatedBy Stage
	results := make([]StageResult, 0, len(AllStages))
	for _, s := range AllStages {
		switch {
		case terminated:
			results = append(results, notAttempted(s, fmt.Sprintf("not attempted: %s stage failed", terminatedBy)))
		case !sel[s]:
			results = append(results, notAttempted(s, "not selected"))
		case (s == StageDNS || s == StageTLS) && r.opts.ClusterDomain == "":
			results = append(results, notAttempted(s, "not attempted: no trusted cluster domain configured"))
		default:
			stageCtx, stageCancel := context.WithTimeout(runCtx, r.opts.StageTimeout)
			sr := r.runStage(stageCtx, s, rt)
			stageCancel()
			if sr.Status == StageFailed {
				terminated = true
				terminatedBy = s
			}
			results = append(results, sr)
		}
	}
	res.Stages = results
	res.State = StateOK
	res.Complete = selectionFullyObserved(sel, results)
	res.ElapsedMs = elapsedMs(r.nowOrTimeNow().Sub(started))
	return res
}

// selectionFullyObserved reports whether every selected stage was attempted
// and observed — the run's completeness, which a failed or configuration-
// skipped stage breaks.
func selectionFullyObserved(sel map[Stage]bool, results []StageResult) bool {
	for _, s := range AllStages {
		if sel[s] && byStage(results, s).Status != StageObserved {
			return false
		}
	}
	return true
}

// enterCooldown enforces one run at a time and the cooldown between runs. On
// throttle it returns the base Result filled with the busy state; on success
// the run is claimed and the caller must call exitRun when it finishes.
func (r *Runner) enterCooldown(started time.Time, base Result) (Result, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.running {
		base.State = StateBusy
		base.Error = "a probe run is already in progress"
		return base, false
	}
	if !r.lastRun.IsZero() {
		if gap := started.Sub(r.lastRun); gap < r.opts.Cooldown {
			base.State = StateBusy
			base.Error = fmt.Sprintf("cooldown: next run allowed in %s", r.opts.Cooldown-gap)
			return base, false
		}
	}
	r.running = true
	r.lastRun = started
	return base, true
}

func (r *Runner) exitRun() {
	r.mu.Lock()
	r.running = false
	r.mu.Unlock()
}

func (r *Runner) nowOrTimeNow() time.Time {
	if r.now != nil {
		return r.now()
	}
	return time.Now()
}

// runStage executes one stage against the validated target and records its
// outcome. Every stage dials (or looks up) exactly the validated ClusterIP
// and the exact Service port — never the FQDN, never anything else.
func (r *Runner) runStage(ctx context.Context, s Stage, rt ResolvedTarget) StageResult {
	start := r.nowOrTimeNow()
	switch s {
	case StageDNS:
		return r.stageDNS(ctx, start, rt)
	case StageTCP:
		return r.stageTCP(ctx, start, rt)
	case StageTLS:
		return r.stageTLS(ctx, start, rt)
	case StageHTTP:
		return r.stageHTTP(ctx, start, rt)
	}
	return notAttempted(s, "unknown stage")
}

func (r *Runner) stageDNS(ctx context.Context, start time.Time, rt ResolvedTarget) StageResult {
	addrs, err := r.dns(ctx, rt.FQDN+".")
	elapsed := elapsedMs(r.nowOrTimeNow().Sub(start))
	if err != nil {
		return StageResult{Stage: StageDNS, Status: StageFailed, ElapsedMs: elapsed,
			Cause: classifyError(err), Detail: TruncateDetail(err.Error())}
	}
	if len(addrs) == 0 {
		return StageResult{Stage: StageDNS, Status: StageFailed, ElapsedMs: elapsed,
			Cause: CauseNameResolution, Detail: fmt.Sprintf("no answer for %s", rt.FQDN)}
	}
	for _, a := range addrs {
		if a == rt.ClusterIP {
			return StageResult{Stage: StageDNS, Status: StageObserved, ElapsedMs: elapsed,
				Detail: fmt.Sprintf("%s resolves to the validated ClusterIP (%d answer(s))", rt.FQDN, len(addrs))}
		}
	}
	return StageResult{Stage: StageDNS, Status: StageFailed, ElapsedMs: elapsed,
		Cause: CauseNameResolution,
		Detail: TruncateDetail(fmt.Sprintf("%s answered %s, which differs from the validated ClusterIP %s",
			rt.FQDN, strings.Join(addrs, ", "), rt.ClusterIP))}
}

func (r *Runner) stageTCP(ctx context.Context, start time.Time, rt ResolvedTarget) StageResult {
	conn, err := r.dial(ctx, "tcp", serviceAddress(rt))
	elapsed := elapsedMs(r.nowOrTimeNow().Sub(start))
	if err != nil {
		return StageResult{Stage: StageTCP, Status: StageFailed, ElapsedMs: elapsed,
			Cause: classifyError(err), Detail: TruncateDetail(err.Error())}
	}
	_ = conn.Close()
	return StageResult{Stage: StageTCP, Status: StageObserved, ElapsedMs: elapsed,
		Detail: "TCP connection established"}
}

func (r *Runner) stageTLS(ctx context.Context, start time.Time, rt ResolvedTarget) StageResult {
	conn, err := r.dial(ctx, "tcp", serviceAddress(rt))
	if err != nil {
		return StageResult{Stage: StageTLS, Status: StageFailed, ElapsedMs: elapsedMs(r.nowOrTimeNow().Sub(start)),
			Cause: classifyError(err), Detail: TruncateDetail("TCP: " + err.Error())}
	}
	// The certificate is verified against the Service's in-cluster DNS name
	// (the FQDN built from the trusted cluster domain), while the connection
	// itself goes only to the validated ClusterIP.
	tc := tls.Client(conn, &tls.Config{ServerName: rt.FQDN, MinVersion: tls.VersionTLS12})
	if err := tc.HandshakeContext(ctx); err != nil {
		_ = conn.Close()
		return StageResult{Stage: StageTLS, Status: StageFailed, ElapsedMs: elapsedMs(r.nowOrTimeNow().Sub(start)),
			Cause: classifyError(err), Detail: TruncateDetail(err.Error())}
	}
	_ = tc.Close()
	return StageResult{Stage: StageTLS, Status: StageObserved, ElapsedMs: elapsedMs(r.nowOrTimeNow().Sub(start)),
		Detail: "TLS handshake verified against " + rt.FQDN}
}

func (r *Runner) stageHTTP(ctx context.Context, start time.Time, rt ResolvedTarget) StageResult {
	status, err := r.httpGet(ctx, serviceAddress(rt), rt.FQDN)
	elapsed := elapsedMs(r.nowOrTimeNow().Sub(start))
	if err != nil {
		return StageResult{Stage: StageHTTP, Status: StageFailed, ElapsedMs: elapsed,
			Cause: classifyError(err), Detail: TruncateDetail(err.Error())}
	}
	// Any HTTP response is observed — including error statuses: the stage
	// reports connectivity, not application health.
	return StageResult{Stage: StageHTTP, Status: StageObserved, ElapsedMs: elapsed,
		Detail: fmt.Sprintf("HTTP %d", status)}
}

// serviceAddress is the only dial target a stage may use: the validated
// ClusterIP joined with the exact Service port.
func serviceAddress(rt ResolvedTarget) string {
	return net.JoinHostPort(rt.ClusterIP, strconv.Itoa(rt.Port))
}

// defaultHTTPGet performs the fixed HTTP check: one GET httpPath, no
// redirects (the first response is returned as-is), no proxy, no retained
// connections, no request body, and the response body is closed unread — no
// payload, body or header is ever retained.
func defaultHTTPGet(ctx context.Context, address, host string) (int, error) {
	client := &http.Client{
		Transport: &http.Transport{DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, err := http.NewRequestWithContext(ctx, httpMethod, "http://"+address+httpPath, nil)
	if err != nil {
		return 0, err
	}
	if host != "" {
		req.Host = host
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }() // unread: the status is the whole observation
	return resp.StatusCode, nil
}

// validateService decides whether a Service object is probeable and, when it
// is, the exact address and name the ladder may use. This MVP accepts only
// ordinary selector-backed ClusterIP Services; everything else is rejected
// with a factual reason, never guessed around.
func validateService(t Target, info ServiceInfo, domain string) (ResolvedTarget, string) {
	if info.Type != "" && info.Type != "ClusterIP" {
		return ResolvedTarget{}, fmt.Sprintf("service type %q is not supported (only ClusterIP Services are probed)", info.Type)
	}
	if len(info.Selector) == 0 {
		return ResolvedTarget{}, "service has no selector (only selector-backed Services are probed)"
	}
	ip, reason := validateServiceAddress(info)
	if reason != "" {
		return ResolvedTarget{}, reason
	}
	port, reason := validateServicePort(t, info)
	if reason != "" {
		return ResolvedTarget{}, reason
	}
	return ResolvedTarget{ClusterIP: ip, FQDN: serviceFQDN(t, domain), Port: port}, ""
}

// validateServiceAddress extracts the one address a Service may legitimately
// carry: a single valid unicast ClusterIP. Headless ("None"), missing,
// malformed, unspecified, multicast or broadcast addresses, and dual-stack
// ambiguity are all rejected.
func validateServiceAddress(info ServiceInfo) (string, string) {
	seen := make(map[string]struct{}, len(info.ClusterIPs)+1)
	var candidates []string
	for _, c := range append([]string{info.ClusterIP}, info.ClusterIPs...) {
		if c == "" {
			continue // absent field, not a candidate
		}
		if _, dup := seen[c]; dup {
			continue
		}
		seen[c] = struct{}{}
		if !validClusterIP(c) {
			return "", fmt.Sprintf("unexpected ClusterIP address %q", c)
		}
		candidates = append(candidates, c)
	}
	switch len(candidates) {
	case 0:
		return "", "service has no usable ClusterIP (headless?)"
	case 1:
		return candidates[0], ""
	default:
		return "", fmt.Sprintf("ambiguous address family: service declares %d ClusterIPs", len(candidates))
	}
}

// validateServicePort finds the exactly-one declared TCP port the target
// names. An undeclared port, or one declared more than once, is ambiguous and
// rejected — the probe never falls back to another port.
func validateServicePort(t Target, info ServiceInfo) (int, string) {
	matches := 0
	for _, p := range info.Ports {
		proto := p.Protocol
		if proto == "" {
			proto = "TCP" // Kubernetes default
		}
		if proto == "TCP" && int(p.Port) == t.Port {
			matches++
		}
	}
	switch matches {
	case 0:
		return 0, fmt.Sprintf("port %d is not declared as TCP on the service", t.Port)
	case 1:
		return t.Port, ""
	default:
		return 0, fmt.Sprintf("port %d is declared %d times (ambiguous)", t.Port, matches)
	}
}

// errTLSWithHTTP rejects a selection the ladder cannot honor: the http stage
// sends plaintext HTTP, so on an HTTPS Service tls would be observed and http
// fail, and on an HTTP Service tls would fail and http never run. Neither
// outcome describes the path, so the combination is refused up front.
var errTLSWithHTTP = errors.New("stages tls and http cannot be selected together: the http stage is plaintext only and does not run over the verified TLS connection; run them separately")

// normalizeStages turns the requested stage names into the selection set.
// An empty selection means TCP only — the minimal safe step; a stage can
// never be inferred (a plain-TCP Service is never claimed to have failed
// TLS). Duplicates collapse; order is canonicalized by the ladder itself.
// tls together with http is rejected (errTLSWithHTTP) before any lookup or
// dial.
func normalizeStages(stages []Stage) (map[Stage]bool, error) {
	if len(stages) == 0 {
		return map[Stage]bool{StageTCP: true}, nil
	}
	sel := make(map[Stage]bool, len(stages))
	for _, s := range stages {
		switch s {
		case StageDNS, StageTCP, StageTLS, StageHTTP:
		default:
			return nil, fmt.Errorf("unknown stage %q", string(s))
		}
		sel[s] = true
	}
	if sel[StageTLS] && sel[StageHTTP] {
		return nil, errTLSWithHTTP
	}
	return sel, nil
}

// classifyError maps a stage failure to the cause the observation actually
// establishes. It never names a root cause (policy drop, Service down, ...)
// the measurement did not show.
func classifyError(err error) Cause {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return CauseTimeout
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) {
		return CauseTimeout
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return CauseConnectionRefused
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		strings.Contains(err.Error(), "malformed HTTP") {
		return CauseInvalidResponse
	}
	return CauseUnknown
}

func elapsedMs(d time.Duration) int64 {
	if d < 0 {
		return 0
	}
	return d.Milliseconds()
}

// placeholderStages fills the full ladder with not_attempted records carrying
// the same reason, so a Result that never ran still shows what was never
// measured instead of claiming an empty ladder.
func placeholderStages(reason string) []StageResult {
	out := make([]StageResult, 0, len(AllStages))
	for _, s := range AllStages {
		out = append(out, notAttempted(s, reason))
	}
	return out
}

func byStage(results []StageResult, s Stage) StageResult {
	for _, sr := range results {
		if sr.Stage == s {
			return sr
		}
	}
	return notAttempted(s, "not recorded")
}
