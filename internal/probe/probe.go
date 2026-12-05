// Package probe implements the runner for a manual connectivity check: a bounded,
// operator-authorized ladder (DNS → TCP → TLS → HTTP) run against exactly one
// allowlisted Kubernetes Service port, measured from the hub's own vantage.
// The HTTP stage is plaintext only (it is not sent over the TLS stage's
// connection), so a run may select tls or http but not both.
// The hub does not expose the runner yet. Integration must enforce admin
// authentication and audit every run.
//
// The design rules this package exists to enforce:
//
//   - Identity, not addresses. A target is namespace + Service name + Service
//     port. Addresses are resolved from the cluster's own Service object and
//     validated before use; users and captured traffic never supply a host.
//   - Fail closed. Unsafe or unknown configuration (empty allowlist or invalid
//     entries) prevents construction, and every stage either
//     observed an answer, failed, or was not attempted — never guessed.
//   - Bounded. One target per run, one run at a time, per-stage and total
//     timeouts, a cooldown between runs. A probe must not become a scanner.
//   - Honest vantage. A Result describes connectivity as seen from the hub
//     pod only; the standing warning travels with it.
package probe

import (
	"fmt"
	"time"
)

// Target is the single explicitly selected Kubernetes Service port a run is
// about. It is identity-based by design: namespace + Service name + Service
// port. Addresses are never part of the selection — they are resolved from
// the cluster's own Service object and validated before use, never supplied
// by users or taken from captured traffic.
type Target struct {
	Namespace string `json:"namespace"`
	Service   string `json:"service"`
	Port      int    `json:"port"` // the Service's port, 1–65535
}

// String renders the selection the way an operator would recognize it.
func (t Target) String() string {
	return fmt.Sprintf("%s/%s:%d", t.Namespace, t.Service, t.Port)
}

// ResolvedTarget is what the cluster's Service object declared for the
// target: the exact address and name the ladder is allowed to use. It is
// reported with every run so an operator can see what was actually probed.
type ResolvedTarget struct {
	ClusterIP string `json:"clusterIP"`
	// FQDN is the Service's in-cluster DNS name (<svc>.<ns>.svc.<domain>),
	// empty when no trusted cluster domain is configured. It is used as the
	// TLS verification name and the DNS-stage query name — never as a dial
	// target.
	FQDN string `json:"fqdn,omitempty"`
	Port int    `json:"port"`
}

// Stage is one step of the connectivity ladder, in canonical order.
type Stage string

const (
	StageDNS  Stage = "dns"
	StageTCP  Stage = "tcp"
	StageTLS  Stage = "tls"
	StageHTTP Stage = "http"
)

// AllStages is the canonical ladder order. Results always report stages in
// this order, whether selected, attempted or not.
var AllStages = []Stage{StageDNS, StageTCP, StageTLS, StageHTTP}

// ParseStage maps a request's stage name to a Stage. Unknown names are
// rejected by the caller, never defaulted.
func ParseStage(name string) (Stage, bool) {
	switch Stage(name) {
	case StageDNS, StageTCP, StageTLS, StageHTTP:
		return Stage(name), true
	}
	return "", false
}

// StageStatus is what happened at a stage. not_attempted is the zero value
// so an unset status can never overclaim: a stage with no recorded outcome
// was not measured.
type StageStatus string

const (
	// StageNotAttempted means the stage never ran — it was not selected, the
	// ladder terminated at an earlier failed stage, or the stage cannot run
	// with the current configuration. It is not a failure and carries no
	// timing.
	StageNotAttempted StageStatus = "not_attempted"
	// StageObserved means the check ran and got an answer. It is a
	// connectivity fact, not a verdict on the application behind it: an
	// HTTP 503 is still observed (the path worked).
	StageObserved StageStatus = "observed"
	// StageFailed means the check ran and did not get an answer. The
	// underlying cause is reported separately and may be unknown.
	StageFailed StageStatus = "failed"
)

// Cause classifies why a failed stage failed, as far as the observation
// actually establishes. unknown is the default: a failed check without an
// established cause stays unknown. Nothing here names a root cause (policy
// drop, Service down, …) that the observation did not show — those belong
// to other evidence, not to a connectivity probe.
type Cause string

const (
	CauseUnknown           Cause = "unknown"
	CauseNameResolution    Cause = "name_resolution"
	CauseConnectionRefused Cause = "connection_refused"
	CauseTimeout           Cause = "timeout"
	CauseHandshake         Cause = "handshake"
	CauseInvalidResponse   Cause = "invalid_response"
)

// Vantage identifies the hub itself — the vantage point a Result was measured
// from. Unknown is true when the runtime could not establish this identity;
// the fields then stay empty and nothing is invented to fill them.
type Vantage struct {
	Pod       string `json:"pod,omitempty"`
	Node      string `json:"node,omitempty"`
	Namespace string `json:"namespace,omitempty"`
	Unknown   bool   `json:"unknown,omitempty"`
}

// VantageWarning travels with every Result. It states what a probe result
// cannot prove, so a consumer can never read a Result as a cluster-wide
// claim: connectivity was measured from the hub's vantage and says nothing
// about another workload's path.
const VantageWarning = "Measured from the k8shark hub's own vantage point " +
	"(see vantage). This describes connectivity as seen from the hub pod only; " +
	"it cannot establish the network path of a different workload, pod, node or " +
	"namespace, whose DNS answers, policies and routes may differ."

// StageResult is one stage as recorded in a Result.
type StageResult struct {
	Stage Stage `json:"stage"`
	// Status is observed, failed or not_attempted.
	Status StageStatus `json:"status"`
	// ElapsedMs is the measured duration of the check, 0 when the stage was
	// not attempted or nothing was measured.
	ElapsedMs int64 `json:"elapsedMs,omitempty"`
	// Cause is set when Status is failed; unknown when the observation did
	// not establish why.
	Cause Cause `json:"cause,omitempty"`
	// Detail is a short factual note from the observation (bounded), or the
	// reason a stage was never attempted. It never states a root cause the
	// measurement did not show.
	Detail string `json:"detail,omitempty"`
}

// Result states of a run. The run state says whether the ladder could run at
// all; the stage statuses say what it observed.
const (
	// StateOK means the run executed: the target resolved to a probeable
	// Service and the selected stages were attempted (some may have failed —
	// that is what the stages report, not the state).
	StateOK State = "ok"
	// StateInvalid means the request named a malformed target or stages;
	// nothing was looked up or dialed.
	StateInvalid State = "invalid"
	// StateDenied means the target is not in the operator allowlist; nothing
	// was looked up or dialed.
	StateDenied State = "denied"
	// StateUnavailable means the hub could not resolve the target at all
	// (not in a cluster, Kubernetes API unreachable).
	StateUnavailable State = "unavailable"
	// StateUnprobeable means the target does not resolve to a probeable
	// Service: it does not exist, or it is not an ordinary selector-backed
	// ClusterIP Service with the declared TCP port (this MVP probes only
	// those).
	StateUnprobeable State = "unprobeable"
	// StateBusy means the request was rejected because a run is already in
	// progress or the cooldown has not elapsed; nothing was looked up or
	// dialed.
	StateBusy State = "busy"
)

// State is the outcome of the run itself, distinct from the stage statuses.
type State string

// Result is the outcome of one run against one validated Target. Stages
// always holds the full ladder in canonical order, so a consumer can see
// what was checked, what failed and what was never attempted. State carries
// the run-level outcome; Error the reason when the ladder could not run.
type Result struct {
	Target    Target          `json:"target"`
	Resolved  *ResolvedTarget `json:"resolved,omitempty"`
	State     State           `json:"state"`
	Error     string          `json:"error,omitempty"`
	StartedAt time.Time       `json:"startedAt"`
	ElapsedMs int64           `json:"elapsedMs"`
	Vantage   Vantage         `json:"vantage"`
	Warning   string          `json:"warning"`
	Stages    []StageResult   `json:"stages"`
	// Complete is true only when every selected stage was attempted and
	// observed. false means the run did not fully verify the selection —
	// a stage failed, was skipped for configuration, or the ladder never
	// ran; the stages carry the detail.
	Complete bool `json:"complete"`
}

// notAttempted builds the placeholder for a stage that never ran.
func notAttempted(s Stage, detail string) StageResult {
	return StageResult{Stage: s, Status: StageNotAttempted, Detail: detail}
}
