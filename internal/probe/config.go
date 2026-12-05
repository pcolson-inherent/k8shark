package probe

import (
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Defaults applied when the operator leaves a bound at 0. They are deliberate
// floors, not tuning knobs: short enough for an interactive check, small
// enough that a probe can never turn into a scanner.
const (
	DefaultStageTimeout = 5 * time.Second
	DefaultRunTimeout   = 15 * time.Second
	DefaultCooldown     = 10 * time.Second
)

// maxDetailRunes bounds how much free text a stage may carry, so a Result
// stays small and an observation cannot smuggle in unbounded state.
const maxDetailRunes = 256

// Options configures the connectivity probe. The zero value is disabled:
// nothing is reachable until the operator explicitly enables it and lists
// the exact targets it may touch.
type Options struct {
	// Enabled permits construction of a runner with a nonempty allowlist.
	// The caller must enforce hub authentication before exposing it.
	Enabled bool
	// Allowlist names the exact namespace/Service/port tuples that may be
	// probed, as "namespace/service:port" entries. It must be nonempty when
	// Enabled: an empty allowlist disables the feature rather than widening
	// it. Anything that does not parse is a configuration error, never a
	// skipped entry.
	Allowlist []string
	// ClusterDomain is the trusted cluster DNS suffix (e.g. "cluster.local").
	// It builds the Service FQDN used by the dns and tls stages; when unset
	// those two stages are unavailable (fail closed) while tcp and http
	// still run against the validated ClusterIP.
	ClusterDomain string
	// StageTimeout bounds one stage; 0 applies DefaultStageTimeout.
	StageTimeout time.Duration
	// RunTimeout bounds the whole run, lookup included; 0 applies
	// DefaultRunTimeout. It must be at least StageTimeout.
	RunTimeout time.Duration
	// Cooldown is the minimum gap between the starts of two runs; 0 applies
	// DefaultCooldown. It bounds triggering frequency cluster-hub-wide.
	Cooldown time.Duration
}

// Validate checks the configuration and fails closed on anything unsafe or
// unknown: an empty allowlist behind Enabled, an entry that does not parse to
// an exact tuple, a malformed cluster domain, or negative bounds.
func (o Options) Validate() error {
	if !o.Enabled {
		return nil
	}
	if len(o.Allowlist) == 0 {
		return fmt.Errorf("probe is enabled but the allowlist is empty: name at least one namespace/service:port target")
	}
	for _, entry := range o.Allowlist {
		if _, err := parseAllowlistEntry(entry); err != nil {
			return err
		}
	}
	if o.ClusterDomain != "" {
		if err := validateClusterDomain(o.ClusterDomain); err != nil {
			return err
		}
	}
	for name, d := range map[string]time.Duration{
		"stage timeout": o.StageTimeout,
		"run timeout":   o.RunTimeout,
		"cooldown":      o.Cooldown,
	} {
		if d < 0 {
			return fmt.Errorf("probe %s must not be negative", name)
		}
	}
	effective := o.normalized()
	if effective.StageTimeout > effective.RunTimeout {
		return fmt.Errorf("probe stage timeout (%s) must not exceed the run timeout (%s)", effective.StageTimeout, effective.RunTimeout)
	}
	return nil
}

// normalized returns the options with default bounds and a canonical domain.
func (o Options) normalized() Options {
	if o.StageTimeout <= 0 {
		o.StageTimeout = DefaultStageTimeout
	}
	if o.RunTimeout <= 0 {
		o.RunTimeout = DefaultRunTimeout
	}
	if o.Cooldown <= 0 {
		o.Cooldown = DefaultCooldown
	}
	o.ClusterDomain = normalizeDomain(o.ClusterDomain)
	return o
}

// namePattern is the Kubernetes DNS-1123 label shape (the same rule as
// namespace and Service names), used to validate the selection. It rejects
// anything that is not a plain lowercase label — no dots, no slashes, no
// URLs, no addresses: the selection is identity, never a destination string.
var namePattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// ValidateTarget checks that a selection names exactly one existing-shaped
// Service port: a DNS-1123 namespace, a DNS-1123 Service name and a port in
// 1–65535. It is deliberately strict — an invalid or ambiguous selection is
// an error, never a fallback to some other target.
func ValidateTarget(t Target) error {
	if !namePattern.MatchString(t.Namespace) {
		return fmt.Errorf("invalid namespace %q (want a DNS-1123 label)", t.Namespace)
	}
	if !namePattern.MatchString(t.Service) {
		return fmt.Errorf("invalid service %q (want a DNS-1123 label)", t.Service)
	}
	if t.Port < 1 || t.Port > 65535 {
		return fmt.Errorf("invalid port %d (want 1-65535)", t.Port)
	}
	return nil
}

// parseAllowlistEntry parses one "namespace/service:port" allowlist entry.
// It accepts exactly that shape — no whitespace, no ranges, no wildcards.
func parseAllowlistEntry(entry string) (Target, error) {
	ns, svcPort, hasSlash := strings.Cut(entry, "/")
	svc, portStr, hasColon := strings.Cut(svcPort, ":")
	if !hasSlash || !hasColon {
		return Target{}, fmt.Errorf("invalid probe allowlist entry %q (want namespace/service:port)", entry)
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return Target{}, fmt.Errorf("invalid probe allowlist entry %q: invalid port %q (want 1-65535)", entry, portStr)
	}
	t := Target{Namespace: ns, Service: svc, Port: int(port)}
	if err := ValidateTarget(t); err != nil {
		return Target{}, fmt.Errorf("invalid probe allowlist entry %q: %w", entry, err)
	}
	return t, nil
}

// parseAllowlist parses the whole allowlist into the set of exact targets it
// authorizes. Duplicates collapse; every other defect is an error.
func parseAllowlist(entries []string) (map[Target]struct{}, error) {
	allow := make(map[Target]struct{}, len(entries))
	for _, entry := range entries {
		t, err := parseAllowlistEntry(entry)
		if err != nil {
			return nil, err
		}
		allow[t] = struct{}{}
	}
	return allow, nil
}

// domainLabelPattern is one DNS-1123 label of the cluster domain.
var domainLabelPattern = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)

// normalizeDomain strips a trailing dot so "<svc>.<ns>.svc.<domain>" never
// grows a second one.
func normalizeDomain(d string) string {
	return strings.TrimSuffix(d, ".")
}

// validateClusterDomain checks the trusted cluster DNS suffix is a plain
// lowercase DNS-1123 subdomain. An unrecognized value is a configuration
// error, never a guess.
func validateClusterDomain(d string) error {
	d = normalizeDomain(d)
	if d == "" || len(d) > 253 {
		return fmt.Errorf("invalid probe cluster domain %q", d)
	}
	for _, label := range strings.Split(d, ".") {
		if !domainLabelPattern.MatchString(label) {
			return fmt.Errorf("invalid probe cluster domain %q (want dot-separated DNS-1123 labels)", d)
		}
	}
	return nil
}

// serviceFQDN builds the Service's in-cluster DNS name from the trusted
// domain. The result is used for the DNS stage query (as an absolute name)
// and as the TLS verification name — never as a dial target.
func serviceFQDN(t Target, domain string) string {
	if domain == "" {
		return ""
	}
	return fmt.Sprintf("%s.%s.svc.%s", t.Service, t.Namespace, domain)
}

// TruncateDetail bounds free text carried by an observation, keeping a
// Result small no matter what an error string contains.
func TruncateDetail(s string) string {
	r := []rune(s)
	if len(r) <= maxDetailRunes {
		return s
	}
	return string(r[:maxDetailRunes]) + "..."
}

// validClusterIP reports whether addr is an address a Service ClusterIP may
// legitimately carry: a single global unicast IPv4 or IPv6 address, no zone.
func validClusterIP(addr string) bool {
	ip, err := netip.ParseAddr(addr)
	return err == nil && ip.Zone() == "" && ip.Unmap().IsGlobalUnicast()
}
