package hub

// /api/policies: every Cilium-enforced policy in the cluster (inventory from
// the k8s API) joined with live hit counters from Hubble verdicts (hubble.go).
// A policy that exists but never matched shows zero hits; a policy Hubble
// reports but the inventory can't list (RBAC, CRD missing) still shows up,
// flagged inInventory=false.

import (
	"context"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/pablocolson/k8shark/pkg/api"
)

const (
	// maxPolicyCounters bounds the counter map (one row per policy seen).
	maxPolicyCounters     = 4096
	maxPolicyCounterBytes = 1 << 20
	// defaultDenyKey collects POLICY_DENIED drops that no named policy owns:
	// the endpoint is selected by some policy, and none of them allows this.
	defaultDenyKey         = "(default deny)"
	policyInventoryTTL     = 30 * time.Second
	policyInventoryTimeout = 5 * time.Second
)

type policyCounter struct {
	Allowed  int64     `json:"allowed"`
	Denied   int64     `json:"denied"`
	Audit    int64     `json:"audit"`
	LastSeen time.Time `json:"lastSeen,omitzero"`
}

// PolicyRow is one row of /api/policies.
type PolicyRow struct {
	Kind             string `json:"kind"`
	Namespace        string `json:"namespace,omitempty"`
	Name             string `json:"name"`
	Key              string `json:"key"` // value for the policy.name filter field
	Selector         string `json:"selector,omitempty"`
	Ingress          int    `json:"ingressRules"`
	Egress           int    `json:"egressRules"`
	IngressDeny      int    `json:"ingressDenyRules"`
	EgressDeny       int    `json:"egressDenyRules"`
	InInventory      bool   `json:"inInventory"`
	IncludesKindless bool   `json:"includesKindless,omitempty"`
	policyCounter
}

type policyStats struct {
	mu       sync.Mutex
	counters map[string]*policyCounter // keyed by kind|key
	refs     map[string]api.PolicyRef
	bytes    int

	invMu      sync.Mutex
	invAt      time.Time
	inv        []PolicyRow
	invErr     string
	invRefresh chan struct{}
	resolve    *resolver
}

func newPolicyStats(r *resolver) *policyStats {
	return &policyStats{counters: map[string]*policyCounter{}, refs: map[string]api.PolicyRef{}, resolve: r}
}

func policyCounterKey(r api.PolicyRef) string { return r.Kind + "|" + r.Key() }

// forEachPolicyDecision enumerates the policy keys credited for an entry.
func forEachPolicyDecision(e *api.Entry, yield func(string)) {
	if e.Policy == nil {
		return
	}
	pv := e.Policy
	var refs []api.PolicyRef
	switch pv.Verdict {
	case "FORWARDED":
		refs = pv.AllowedBy
	case "DROPPED":
		refs = pv.DeniedBy
		if len(refs) == 0 && pv.DropReason == "POLICY_DENIED" {
			yield("implicit|" + defaultDenyKey)
		}
	case "AUDIT":
		for _, ref := range pv.AllowedBy {
			yield(policyCounterKey(ref))
		}
		refs = pv.DeniedBy
	}
	for _, ref := range refs {
		yield(policyCounterKey(ref))
	}
}

// observe credits one verdict to the policies that decided it.
func (p *policyStats) observe(pv *api.PolicyVerdict, at time.Time) {
	if p == nil || pv == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	bump := func(r api.PolicyRef, fn func(*policyCounter)) {
		k := policyCounterKey(r)
		c := p.counters[k]
		if c == nil {
			// Charge the retained key, ref text and a fixed per-row cost.
			size := len(k) + len(r.Kind) + len(r.Namespace) + len(r.Name) + 128
			if len(p.counters) >= maxPolicyCounters || size > maxPolicyCounterBytes-p.bytes {
				return
			}
			c = &policyCounter{}
			p.counters[k] = c
			p.refs[k] = r
			p.bytes += size
		}
		fn(c)
		if at.After(c.LastSeen) {
			c.LastSeen = at
		}
	}
	switch pv.Verdict {
	case "FORWARDED":
		for _, r := range pv.AllowedBy {
			bump(r, func(c *policyCounter) { c.Allowed++ })
		}
	case "DROPPED":
		for _, r := range pv.DeniedBy {
			bump(r, func(c *policyCounter) { c.Denied++ })
		}
		if len(pv.DeniedBy) == 0 && pv.DropReason == "POLICY_DENIED" {
			bump(api.PolicyRef{Name: defaultDenyKey}, func(c *policyCounter) { c.Denied++ })
		}
	case "AUDIT":
		for _, r := range append(append([]api.PolicyRef(nil), pv.AllowedBy...), pv.DeniedBy...) {
			bump(r, func(c *policyCounter) { c.Audit++ })
		}
	}
}

// policySpec is the subset of a CNP/CCNP spec the inventory summarises. A
// policy carries either spec or specs (a list); both are folded together.
type policySelector struct {
	MatchLabels      map[string]string `json:"matchLabels"`
	MatchExpressions []struct {
		Key      string   `json:"key"`
		Operator string   `json:"operator"`
		Values   []string `json:"values"`
	} `json:"matchExpressions"`
}
type policySpec struct {
	EndpointSelector *policySelector `json:"endpointSelector"`
	NodeSelector     *policySelector `json:"nodeSelector"`
	Ingress          []any           `json:"ingress"`
	Egress           []any           `json:"egress"`
	IngressDeny      []any           `json:"ingressDeny"`
	EgressDeny       []any           `json:"egressDeny"`
}

type ciliumPolicyList struct {
	Metadata struct {
		Continue string `json:"continue"`
	} `json:"metadata"`
	Items []struct {
		Metadata objMeta      `json:"metadata"`
		Spec     *policySpec  `json:"spec"`
		Specs    []policySpec `json:"specs"`
	} `json:"items"`
}

type k8sNetworkPolicyList struct {
	Metadata struct {
		Continue string `json:"continue"`
	} `json:"metadata"`
	Items []struct {
		Metadata objMeta `json:"metadata"`
		Spec     struct {
			PodSelector policySelector `json:"podSelector"`
			Ingress     []any          `json:"ingress"`
			Egress      []any          `json:"egress"`
		} `json:"spec"`
	} `json:"items"`
}

func renderSelector(selector policySelector) string {
	labels := selector.MatchLabels
	if len(labels) == 0 && len(selector.MatchExpressions) == 0 {
		return "all endpoints"
	}
	parts := make([]string, 0, len(labels))
	for k, v := range labels {
		parts = append(parts, strings.TrimPrefix(k, "k8s:")+"="+v)
	}
	for _, expr := range selector.MatchExpressions {
		key := strings.TrimPrefix(expr.Key, "k8s:")
		switch expr.Operator {
		case "Exists":
			parts = append(parts, key)
		case "DoesNotExist":
			parts = append(parts, "!"+key)
		default:
			parts = append(parts, key+" "+expr.Operator+" ("+strings.Join(expr.Values, ",")+")")
		}
	}
	sort.Strings(parts)
	return strings.Join(parts, ",")
}

// inventory lists CNPs, CCNPs and Kubernetes NetworkPolicies (Cilium enforces
// those too), cached for policyInventoryTTL.
func (p *policyStats) inventory(ctx, serverCtx context.Context) ([]PolicyRow, string) {
	if err := ctx.Err(); err != nil {
		return nil, err.Error()
	}
	if p.resolve == nil || !p.resolve.enabled() {
		return nil, "kubernetes access is unavailable (not running in-cluster): policy inventory disabled"
	}
	p.invMu.Lock()
	if !p.invAt.IsZero() && time.Since(p.invAt) < policyInventoryTTL {
		rows, err := p.inv, p.invErr
		p.invMu.Unlock()
		return rows, err
	}
	if p.invRefresh == nil {
		p.invRefresh = make(chan struct{})
		go p.refreshInventory(serverCtx)
	}
	done := p.invRefresh
	p.invMu.Unlock()
	select {
	case <-ctx.Done():
		return nil, ctx.Err().Error()
	case <-done:
		p.invMu.Lock()
		defer p.invMu.Unlock()
		return p.inv, p.invErr
	}
}

// A caller can stop waiting without canceling the refresh shared by all viewers.
func (p *policyStats) refreshInventory(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, policyInventoryTimeout)
	defer cancel()
	var rows []PolicyRow
	var errs []string
	for _, src := range []struct{ kind, path string }{
		{"CiliumNetworkPolicy", "/apis/cilium.io/v2/ciliumnetworkpolicies"},
		{"CiliumClusterwideNetworkPolicy", "/apis/cilium.io/v2/ciliumclusterwidenetworkpolicies"},
	} {
		cont := ""
		for {
			var l ciliumPolicyList
			q := url.Values{"limit": {"500"}}
			if cont != "" {
				q.Set("continue", cont)
			}
			path := src.path + "?" + q.Encode()
			status, err := p.resolve.getJSON(ctx, path, "", &l)
			if status == http.StatusNotFound && cont == "" {
				break // Optional Cilium CRD is not installed.
			}
			if err != nil {
				p.resolve.log.Warn("policy inventory GET failed", "path", src.path, "err", err)
				errs = append(errs, "cannot list "+src.kind+" (Cilium CRDs missing or RBAC)")
				break
			}
			for _, it := range l.Items {
				specs := it.Specs
				if it.Spec != nil {
					specs = append([]policySpec{*it.Spec}, specs...)
				}
				row := PolicyRow{Kind: src.kind, Namespace: it.Metadata.Namespace, Name: it.Metadata.Name, InInventory: true}
				var sels []string
				for _, s := range specs {
					row.Ingress += len(s.Ingress)
					row.Egress += len(s.Egress)
					row.IngressDeny += len(s.IngressDeny)
					row.EgressDeny += len(s.EgressDeny)
					switch {
					case s.EndpointSelector != nil:
						sels = append(sels, renderSelector(*s.EndpointSelector))
					case s.NodeSelector != nil:
						sels = append(sels, "nodes: "+renderSelector(*s.NodeSelector))
					}
				}
				row.Selector = strings.Join(sels, " | ")
				rows = append(rows, row)
			}
			if cont = l.Metadata.Continue; cont == "" {
				break
			}
		}
	}
	cont := ""
	for {
		var l k8sNetworkPolicyList
		q := url.Values{"limit": {"500"}}
		if cont != "" {
			q.Set("continue", cont)
		}
		if !p.resolve.get(ctx, "/apis/networking.k8s.io/v1/networkpolicies?"+q.Encode(), "", &l) {
			errs = append(errs, "cannot list NetworkPolicy (RBAC)")
			break
		}
		for _, it := range l.Items {
			rows = append(rows, PolicyRow{
				Kind: "NetworkPolicy", Namespace: it.Metadata.Namespace, Name: it.Metadata.Name, InInventory: true,
				Selector: renderSelector(it.Spec.PodSelector),
				Ingress:  len(it.Spec.Ingress), Egress: len(it.Spec.Egress),
			})
		}
		if cont = l.Metadata.Continue; cont == "" {
			break
		}
	}
	p.invMu.Lock()
	defer p.invMu.Unlock()
	if len(errs) == 0 {
		p.inv = rows
	}
	p.invErr, p.invAt = strings.Join(errs, "; "), time.Now()
	close(p.invRefresh)
	p.invRefresh = nil
}

// rows joins the inventory with the counters. Hubble's PolicyRef.Kind is the
// same string as the inventory kinds; a ref without kind matches by key.
func (p *policyStats) rows(ctx, serverCtx context.Context) ([]PolicyRow, string) {
	inv, invErr := p.inventory(ctx, serverCtx)
	if ctx.Err() != nil {
		return nil, invErr
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]PolicyRow, 0, len(inv)+len(p.counters))
	used := map[string]bool{}
	counts := map[string]int{}
	for _, row := range inv {
		counts[api.PolicyRef{Namespace: row.Namespace, Name: row.Name}.Key()]++
	}
	for _, row := range inv {
		ref := api.PolicyRef{Kind: row.Kind, Namespace: row.Namespace, Name: row.Name}
		row.Key = ref.Key()
		k := policyCounterKey(ref)
		if c := p.counters[k]; c != nil {
			row.policyCounter = *c
			used[k] = true
		}
		if c := p.counters["|"+row.Key]; c != nil && counts[row.Key] == 1 && invErr == "" {
			row.Allowed += c.Allowed
			row.Denied += c.Denied
			row.Audit += c.Audit
			if c.LastSeen.After(row.LastSeen) {
				row.LastSeen = c.LastSeen
			}
			row.IncludesKindless = true
			used["|"+row.Key] = true
		}
		out = append(out, row)
	}
	for k, c := range p.counters {
		if used[k] {
			continue
		}
		ref := p.refs[k]
		kind := ref.Kind
		if ref.Name == defaultDenyKey {
			kind = "implicit"
		}
		out = append(out, PolicyRow{Kind: kind, Namespace: ref.Namespace, Name: ref.Name, Key: ref.Key(), policyCounter: *c})
	}
	sort.SliceStable(out, func(i, j int) bool {
		hi, hj := out[i].Allowed+out[i].Denied+out[i].Audit, out[j].Allowed+out[j].Denied+out[j].Audit
		if hi != hj {
			return hi > hj
		}
		return out[i].Key < out[j].Key
	})
	return out, invErr
}

func (s *Server) handlePolicies(ctx context.Context, w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	rows, invErr := s.policies.rows(r.Context(), ctx)
	if r.Context().Err() != nil {
		return
	}
	writeJSON(w, struct {
		Hubble         hubbleStatus `json:"hubble"`
		InventoryError string       `json:"inventoryError,omitempty"`
		Policies       []PolicyRow  `json:"policies"`
	}{s.hubble.status(), invErr, rows})
}
