package hub

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pablocolson/k8shark/pkg/api"
)

const (
	crossingDirect   = "direct"
	crossingIngress  = "ingress"
	signalNamespaces = "namespaces"
	signalDNS        = "dns"
	signalHTTPHost   = "http-host"
	signalTLSSNI     = "tls-sni"
	signalIngressIP  = "ingress-ip"
	signalForwarded  = "forwarded-ip"

	maxCrossingMetricLabels = 1024
	DefaultIngressSelector  = "app.kubernetes.io/name=traefik"
)

type IsolationOptions struct {
	Enabled               bool
	AllowedNamespaces     []string // name (both sides), src:name or dst:name
	AllowedPairs          []string // source->destination
	IngressNamespace      string
	IngressSelector       string
	HostsFromIngress      bool
	HostsFromIngressRoute bool
	Demo                  bool
}

var namespacePattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func validNamespace(ns string) bool { return namespacePattern.MatchString(ns) }

func (o IsolationOptions) Validate() error {
	if o.Demo && !o.Enabled {
		return fmt.Errorf("--isolation-demo requires --isolation")
	}
	if o.IngressNamespace != "" && !validNamespace(o.IngressNamespace) {
		return fmt.Errorf("invalid ingress namespace %q", o.IngressNamespace)
	}
	for _, ns := range o.AllowedNamespaces {
		if !validNamespace(strings.TrimPrefix(strings.TrimPrefix(ns, "src:"), "dst:")) ||
			strings.Count(ns, ":") > 1 {
			return fmt.Errorf("invalid isolation namespace %q (want name, src:name, or dst:name)", ns)
		}
	}
	for _, pair := range o.AllowedPairs {
		a, b, ok := splitNamespacePair(pair)
		if !ok || !validNamespace(a) || !validNamespace(b) || a == b {
			return fmt.Errorf("invalid isolation pair %q (want source->destination between different namespaces)", pair)
		}
	}
	return nil
}

func splitNamespacePair(value string) (src, dst string, ok bool) {
	src, dst, ok = strings.Cut(value, "->")
	return strings.TrimSpace(src), strings.TrimSpace(dst), ok
}

type crossingKey struct {
	src, dst, via string
	expected      bool
}

func edgeKey(c api.NamespaceCrossing) crossingKey {
	return crossingKey{c.Src, c.Dst, c.Via, c.Expected}
}

func crossingGetter(get func(api.NamespaceCrossing) string) func(*api.Entry) string {
	return func(e *api.Entry) string {
		if len(e.Crossings) == 0 {
			return ""
		}
		return get(e.Crossings[0])
	}
}

func crossingMatches(e *api.Entry, c api.NamespaceCrossing, pred Predicate) bool {
	if len(e.Crossings) == 1 {
		return pred(e)
	}
	cp := *e
	cp.Crossings = []api.NamespaceCrossing{c}
	return pred(&cp)
}

type isolation struct {
	cfg   IsolationOptions
	r     *resolver
	inv   atomic.Pointer[ingressInventory]
	src   map[string]bool
	dst   map[string]bool
	pairs map[[2]string]bool
	demo  bool

	mu       sync.Mutex
	series   map[crossingKey]uint64
	folded   map[crossingKey]uint64
	overflow uint64
}

func newIsolation(r *resolver, o IsolationOptions) *isolation {
	if !o.Enabled {
		return nil
	}
	if o.IngressSelector == "" {
		o.IngressSelector = DefaultIngressSelector
	}
	x := &isolation{
		cfg: o, r: r, demo: o.Demo && !r.enabled(),
		src: map[string]bool{}, dst: map[string]bool{}, pairs: map[[2]string]bool{},
		series: map[crossingKey]uint64{}, folded: map[crossingKey]uint64{},
	}
	for _, ns := range o.AllowedNamespaces {
		switch side, name, _ := strings.Cut(ns, ":"); side {
		case "src":
			x.src[name] = true
		case "dst":
			x.dst[name] = true
		default:
			x.src[ns], x.dst[ns] = true, true
		}
	}
	for _, pair := range o.AllowedPairs {
		a, b, _ := splitNamespacePair(pair)
		x.pairs[[2]string{a, b}] = true
	}
	i := newIngressInventory()
	switch {
	case x.demo:
		i.ready, i.ipTargetsOK = true, true
		i.add("auth.demo.example", "platform", "auth")
		addIP(i.publicIPs, "192.0.2.10")
		r.setByIP(map[string]ref{"10.0.1.10": {name: "frontend", namespace: "shop", pod: true}})
	case !r.enabled():
		i.errors = append(i.errors, "Kubernetes access unavailable; ingress inventory disabled")
	default:
		i.errors = append(i.errors, "Ingress inventory is loading")
	}
	x.inv.Store(i)
	return x
}

func (x *isolation) run(ctx context.Context) {
	if !x.r.enabled() {
		return
	}
	t := time.NewTicker(ingressInventoryTTL)
	defer t.Stop()
	for {
		listCtx, cancel := context.WithTimeout(ctx, ingressInventoryTTL)
		i := loadIngressInventory(listCtx, x.r, x.cfg)
		cancel()
		if ctx.Err() != nil {
			return
		}
		x.inv.Store(i)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (x *isolation) crossing(src, dst, via string, signals ...string) api.NamespaceCrossing {
	return api.NamespaceCrossing{Src: src, Dst: dst, Via: via, Signals: signals,
		Expected: x.src[src] || x.dst[dst] || x.pairs[[2]string{src, dst}]}
}

type namespaceTarget struct {
	ns        string
	ambiguous bool
}

func (t *namespaceTarget) add(ns string) {
	if ns == "" {
		return
	}
	if t.ns == "" {
		t.ns = ns
	} else if t.ns != ns {
		t.ambiguous = true
	}
}

func (x *isolation) annotate(e *api.Entry) {
	// Only the hub may supply these fields.
	e.Crossings, e.IngressAmbiguous = nil, false
	if x == nil {
		return
	}
	x.classify(e)
	x.observe(e.Crossings)
}

// reannotate classifies again an entry whose endpoints were identified late. It
// returns the crossings the entry did not carry yet, the only ones still to be
// counted. A crossing already recorded stands: it was judged on the evidence of
// its time and counted then, and there is at most one per via.
func (x *isolation) reannotate(e *api.Entry) (added []api.NamespaceCrossing) {
	if x == nil {
		return nil
	}
	old := e.Crossings
	e.Crossings, e.IngressAmbiguous = nil, false
	x.classify(e)
	merged := slices.Clone(old) // never write into the replaced entry's array
	for _, c := range e.Crossings {
		if !slices.ContainsFunc(old, func(o api.NamespaceCrossing) bool { return o.Via == c.Via }) {
			merged, added = append(merged, c), append(added, c)
		}
	}
	// direct first, as at ingest: crossing.* filters read Crossings[0].
	slices.SortStableFunc(merged, func(a, b api.NamespaceCrossing) int { return strings.Compare(a.Via, b.Via) })
	e.Crossings = merged
	if slices.ContainsFunc(merged, func(c api.NamespaceCrossing) bool { return c.Via == crossingIngress }) {
		e.IngressAmbiguous = false
	}
	return added
}

// classify appends e's crossings, without counting them.
func (x *isolation) classify(e *api.Entry) {
	src, dst := e.Source.Namespace, e.Destination.Namespace
	if validNamespace(src) && validNamespace(dst) && src != dst {
		e.Crossings = append(e.Crossings, x.crossing(src, dst, crossingDirect, signalNamespaces))
	}
	if e.Protocol != api.ProtocolCilium {
		if crossing, ambiguous := x.ingressCrossing(e); crossing.Dst != "" {
			e.Crossings = append(e.Crossings, crossing)
		} else {
			e.IngressAmbiguous = ambiguous
		}
	}
}

func (x *isolation) ingressCrossing(e *api.Entry) (api.NamespaceCrossing, bool) {
	i := x.inv.Load()
	if !i.ready {
		return api.NamespaceCrossing{}, false
	}
	if _, controller := i.controller[parsedIP(e.Source.IP)]; controller {
		if e.Protocol == api.ProtocolHTTP && validNamespace(e.Destination.Namespace) {
			if rf, ok := x.r.ipRef(forwardedIP(e.Request.Headers)); ok && rf.pod &&
				validNamespace(rf.namespace) && rf.namespace != e.Destination.Namespace {
				return x.crossing(rf.namespace, e.Destination.Namespace, crossingIngress, signalForwarded), false
			}
		}
		return api.NamespaceCrossing{}, false // do not attribute an outgoing proxy leg to the controller as a caller
	}
	rf, ok := x.r.ipRef(e.Source.IP)
	if !ok || !rf.pod || !validNamespace(rf.namespace) {
		return api.NamespaceCrossing{}, false
	}
	var dst namespaceTarget
	var signals []string
	add := func(t namespaceTarget, signal string) {
		dst.ambiguous = dst.ambiguous || t.ambiguous
		if t.ns != "" {
			dst.add(t.ns)
			signals = append(signals, signal)
		}
	}

	if e.Protocol == api.ProtocolDNS {
		var dnsTarget namespaceTarget
		if e.Request.DNS != nil && len(e.Request.DNS.Questions) > 0 {
			for _, q := range e.Request.DNS.Questions {
				t := i.match(q.Name)
				dnsTarget.add(t.ns)
				dnsTarget.ambiguous = dnsTarget.ambiguous || t.ambiguous
			}
		} else {
			dnsTarget = i.match(e.Request.Question)
		}
		add(dnsTarget, signalDNS)
	}
	if e.Protocol == api.ProtocolHTTP {
		add(i.match(e.Request.Host), signalHTTPHost)
	}
	if e.L4 != nil && e.L4.TLS != nil {
		add(i.match(e.L4.TLS.SNI), signalTLSSNI)
	}
	if _, lb := i.publicIPs[parsedIP(e.Destination.IP)]; lb {
		switch {
		case dst.ns != "":
			signals = append(signals, signalIngressIP)
		case i.ipTargetsOK:
			add(i.namespaces, signalIngressIP)
		default:
			dst.ambiguous = true
		}
	}
	if dst.ambiguous || dst.ns == "" || dst.ns == rf.namespace {
		return api.NamespaceCrossing{}, dst.ambiguous
	}
	return x.crossing(rf.namespace, dst.ns, crossingIngress, signals...), false
}

func forwardedIP(headers map[string]string) string {
	header := func(key string) string {
		if value, ok := headers[key]; ok {
			return value
		}
		for k, value := range headers {
			if strings.EqualFold(k, key) {
				return value
			}
		}
		return ""
	}
	raw := header("x-forwarded-for")
	if raw == "" {
		raw = header("x-real-ip")
	}
	first, _, _ := strings.Cut(raw, ",")
	if addr := parsedIP(strings.TrimSpace(first)); addr.IsValid() {
		return addr.String()
	}
	return ""
}

func (x *isolation) observe(crossings []api.NamespaceCrossing) {
	if len(crossings) == 0 {
		return
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	for _, c := range crossings {
		k := edgeKey(c)
		if _, ok := x.series[k]; ok || len(x.series) < maxCrossingMetricLabels {
			x.series[k]++
		} else {
			k.src, k.dst = "other", "other"
			x.folded[k]++
			x.overflow++
		}
	}
}

func (x *isolation) writeMetrics(b *strings.Builder) {
	x.mu.Lock()
	defer x.mu.Unlock()
	const name = "k8shark_namespace_crossing_total"
	fmt.Fprintf(b, "# HELP %s Namespace crossing observations since hub start.\n# TYPE %s counter\n", name, name)
	for _, series := range []map[crossingKey]uint64{x.series, x.folded} {
		for k, n := range series {
			fmt.Fprintf(b, "%s{src_namespace=%s,dst_namespace=%s,via=%s,expected=%q} %d\n",
				name, metricLabel(k.src), metricLabel(k.dst), metricLabel(k.via), strconv.FormatBool(k.expected), n)
		}
	}
	fmt.Fprintf(b, "# HELP k8shark_namespace_crossing_overflow_total Crossing observations folded into other.\n"+
		"# TYPE k8shark_namespace_crossing_overflow_total counter\nk8shark_namespace_crossing_overflow_total %d\n", x.overflow)
}
