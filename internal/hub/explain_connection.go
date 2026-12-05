package hub

import (
	"net/http"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/pablocolson/k8shark/pkg/api"
)

const explainScanLimit = 20000
const explainEvidenceLimit = 24

var explainLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

type explainDestination struct {
	kind, name, namespace string
	ip                    netip.Addr
	port                  int
}

func explainName(s string) bool {
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if !explainLabel.MatchString(label) {
			return false
		}
	}
	return true
}

func parseExplainDestination(raw string) (d explainDestination, ok bool) {
	d.kind, d.name, ok = strings.Cut(raw, ":")
	if !ok {
		return d, false
	}
	switch d.kind {
	case "ip":
		if addr, err := netip.ParseAddrPort(d.name); err == nil && addr.Port() > 0 {
			d.ip, d.port = addr.Addr(), int(addr.Port())
		} else {
			d.ip, _ = netip.ParseAddr(d.name)
		}
		return d, d.ip.IsValid() && d.ip.Zone() == ""
	case "service":
		ns, name, _ := strings.Cut(d.name, "/")
		d.namespace, d.name = ns, name
		return d, explainLabel.MatchString(ns) && explainLabel.MatchString(name)
	case "dns":
		d.name = dnsName(d.name)
		return d, explainName(d.name)
	}
	return d, false
}

type connectionEvidence struct {
	At     time.Time `json:"at"`
	Node   string    `json:"node,omitempty"`
	Kind   string    `json:"kind"`
	Match  string    `json:"match"`
	Detail string    `json:"detail"`
}

type connectionExplanation struct {
	Window       queryWindow          `json:"window"`
	Observed     []connectionEvidence `json:"observed"`
	Current      *explainServiceState `json:"current,omitempty"`
	Cause        string               `json:"cause"`
	RetainedSpan string               `json:"retainedSpan"`
	Truncated    bool                 `json:"truncated"`
	Missing      []string             `json:"missing"`
}

func (s *Server) handleExplainConnection(w http.ResponseWriter, r *http.Request) {
	q, now := r.URL.Query(), time.Now()
	ns, pod, _ := strings.Cut(q.Get("source"), "/")
	dst, ok := parseExplainDestination(q.Get("destination"))
	if q.Get("until") == "now" {
		q.Set("until", now.Format(time.RFC3339Nano))
	}
	window, err := parseQueryWindow(q, "since", "until", now)
	if !ok || !explainLabel.MatchString(ns) || !explainName(pod) || err != nil ||
		window.Since.IsZero() || window.Until.IsZero() || window.Until.After(now) ||
		window.Until.Sub(window.Since) > time.Hour {
		http.Error(w, "Expected source namespace/pod, destination ip:<address>[:port], service:<namespace>/<name> or dns:<name>, and a past since/until window of at most one hour.", http.StatusBadRequest)
		return
	}
	entries := s.store.snapshotEntries(explainScanLimit + 1)
	res := explainConnection(entries[:min(len(entries), explainScanLimit)], ns, pod, dst, window)
	if len(entries) > explainScanLimit {
		res.Truncated = true
		res.Missing = append(res.Missing, "Scan limit reached. Older retained observations may be missing.")
	}
	if dst.kind == "service" {
		state := s.resolver.explainService(r.Context(), dst.namespace, dst.name)
		res.Current = &state
	}
	s.explainCoverage(r.Context(), &res, ns, pod)
	writeJSON(w, res)
}

func explainConnection(entries []*api.Entry, ns, pod string, dst explainDestination, window queryWindow) connectionExplanation {
	res := connectionExplanation{Window: window, Observed: []connectionEvidence{}, Cause: "Unknown", Missing: []string{}}
	var retained retainedRange
	var dns []*api.Entry
	for _, e := range entries {
		retained.observe(e)
		if !window.contains(e.Timestamp) || e.Source.Namespace != ns || e.Source.Name != pod {
			continue
		}
		if dst.kind == "dns" {
			if e.Protocol == api.ProtocolDNS {
				dns = append(dns, e)
			}
			continue
		}
		var match string
		switch dst.kind {
		case "ip":
			ip, err := netip.ParseAddr(e.Destination.IP)
			if err == nil && ip.Unmap() == dst.ip.Unmap() && (dst.port == 0 || dst.port == e.Destination.Port) {
				match = "exact endpoints"
			}
		case "service":
			if e.Destination.Namespace == dst.namespace && e.Destination.Name == dst.name {
				match = "candidate by retained destination label"
			}
		}
		if match == "" {
			continue
		}
		kind, detail := "traffic", string(e.Protocol)
		switch {
		case e.Policy != nil:
			kind, detail = "cilium", e.Policy.Verdict+" "+e.Policy.DropReason+" ("+e.Policy.Direction+")"
			if e.Policy.Verdict == "DROPPED" && e.Policy.DropReason == "POLICY_DENIED" {
				kind = "policy_denied"
				if len(res.Observed) < explainEvidenceLimit && dst.kind == "ip" && (e.Policy.Direction == "ingress" || e.Policy.Direction == "egress") {
					res.Cause = "Cilium denied matching traffic in the selected window."
				}
			}
			if e.Policy.Direction != "ingress" && e.Policy.Direction != "egress" && dst.kind == "ip" {
				match = "candidate with unknown policy direction"
			}
		case e.Protocol == api.ProtocolTCP && e.L4 != nil:
			kind = "tcp"
			match += " (recorded TCP direction)"
			detail = "Client flags: " + e.L4.ClientTCPFlags + " · Server flags: " + e.L4.ServerTCPFlags
			if hasTCPFlag(e.L4.ClientTCPFlags, "SYN") && !hasTCPFlag(e.L4.ServerTCPFlags, "SYN") {
				detail += " · SYN observed without a retained SYN-ACK"
			}
		default:
			detail += " · " + e.Status
			if e.StatusCode != 0 {
				detail += " " + strconv.Itoa(e.StatusCode)
			}
			if e.Pairing != "" {
				detail += " · " + e.Pairing
			}
		}
		res.addEvidence(e, kind, match, detail)
	}
	if dst.kind == "dns" {
		res.addDNS(dns, ns, dst.name)
	}
	res.RetainedSpan = retained.coverage(window)
	if res.RetainedSpan != "full" {
		res.Missing = append(res.Missing, "The retained traffic span does not cover the whole window.")
	}
	return res
}

func hasTCPFlag(flags, flag string) bool {
	return strings.Contains(","+flags+",", ","+flag+",")
}

func (r *connectionExplanation) addEvidence(e *api.Entry, kind, match, detail string) {
	if len(r.Observed) >= explainEvidenceLimit {
		r.Truncated = true
		return
	}
	r.Observed = append(r.Observed, connectionEvidence{e.Timestamp, e.Node, kind, match, detail})
}

func dnsName(s string) string { return strings.TrimSuffix(strings.ToLower(s), ".") }

func dnsQuestion(e *api.Entry) (api.DNSQuestion, string) {
	req, resp := e.Request.DNS, e.Response.DNS
	if req == nil || len(req.Questions) != 1 {
		return api.DNSQuestion{}, ""
	}
	q := req.Questions[0]
	q.Name = dnsName(q.Name)
	if resp == nil && req.Outcome == "no-reply" {
		return q, "no-reply"
	}
	if resp == nil || resp.Truncated {
		return q, ""
	}
	return q, resp.Outcome
}

func (r *connectionExplanation) addDNS(entries []*api.Entry, ns, name string) {
	sort.SliceStable(entries, func(i, j int) bool { return entries[i].Timestamp.Before(entries[j].Timestamp) })
	for i, e := range entries {
		q, outcome := dnsQuestion(e)
		if q.Name != name {
			continue
		}
		if outcome == "" || e.ElapsedMs < 0 || !r.Window.contains(e.Timestamp.Add(time.Duration(e.ElapsedMs)*time.Millisecond)) {
			outcome = "unknown"
		}
		r.addEvidence(e, "dns", "exact question", q.Type+" "+outcome)
		if outcome != "answer" || i == 0 || (q.Type != "A" && q.Type != "AAAA") {
			continue
		}
		prev := entries[i-1]
		pq, po := dnsQuestion(prev)
		gap := e.Timestamp.Sub(prev.Timestamp)
		prefix := name + "." + ns + ".svc."
		if po == "nxdomain" && pq.Type == q.Type && pq.Class == q.Class &&
			strings.HasPrefix(pq.Name, prefix) && explainName(strings.TrimPrefix(pq.Name, prefix)) &&
			gap > 0 && gap <= 2*time.Second && prev.ElapsedMs >= 0 && prev.ElapsedMs < gap.Milliseconds() &&
			e.Source.IP != "" && prev.Source.IP == e.Source.IP && prev.Source.Port == e.Source.Port &&
			prev.Node == e.Node && prev.Destination.IP != "" && prev.Destination.IP == e.Destination.IP &&
			prev.Destination.Port == e.Destination.Port && prev.Request.DNS.Transport != "" &&
			prev.Request.DNS.Transport == e.Request.DNS.Transport {
			r.addEvidence(prev, "dns_suffix_retry", "heuristic", pq.Name+" returned NXDOMAIN immediately before the successful exact query")
		}
	}
}
