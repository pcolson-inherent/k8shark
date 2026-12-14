package hub

// Hubble integration: the hub streams Cilium's policy decisions from
// hubble-relay (Observer.GetFlows) and turns each into a ProtocolCilium entry
// carrying an api.PolicyVerdict, so CiliumNetworkPolicies can be watched "in
// action" next to the captured L7 traffic, filtered with IFL (policy.*) and
// counted per policy (/api/policies, policies.go).
//
// gRPC is spoken by hand over net/http's HTTP/2 (h2c via Transport.Protocols)
// with the pbwire.go
// decoder rather than through google.golang.org/grpc + Cilium's generated
// API — the same dependency trade-off as the hand-rolled k8s client. Only
// server-streaming GetFlows is needed, which is a single POST whose response
// body is a sequence of length-prefixed messages and whose status rides in
// HTTP/2 trailers.
//
// Only two event types are requested: PolicyVerdict (one per new flow on an
// endpoint with policy enforcement) and Drop. That is the policy story at a
// rate far below Hubble's per-packet trace events. The stream only runs while
// someone is looking (see Server.viewerActive) unless AlwaysOn is enabled.
// It needs no worker pod.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/pablocolson/k8shark/pkg/api"
)

// HubbleOptions configures the hubble-relay connection. Relay "" disables it.
type HubbleOptions struct {
	Relay    string // host:port of hubble-relay, e.g. hubble-relay.kube-system.svc:80
	TLS      bool   // dial with TLS (relay's tls.enabled); plaintext h2c otherwise
	AlwaysOn bool   // stream without viewers, for continuous detection
	// CAFile / CertFile / KeyFile / ServerName configure TLS (mTLS when a
	// client cert is given, as hubble-relay requires by default with TLS on).
	CAFile, CertFile, KeyFile, ServerName string
}

const (
	hubbleGetFlowsPath = "/observer.Observer/GetFlows"
	hubbleMaxMessage   = 4 << 20
	hubbleMaxString    = 1024
	hubbleMaxRepeated  = 64
	hubbleString       = -1 // bounded UTF-8 string encoded as pbBytes
	// Cilium monitor message types (pkg/monitor/api.MessageType*).
	ciliumMsgDrop          = 1
	ciliumMsgPolicyVerdict = 5
)

type hubbleClient struct {
	opts   HubbleOptions
	log    *slog.Logger
	client *http.Client
	url    string
	// active gates the stream (viewer present); onEntry receives each event.
	active  func() bool
	onEntry func(*api.Entry)

	connected atomic.Bool
	// connectedSince is when the current stream connected (unix nanos, 0
	// while disconnected): verdicts before it may be missing.
	connectedSince atomic.Int64
	flows          atomic.Int64
	rejected       atomic.Int64
	seq            atomic.Uint64
	errMu          sync.Mutex
	lastErr        string
}

func newHubbleClient(log *slog.Logger, opts HubbleOptions) (*hubbleClient, error) {
	tr := &http.Transport{Protocols: new(http.Protocols), HTTP2: &http.HTTP2Config{SendPingTimeout: 30 * time.Second, PingTimeout: 10 * time.Second}}
	scheme := "http"
	if opts.TLS {
		tr.Protocols.SetHTTP2(true)
		scheme = "https"
		cfg := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: opts.ServerName}
		if opts.CAFile != "" {
			pem, err := os.ReadFile(opts.CAFile)
			if err != nil {
				return nil, fmt.Errorf("hubble CA: %w", err)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(pem) {
				return nil, errors.New("hubble CA: no certificate found")
			}
			cfg.RootCAs = pool
		}
		if opts.CertFile != "" || opts.KeyFile != "" {
			cert, err := tls.LoadX509KeyPair(opts.CertFile, opts.KeyFile)
			if err != nil {
				return nil, fmt.Errorf("hubble client cert: %w", err)
			}
			cfg.Certificates = []tls.Certificate{cert}
		}
		tr.TLSClientConfig = cfg
	} else {
		// h2c: HTTP/2 with prior knowledge over plain TCP (relay's default).
		tr.Protocols.SetUnencryptedHTTP2(true)
	}
	return &hubbleClient{
		opts: opts,
		log:  log,
		client: &http.Client{
			Transport:     tr,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		url: scheme + "://" + opts.Relay + hubbleGetFlowsPath,
	}, nil
}

// hubbleStatus is the connection state surfaced by /api/policies.
type hubbleStatus struct {
	Enabled   bool   `json:"enabled"`
	Relay     string `json:"relay,omitempty"`
	Connected bool   `json:"connected"`
	Streaming bool   `json:"streaming"` // false while idle (nobody watching)
	// ConnectedSince is when the current stream connected; verdicts before
	// it (idle or disconnected periods) were not collected.
	ConnectedSince *time.Time `json:"connectedSince,omitempty"`
	Flows          int64      `json:"flows"`
	Rejected       int64      `json:"rejectedFlows,omitempty"`
	Error          string     `json:"error,omitempty"`
}

func (h *hubbleClient) status() hubbleStatus {
	if h == nil {
		return hubbleStatus{}
	}
	h.errMu.Lock()
	defer h.errMu.Unlock()
	st := hubbleStatus{
		Enabled: true, Relay: h.opts.Relay, Connected: h.connected.Load(),
		Streaming: h.active == nil || h.active(), Flows: h.flows.Load(),
		Rejected: h.rejected.Load(), Error: h.lastErr,
	}
	if ns := h.connectedSince.Load(); ns != 0 && st.Connected {
		t := time.Unix(0, ns).UTC()
		st.ConnectedSince = &t
	}
	return st
}

func (h *hubbleClient) setErr(err error) {
	h.errMu.Lock()
	defer h.errMu.Unlock()
	if err == nil {
		h.lastErr = ""
	} else {
		h.lastErr = err.Error()
	}
}

// run keeps a GetFlows stream open while active() holds, reconnecting with
// backoff, and drops it as soon as nobody is watching.
func (h *hubbleClient) run(ctx context.Context) {
	h.log.Info("hubble integration enabled", "relay", h.opts.Relay, "tls", h.opts.TLS)
	backoff := time.Second
	for ctx.Err() == nil {
		if h.active != nil && !h.active() {
			if !sleepCtx(ctx, 2*time.Second) {
				return
			}
			continue
		}
		streamCtx, cancel := context.WithCancel(ctx)
		go func() {
			// Drop the stream once the last viewer is gone.
			t := time.NewTicker(5 * time.Second)
			defer t.Stop()
			for {
				select {
				case <-streamCtx.Done():
					return
				case <-t.C:
					if h.active != nil && !h.active() {
						cancel()
						return
					}
				}
			}
		}()
		start := time.Now()
		err := h.stream(streamCtx)
		cancel()
		h.connected.Store(false)
		h.connectedSince.Store(0)
		if ctx.Err() != nil {
			return
		}
		if err != nil && !errors.Is(err, context.Canceled) {
			h.setErr(err)
			h.log.Warn("hubble stream ended", "err", err)
			if time.Since(start) > time.Minute {
				backoff = time.Second
			}
			if !sleepCtx(ctx, backoff) {
				return
			}
			backoff = min(backoff*2, time.Minute)
		}
	}
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// getFlowsRequest: follow=true and a whitelist of one FlowFilter matching
// PolicyVerdict or Drop events.
func getFlowsRequest() []byte {
	var et1, et2, filter, req []byte
	et1 = pbAppendVarint(et1, 1, ciliumMsgPolicyVerdict) // EventTypeFilter.type
	et2 = pbAppendVarint(et2, 1, ciliumMsgDrop)
	filter = pbAppendBytes(filter, 6, et1) // FlowFilter.event_type
	filter = pbAppendBytes(filter, 6, et2)
	req = pbAppendVarint(req, 3, 1)     // GetFlowsRequest.follow
	req = pbAppendBytes(req, 6, filter) // GetFlowsRequest.whitelist
	return req
}

func (h *hubbleClient) stream(ctx context.Context) error {
	msg := getFlowsRequest()
	body := make([]byte, 5, 5+len(msg))
	binary.BigEndian.PutUint32(body[1:], uint32(len(msg)))
	body = append(body, msg...)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("TE", "trailers")
	resp, err := h.client.Do(req)
	if err != nil {
		return fmt.Errorf("connect to hubble-relay %s: %w", h.opts.Relay, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("hubble-relay returned HTTP %s", resp.Status)
	}
	if err := grpcStatusErr(resp.Header); err != nil { // trailers-only response
		return err
	}
	h.connectedSince.Store(time.Now().UnixNano())
	h.connected.Store(true)
	h.setErr(nil)
	h.log.Info("hubble stream connected", "relay", h.opts.Relay)
	br := bufio.NewReader(resp.Body)
	var hdr [5]byte
	for {
		if _, err := io.ReadFull(br, hdr[:]); err != nil {
			if errors.Is(err, io.EOF) {
				if serr := grpcStatusErr(resp.Trailer); serr != nil {
					return serr
				}
				return errors.New("hubble stream closed by relay")
			}
			return err
		}
		n := binary.BigEndian.Uint32(hdr[1:])
		if hdr[0] != 0 {
			return errors.New("hubble: compressed gRPC message not supported")
		}
		if n > hubbleMaxMessage {
			return fmt.Errorf("hubble: message of %d bytes exceeds limit", n)
		}
		buf := make([]byte, n)
		if _, err := io.ReadFull(br, buf); err != nil {
			return err
		}
		f, node, ok, err := decodeGetFlowsResponse(buf)
		if err != nil {
			if n := h.rejected.Add(1); n&(n-1) == 0 {
				h.log.Warn("rejected invalid Hubble record", "err", err, "count", n)
			}
			continue
		}
		if !ok {
			continue
		}
		if h.onEntry != nil {
			h.onEntry(f.entry(node, h.seq.Add(1)))
		}
		h.flows.Add(1)
	}
}

func grpcStatusErr(h http.Header) error {
	st := h.Get("Grpc-Status")
	if st == "" || st == "0" {
		return nil
	}
	return fmt.Errorf("hubble-relay: gRPC status %s: %s", st, h.Get("Grpc-Message"))
}

// --- Flow decoding ---------------------------------------------------------

type hubbleEndpoint struct {
	namespace, pod, workload, service string
	labels                            []string
	names                             []string // DNS names (source_names / destination_names)
	ip                                string
	port                              int
	workloads                         int
}

type hubbleFlow struct {
	time       time.Time
	verdict    int
	src, dst   hubbleEndpoint
	l4         string
	node       string
	direction  int
	matchType  uint64
	dropReason int
	eventType  int
	isReply    bool
	allowedBy  []api.PolicyRef // in the flow's direction
	deniedBy   []api.PolicyRef
}

func hubbleFields(b []byte, types map[int]int, fn func(pbField) error) error {
	return pbEach(b, func(f pbField) error {
		want, known := types[f.num]
		if !known {
			return nil
		}
		if want == hubbleString {
			if f.typ != pbBytes || len(f.data) > hubbleMaxString || !utf8.Valid(f.data) {
				return fmt.Errorf("hubble field %d: invalid or oversized string", f.num)
			}
		} else if f.typ != want {
			return fmt.Errorf("hubble field %d: wrong wire type", f.num)
		}
		return fn(f)
	})
}

func hubbleAppend[T any](dst *[]T, value T) error {
	if len(*dst) >= hubbleMaxRepeated {
		return errors.New("hubble repeated field exceeds limit")
	}
	*dst = append(*dst, value)
	return nil
}

// decodeGetFlowsResponse returns ok=false for node-status/lost-events messages
// and an error for malformed or oversized flow records.
func decodeGetFlowsResponse(b []byte) (f hubbleFlow, node string, ok bool, err error) {
	if len(b) > hubbleMaxMessage {
		return f, "", false, errors.New("hubble record exceeds message limit")
	}
	err = hubbleFields(b, map[int]int{1: pbBytes, 1000: hubbleString}, func(fl pbField) error {
		switch fl.num {
		case 1:
			if ok {
				return errors.New("duplicate Hubble flow field")
			}
			ok = true
			var err error
			f, err = decodeFlow(fl.data)
			return err
		case 1000:
			node = string(fl.data)
		}
		return nil
	})
	if err != nil {
		return hubbleFlow{}, "", false, err
	}
	if f.node == "" {
		f.node = node
	}
	return f, node, ok, nil
}

func decodeFlow(b []byte) (hubbleFlow, error) {
	var f hubbleFlow
	var egressAllowed, ingressAllowed, egressDenied, ingressDenied []api.PolicyRef
	types := map[int]int{
		1: pbBytes, 2: pbVarint, 5: pbBytes, 6: pbBytes, 8: pbBytes, 9: pbBytes,
		11: hubbleString, 13: hubbleString, 14: hubbleString, 19: pbBytes, 20: pbBytes, 21: pbBytes,
		22: pbVarint, 23: pbVarint, 25: pbVarint, 26: pbBytes,
		21001: pbBytes, 21002: pbBytes, 21004: pbBytes, 21005: pbBytes,
	}
	err := hubbleFields(b, types, func(fl pbField) error {
		switch fl.num {
		case 1:
			var err error
			f.time, err = decodeTimestamp(fl.data)
			return err
		case 2:
			f.verdict = int(fl.v)
		case 5: // IP
			return hubbleFields(fl.data, map[int]int{1: hubbleString, 2: hubbleString}, func(g pbField) error {
				switch g.num {
				case 1:
					f.src.ip = string(g.data)
				case 2:
					f.dst.ip = string(g.data)
				}
				return nil
			})
		case 6:
			return decodeL4(fl.data, &f)
		case 8:
			return decodeEndpoint(fl.data, &f.src)
		case 9:
			return decodeEndpoint(fl.data, &f.dst)
		case 11:
			f.node = string(fl.data)
		case 13:
			return hubbleAppend(&f.src.names, string(fl.data))
		case 14:
			return hubbleAppend(&f.dst.names, string(fl.data))
		case 19: // CiliumEventType
			return hubbleFields(fl.data, map[int]int{1: pbVarint}, func(g pbField) error {
				f.eventType = int(int32(g.v))
				return nil
			})
		case 20:
			return decodeService(fl.data, &f.src.service)
		case 21:
			return decodeService(fl.data, &f.dst.service)
		case 22:
			f.direction = int(fl.v)
		case 23:
			f.matchType = fl.v
		case 25:
			f.dropReason = int(fl.v)
		case 26: // google.protobuf.BoolValue
			return hubbleFields(fl.data, map[int]int{1: pbVarint}, func(g pbField) error {
				f.isReply = g.v != 0
				return nil
			})
		case 21001:
			return decodePolicy(fl.data, &egressAllowed)
		case 21002:
			return decodePolicy(fl.data, &ingressAllowed)
		case 21004:
			return decodePolicy(fl.data, &egressDenied)
		case 21005:
			return decodePolicy(fl.data, &ingressDenied)
		}
		return nil
	})
	if err != nil {
		return hubbleFlow{}, err
	}
	f.allowedBy = append(egressAllowed, ingressAllowed...)
	f.deniedBy = append(egressDenied, ingressDenied...)
	return f, nil
}

func decodeTimestamp(b []byte) (time.Time, error) {
	var sec int64
	var nsec uint64
	err := hubbleFields(b, map[int]int{1: pbVarint, 2: pbVarint}, func(g pbField) error {
		switch g.num {
		case 1:
			sec = int64(g.v)
		case 2:
			nsec = g.v
		}
		return nil
	})
	if err != nil {
		return time.Time{}, err
	}
	if sec < -62135596800 || sec > 253402300799 || nsec >= 1e9 {
		return time.Time{}, errors.New("hubble timestamp out of protobuf range")
	}
	return time.Unix(sec, int64(nsec)).UTC(), nil
}

func decodeL4(b []byte, f *hubbleFlow) error {
	names := [...]string{"", "TCP", "UDP", "ICMPv4", "ICMPv6", "SCTP", "VRRP", "IGMP"}
	return hubbleFields(b, map[int]int{1: pbBytes, 2: pbBytes, 3: pbBytes, 4: pbBytes, 5: pbBytes, 6: pbBytes, 7: pbBytes}, func(g pbField) error {
		f.l4 = names[g.num]
		f.src.port, f.dst.port = 0, 0
		if g.num == 1 || g.num == 2 || g.num == 5 { // TCP / UDP / SCTP carry ports 1 and 2
			return hubbleFields(g.data, map[int]int{1: pbVarint, 2: pbVarint}, func(p pbField) error {
				if p.v > 65535 {
					return errors.New("hubble port out of range")
				}
				switch p.num {
				case 1:
					f.src.port = int(p.v)
				case 2:
					f.dst.port = int(p.v)
				}
				return nil
			})
		}
		return pbEach(g.data, func(pbField) error { return nil })
	})
}

func decodeEndpoint(b []byte, e *hubbleEndpoint) error {
	return hubbleFields(b, map[int]int{3: hubbleString, 4: hubbleString, 5: hubbleString, 6: pbBytes}, func(g pbField) error {
		switch g.num {
		case 3:
			e.namespace = string(g.data)
		case 4:
			return hubbleAppend(&e.labels, string(g.data))
		case 5:
			e.pod = string(g.data)
		case 6: // Workload{name=1, kind=2}
			if e.workloads >= hubbleMaxRepeated {
				return errors.New("hubble workloads exceed limit")
			}
			e.workloads++
			return hubbleFields(g.data, map[int]int{1: hubbleString}, func(w pbField) error {
				if e.workload == "" {
					e.workload = string(w.data)
				}
				return nil
			})
		}
		return nil
	})
}

func decodeService(b []byte, dst *string) error {
	var name, ns string
	err := hubbleFields(b, map[int]int{1: hubbleString, 2: hubbleString}, func(g pbField) error {
		switch g.num {
		case 1:
			name = string(g.data)
		case 2:
			ns = string(g.data)
		}
		return nil
	})
	if ns != "" && name != "" {
		name = ns + "/" + name
	}
	*dst = name
	return err
}

func decodePolicy(b []byte, dst *[]api.PolicyRef) error {
	var r api.PolicyRef
	err := hubbleFields(b, map[int]int{1: hubbleString, 2: hubbleString, 5: hubbleString}, func(g pbField) error {
		switch g.num {
		case 1:
			r.Name = string(g.data)
		case 2:
			r.Namespace = string(g.data)
		case 5:
			r.Kind = string(g.data)
		}
		return nil
	})
	if err != nil {
		return err
	}
	return hubbleAppend(dst, r)
}

var hubbleVerdicts = map[int]string{0: "UNKNOWN", 1: "FORWARDED", 2: "DROPPED", 3: "ERROR", 4: "AUDIT", 5: "REDIRECTED", 6: "TRACED", 7: "TRANSLATED"}

// policyMatchTypes names policy_match_type (pkg/monitor/api.PolicyMatch*).
var policyMatchTypes = map[uint64]string{0: "none", 1: "l3-only", 2: "l3-l4", 3: "l4-only", 4: "all"}

// dropReasons names flow.DropReason values (api/v1/flow/flow.proto).
var dropReasons = map[int]string{
	130: "INVALID_SOURCE_MAC",
	131: "INVALID_DESTINATION_MAC",
	132: "INVALID_SOURCE_IP",
	133: "POLICY_DENIED",
	134: "INVALID_PACKET_DROPPED",
	135: "CT_TRUNCATED_OR_INVALID_HEADER",
	136: "CT_MISSING_TCP_ACK_FLAG",
	137: "CT_UNKNOWN_L4_PROTOCOL",
	138: "CT_CANNOT_CREATE_ENTRY_FROM_PACKET",
	139: "UNSUPPORTED_L3_PROTOCOL",
	140: "MISSED_TAIL_CALL",
	141: "ERROR_WRITING_TO_PACKET",
	142: "UNKNOWN_L4_PROTOCOL",
	143: "UNKNOWN_ICMPV4_CODE",
	144: "UNKNOWN_ICMPV4_TYPE",
	145: "UNKNOWN_ICMPV6_CODE",
	146: "UNKNOWN_ICMPV6_TYPE",
	147: "ERROR_RETRIEVING_TUNNEL_KEY",
	148: "ERROR_RETRIEVING_TUNNEL_OPTIONS",
	149: "INVALID_GENEVE_OPTION",
	150: "UNKNOWN_L3_TARGET_ADDRESS",
	151: "STALE_OR_UNROUTABLE_IP",
	152: "NO_MATCHING_LOCAL_CONTAINER_FOUND",
	153: "ERROR_WHILE_CORRECTING_L3_CHECKSUM",
	154: "ERROR_WHILE_CORRECTING_L4_CHECKSUM",
	155: "CT_MAP_INSERTION_FAILED",
	156: "INVALID_IPV6_EXTENSION_HEADER",
	157: "IP_FRAGMENTATION_NOT_SUPPORTED",
	158: "SERVICE_BACKEND_NOT_FOUND",
	160: "NO_TUNNEL_OR_ENCAPSULATION_ENDPOINT",
	161: "FAILED_TO_INSERT_INTO_PROXYMAP",
	162: "REACHED_EDT_RATE_LIMITING_DROP_HORIZON",
	163: "UNKNOWN_CONNECTION_TRACKING_STATE",
	164: "LOCAL_HOST_IS_UNREACHABLE",
	165: "NO_CONFIGURATION_AVAILABLE_TO_PERFORM_POLICY_DECISION",
	166: "UNSUPPORTED_L2_PROTOCOL",
	167: "NO_MAPPING_FOR_NAT_MASQUERADE",
	168: "UNSUPPORTED_PROTOCOL_FOR_NAT_MASQUERADE",
	169: "FIB_LOOKUP_FAILED",
	170: "ENCAPSULATION_TRAFFIC_IS_PROHIBITED",
	171: "INVALID_IDENTITY",
	172: "UNKNOWN_SENDER",
	173: "NAT_NOT_NEEDED",
	174: "IS_A_CLUSTERIP",
	175: "FIRST_LOGICAL_DATAGRAM_FRAGMENT_NOT_FOUND",
	176: "FORBIDDEN_ICMPV6_MESSAGE",
	177: "DENIED_BY_LB_SRC_RANGE_CHECK",
	178: "SOCKET_LOOKUP_FAILED",
	179: "SOCKET_ASSIGN_FAILED",
	180: "PROXY_REDIRECTION_NOT_SUPPORTED_FOR_PROTOCOL",
	181: "POLICY_DENY",
	182: "VLAN_FILTERED",
	183: "INVALID_VNI",
	184: "INVALID_TC_BUFFER",
	185: "NO_SID",
	186: "MISSING_SRV6_STATE",
	187: "NAT46",
	188: "NAT64",
	189: "AUTH_REQUIRED",
	190: "CT_NO_MAP_FOUND",
	191: "SNAT_NO_MAP_FOUND",
	192: "INVALID_CLUSTER_ID",
	193: "UNSUPPORTED_PROTOCOL_FOR_DSR_ENCAP",
	194: "NO_EGRESS_GATEWAY",
	195: "UNENCRYPTED_TRAFFIC",
	196: "TTL_EXCEEDED",
	197: "NO_NODE_ID",
	198: "DROP_RATE_LIMITED",
	199: "IGMP_HANDLED",
	200: "IGMP_SUBSCRIBED",
	201: "MULTICAST_HANDLED",
	202: "DROP_HOST_NOT_READY",
	203: "DROP_EP_NOT_READY",
	204: "DROP_NO_EGRESS_IP",
	205: "DROP_PUNT_PROXY",
	207: "DROP_FRAG_NOT_FOUND_WORLD",
}

func dropReasonName(n int) string {
	if s, ok := dropReasons[n]; ok {
		return s
	}
	if n == 0 {
		return ""
	}
	return "DROP_" + strconv.Itoa(n)
}

// endpoint renders a Hubble endpoint as an api.Endpoint: pod name when Cilium
// knows the workload, else the service or DNS name, else the reserved
// identity ("world", "host", ...) from its labels.
func (e hubbleEndpoint) endpoint() api.Endpoint {
	out := api.Endpoint{IP: e.ip, Port: e.port, Name: e.pod, Namespace: e.namespace, Workload: e.workload}
	if out.Name == "" && e.service != "" {
		out.Name = e.service
	}
	if out.Name == "" && len(e.names) > 0 {
		out.Name = e.names[0]
	}
	if out.Name == "" {
		for _, l := range e.labels {
			if rest, ok := strings.CutPrefix(l, "reserved:"); ok {
				out.Name = rest
				break
			}
		}
	}
	return out
}

func (f hubbleFlow) entry(node string, seq uint64) *api.Entry {
	if f.node == "" {
		f.node = node
	}
	verdict := hubbleVerdicts[f.verdict]
	if verdict == "" {
		verdict = "VERDICT_" + strconv.Itoa(f.verdict)
	}
	pv := &api.PolicyVerdict{
		Verdict:    verdict,
		L4:         f.l4,
		DropReason: dropReasonName(f.dropReason),
		AllowedBy:  f.allowedBy,
		DeniedBy:   f.deniedBy,
	}
	switch f.direction {
	case 1:
		pv.Direction = "ingress"
	case 2:
		pv.Direction = "egress"
	}
	switch f.eventType {
	case ciliumMsgPolicyVerdict:
		pv.Event = "policy-verdict"
		pv.MatchType = policyMatchTypes[f.matchType]
	case ciliumMsgDrop:
		pv.Event = "drop"
	}
	status := "success"
	switch verdict {
	case "DROPPED", "ERROR":
		status = "error"
	case "AUDIT":
		status = "warning"
	}
	src, dst := f.src.endpoint(), f.dst.endpoint()
	flow := strings.TrimSpace(f.l4 + " " + hostPort(src) + " → " + hostPort(dst))
	if pv.Direction != "" {
		flow += " (" + pv.Direction + ")"
	}
	ts := f.time
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	return &api.Entry{
		ID:             "cilium-" + f.node + "-" + strconv.FormatUint(seq, 36),
		Protocol:       api.ProtocolCilium,
		LatencyUnknown: true,
		Timestamp:      ts,
		Node:           f.node,
		Source:         src,
		Destination:    dst,
		Request:        api.Payload{Summary: flow},
		Response:       api.Payload{Summary: verdictSummary(pv)},
		Status:         status,
		Policy:         pv,
	}
}

func hostPort(e api.Endpoint) string {
	h := e.Name
	if h == "" {
		h = e.IP
	} else if e.Namespace != "" {
		h = e.Namespace + "/" + h
	}
	if e.Port > 0 {
		return h + ":" + strconv.Itoa(e.Port)
	}
	return h
}

// verdictSummary reads like "FORWARDED by shop/allow-frontend" or
// "DROPPED: POLICY_DENIED (no rule allows it)".
func verdictSummary(pv *api.PolicyVerdict) string {
	refs := pv.AllowedBy
	if pv.Verdict == "DROPPED" {
		refs = pv.DeniedBy
	}
	names := make([]string, 0, len(refs))
	for _, r := range refs {
		names = append(names, r.Key())
	}
	s := pv.Verdict
	if pv.DropReason != "" {
		s += ": " + pv.DropReason
	}
	switch {
	case len(names) > 0 && pv.Verdict == "DROPPED":
		s += " by " + strings.Join(names, ", ")
	case len(names) > 0:
		s += " by " + strings.Join(names, ", ")
	case pv.DropReason == "POLICY_DENIED":
		s += " (no rule allows it)"
	}
	return s
}
