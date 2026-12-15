// Package api defines the wire contract shared by the worker, the hub and the
// front-end. An Entry is a single reconstructed L7 interaction (a request paired
// with its response) captured on the wire.
package api

import (
	"encoding/json"
	"time"
)

// Protocol identifies the L7 protocol of an Entry.
type Protocol string

const (
	ProtocolHTTP      Protocol = "http"
	ProtocolDNS       Protocol = "dns"
	ProtocolRedis     Protocol = "redis"
	ProtocolValkey    Protocol = "valkey" // Redis-compatible RESP; distinguished only by config
	ProtocolMemcached Protocol = "memcached"
	ProtocolPostgres  Protocol = "postgres"
	ProtocolMySQL     Protocol = "mysql"   // MySQL / MariaDB client-server protocol
	ProtocolMongo     Protocol = "mongodb" // MongoDB wire protocol (label matches wellKnownPorts)
	ProtocolKafka     Protocol = "kafka"   // Kafka wire protocol (label matches wellKnownPorts)
	ProtocolAMQP      Protocol = "amqp"    // RabbitMQ / AMQP 0-9-1
	ProtocolWS        Protocol = "ws"      // WebSocket frames after an HTTP 101 Upgrade (RFC 6455)
	ProtocolTCP       Protocol = "tcp"     // generic L4 flow (undissected TCP)
	ProtocolUDP       Protocol = "udp"     // generic L4 flow (non-DNS UDP)
	ProtocolICMP      Protocol = "icmp"    // ICMP echo / errors
	ProtocolCilium    Protocol = "cilium"  // Cilium policy verdict / drop event, streamed from Hubble (not captured)
)

// Endpoint is one side of a captured conversation.
type Endpoint struct {
	IP   string `json:"ip"`
	Port int    `json:"port"`
	// Name is a best-effort human label (k8s pod/service, or resolved host).
	Name string `json:"name,omitempty"`
	// Namespace is the k8s namespace when known.
	Namespace string `json:"namespace,omitempty"`
	// Workload is the owning controller (Deployment/StatefulSet/...) when known.
	// Unlike Name (a churning pod name), it is stable across pod restarts.
	Workload string `json:"workload,omitempty"`
}

// Payload holds the protocol-specific request or response details. Fields are
// populated per-protocol; unused ones stay empty so the same shape serialises
// cleanly to the front-end.
type Payload struct {
	// Common
	Summary string            `json:"summary,omitempty"` // one-line human description
	Headers map[string]string `json:"headers,omitempty"`
	Body    string            `json:"body,omitempty"`
	Size    int               `json:"size,omitempty"`

	// HTTP
	Method     string `json:"method,omitempty"`
	Path       string `json:"path,omitempty"`
	Host       string `json:"host,omitempty"`
	StatusCode int    `json:"statusCode,omitempty"`

	// DNS
	Question string `json:"question,omitempty"`
	Answer   string `json:"answer,omitempty"`

	// Redis
	Command string `json:"command,omitempty"`

	// Postgres / MySQL (both surface SQL text via Query and result rows via
	// RowCount, so those scalars are shared).
	Query    string `json:"query,omitempty"`
	RowCount int    `json:"rowCount,omitempty"`

	// AMQP (RabbitMQ 0-9-1). The AMQP method name (e.g. "Publish") reuses the
	// shared Method field above; Class (e.g. "Basic") is AMQP-only.
	Exchange    string      `json:"exchange,omitempty"`
	RoutingKey  string      `json:"routingKey,omitempty"`
	Queue       string      `json:"queue,omitempty"`
	DeliveryTag uint64      `json:"deliveryTag,omitempty"`
	Class       string      `json:"class,omitempty"`
	AMQP        *AMQPDetail `json:"amqp,omitempty"`
	// Basic content-header properties (DIS-9). The content-type property
	// reuses the shared ContentType field below.
	CorrelationID string `json:"correlationId,omitempty"`
	ReplyTo       string `json:"replyTo,omitempty"`
	MessageID     string `json:"messageId,omitempty"`

	// L4 flows (tcp/udp/icmp)
	Packets int64  `json:"packets,omitempty"`
	Bytes   int64  `json:"bytes,omitempty"`
	Flags   string `json:"flags,omitempty"` // e.g. "SYN,FIN" for TCP

	// WebSocket (DIS-6). Standalone post-Upgrade frames (Protocol "ws"): the
	// frame's descriptive fields go here (there is no request/response pairing
	// for an async frame). WSOpcode is the RFC 6455 opcode name
	// ("text"|"binary"|"close"|"ping"|"pong"|"continuation"); the bounded
	// payload preview reuses the shared Body/Summary/Size fields above.
	WSOpcode string `json:"wsOpcode,omitempty"`

	// Full-fidelity extras (additive; protocol-specific sub-objects). Old
	// front-ends ignore these; the canonical scalars above stay the values the
	// IFL filter reads.
	ContentType string           `json:"contentType,omitempty"`
	Truncated   bool             `json:"truncated,omitempty"` // Body was cut at the capture cap
	Raw         *RawView         `json:"raw,omitempty"`
	HTTP        *HTTPDetail      `json:"http,omitempty"`
	DNS         *DNSDetail       `json:"dns,omitempty"`
	Redis       *RedisDetail     `json:"redis,omitempty"`
	Memcached   *MemcachedDetail `json:"memcached,omitempty"`
	Postgres    *PGDetail        `json:"postgres,omitempty"`
	MySQL       *MySQLDetail     `json:"mysql,omitempty"`
	Mongo       *MongoDetail     `json:"mongo,omitempty"`
	Kafka       *KafkaDetail     `json:"kafka,omitempty"`
}

// AMQPDetail describes the scope of a standalone AMQP method.
type AMQPDetail struct {
	Channel     *uint16 `json:"channel,omitempty"`
	DeliveryTag string  `json:"deliveryTag,omitempty"` // exact uint64, including zero, for JSON clients
	Multiple    *bool   `json:"multiple,omitempty"`
	Requeue     *bool   `json:"requeue,omitempty"`
	Redelivered *bool   `json:"redelivered,omitempty"`
}

// L4Info is connection-level L2/L3/L4 metadata, captured from the packet
// headers at route() time (not available to the reassembled L7 stream).
type L4Info struct {
	SrcMAC    string `json:"srcMac,omitempty"`
	DstMAC    string `json:"dstMac,omitempty"`
	IPVersion int    `json:"ipVersion,omitempty"` // 4 or 6
	TTL       int    `json:"ttl,omitempty"`       // last client->server TTL/HopLimit
	IPFlags   string `json:"ipFlags,omitempty"`   // "DF"|"MF"|"DF,MF"
	// TCP (empty for udp/icmp)
	ClientTCPFlags string  `json:"clientTcpFlags,omitempty"` // union seen client->server, e.g. "SYN,ACK,FIN"
	ServerTCPFlags string  `json:"serverTcpFlags,omitempty"`
	SeqStart       uint32  `json:"seqStart,omitempty"` // client ISN (from SYN)
	AckStart       uint32  `json:"ackStart,omitempty"` // server ISN (from SYN-ACK)
	Window         int     `json:"window,omitempty"`   // last client advertised window
	MSS            int     `json:"mss,omitempty"`      // from SYN option
	Retransmits    int     `json:"retransmits,omitempty"`
	RTTMs          float64 `json:"rttMs,omitempty"`      // handshake SYN->SYN-ACK estimate
	DurationMs     int64   `json:"durationMs,omitempty"` // firstSeen..lastSeen
	// per-direction accounting (client = ephemeral/higher port heuristic)
	ClientBytes   int64 `json:"clientBytes,omitempty"`
	ServerBytes   int64 `json:"serverBytes,omitempty"`
	ClientPackets int64 `json:"clientPackets,omitempty"`
	ServerPackets int64 `json:"serverPackets,omitempty"`
	// Decoded header block, bounded hex+ascii dump of the first packet's L2/L3/L4.
	HeaderHex string   `json:"headerHex,omitempty"`
	TLS       *TLSInfo `json:"tls,omitempty"` // only when a TLS ClientHello/ServerHello is sniffable (or via eBPF later)
}

// TLSInfo carries best-effort TLS handshake metadata (SNI, ALPN, version).
type TLSInfo struct {
	SNI     string `json:"sni,omitempty"`
	ALPN    string `json:"alpn,omitempty"`
	Version string `json:"version,omitempty"` // "TLS1.2"|"TLS1.3"
	Cipher  string `json:"cipher,omitempty"`
}

// RawView is a bounded sample of one direction's application bytes.
//
// Data is the sample itself, base64 on the wire (Go marshals []byte that way).
// Hex is the legacy form: the same bytes pre-rendered as a `hexdump -C`-style
// text block by the worker. Hex is ~4.94x the size of the bytes it describes
// (79 characters per 16 bytes) against base64's 1.33x, and rendering it cost
// the worker more CPU than dissection did, so current workers populate Data and
// leave Hex empty — the dump is rendered in the browser, from Data, only for
// the one entry whose detail panel is open.
//
// Hex is retained, not removed: a worker older than its hub still sends it, so
// every consumer must read Data first and fall back to parsing Hex. See
// pcapPayloadBytes (internal/hub/pcap.go) and payloadBytes (ui/src/pcap.ts) for
// the two decoders that implement that order.
//
// HTTP, Redis, Valkey, PostgreSQL, MySQL, MongoDB, Kafka and AMQP share a
// directional connection prefix across entries. It can contain earlier messages
// or read-ahead from later ones. PCAP exporters use the selected message's
// body or summary for these protocols (issues #177 and #219).
type RawView struct {
	Data      []byte `json:"data,omitempty"`  // captured bytes, base64-encoded on the wire
	Hex       string `json:"hex,omitempty"`   // legacy pre-rendered "0000  48 54 54 50 ...  HTTP..." block
	Bytes     int    `json:"bytes,omitempty"` // total bytes seen before truncation
	Truncated bool   `json:"truncated,omitempty"`
}

type HTTPBodyState string

const (
	HTTPBodyComplete         HTTPBodyState = "complete"
	HTTPBodyTruncatedPreview HTTPBodyState = "truncated-preview"
	HTTPBodyIncomplete       HTTPBodyState = "incomplete"
	HTTPBodyOpen             HTTPBodyState = "open"
)

// HTTPDetail is the rich HTTP request/response extras.
type HTTPDetail struct {
	Version          string            `json:"version,omitempty"` // "HTTP/1.1"
	Query            map[string]string `json:"query,omitempty"`   // parsed query params (request side)
	ContentType      string            `json:"contentType,omitempty"`
	TTFBMs           int64             `json:"ttfbMs,omitempty"`          // request start -> first final response byte
	TimingSource     string            `json:"timingSource,omitempty"`    // capture, parser, or demo
	UploadMs         *int64            `json:"uploadMs,omitempty"`        // request start -> end
	FinalTTFBMs      *int64            `json:"finalTtfbMs,omitempty"`     // request end -> final response start, floored at zero
	DownloadMs       *int64            `json:"downloadMs,omitempty"`      // final response start -> end
	UploadOverlapMs  *int64            `json:"uploadOverlapMs,omitempty"` // how early the response started before the upload ended
	BodyState        HTTPBodyState     `json:"bodyState,omitempty"`
	ObservedBytes    *int64            `json:"observedBytes,omitempty"` // framed body bytes, before content decompression
	TransferEncoding []string          `json:"transferEncoding,omitempty"`
	Trailers         map[string]string `json:"trailers,omitempty"`
}

// HTTP2Detail describes one client-initiated stream on an observed h2c connection.
type HTTP2Detail struct {
	StreamID  uint32      `json:"streamId"`
	Outcome   string      `json:"outcome"` // complete | incomplete | reset | unknown (gRPC status not observed/valid)
	Reason    string      `json:"reason,omitempty"`
	ResetCode *uint32     `json:"resetCode,omitempty"`
	GRPC      *GRPCDetail `json:"grpc,omitempty"`
}

type GRPCDetail struct {
	Service string `json:"service,omitempty"`
	Method  string `json:"method,omitempty"`
	Status  *int   `json:"status,omitempty"` // observed terminal grpc-status, including zero (OK)
}

// DNSQuestion is one question section entry.
type DNSQuestion struct {
	Name  string `json:"name"`
	Type  string `json:"type"` // "A","AAAA","CNAME",...
	Class string `json:"class,omitempty"`
}

// DNSRecord is one resource record (answer/authority/additional).
type DNSRecord struct {
	Name       string `json:"name"`
	Type       string `json:"type"`
	TTL        uint32 `json:"ttl,omitempty"` // cache TTL in seconds
	Data       string `json:"data"`          // rendered rdata (IP, target, TXT, ...)
	TTLPresent bool   `json:"-"`             // distinguishes an observed zero TTL from an absent TTL
}

// MarshalJSON retains legacy omission of zero TTLs unless explicitly observed.
func (r DNSRecord) MarshalJSON() ([]byte, error) {
	var ttl *uint32
	if r.TTLPresent || r.TTL != 0 {
		ttl = &r.TTL
	}
	return json.Marshal(struct {
		Name string  `json:"name"`
		Type string  `json:"type"`
		TTL  *uint32 `json:"ttl,omitempty"`
		Data string  `json:"data"`
	}{Name: r.Name, Type: r.Type, TTL: ttl, Data: r.Data})
}

// UnmarshalJSON remembers whether a cache TTL was present on the wire.
func (r *DNSRecord) UnmarshalJSON(data []byte) error {
	type record DNSRecord
	var decoded struct {
		*record
		TTL *uint32 `json:"ttl"`
	}
	decoded.record = (*record)(r)
	if err := json.Unmarshal(data, &decoded); err != nil {
		return err
	}
	r.TTL = 0
	r.TTLPresent = decoded.TTL != nil
	if decoded.TTL != nil {
		r.TTL = *decoded.TTL
	}
	return nil
}

// DNSDetail is the fully decoded DNS message.
type DNSDetail struct {
	ID            int           `json:"id,omitempty"`
	Questions     []DNSQuestion `json:"questions,omitempty"`
	Answers       []DNSRecord   `json:"answers,omitempty"`
	Authority     []DNSRecord   `json:"authority,omitempty"`
	Additional    []DNSRecord   `json:"additional,omitempty"`
	Rcode         string        `json:"rcode,omitempty"`
	Authoritative bool          `json:"authoritative,omitempty"`
	RecursionAvl  bool          `json:"recursionAvailable,omitempty"`
	Outcome       string        `json:"outcome,omitempty"`
	Transport     string        `json:"transport,omitempty"`
	Truncated     bool          `json:"truncated,omitempty"` // DNS header TC bit
}

// RedisDetail is the rich RESP request/response extras.
type RedisDetail struct {
	Args           []string          `json:"args,omitempty"`          // full command incl. every arg (request)
	Reply          string            `json:"reply,omitempty"`         // fully rendered reply (response)
	ReplyType      string            `json:"replyType,omitempty"`     // "string"|"array"|"error"|"integer"|"map"|"set"|"push"|"null"
	DBIndex        int               `json:"dbIndex,omitempty"`       // tracked from successful SELECT n
	PipelineDepth  int               `json:"pipelineDepth,omitempty"` // outstanding pipelined requests when this one was queued
	Attributes     map[string]string `json:"attributes,omitempty"`    // RESP3 |attribute pairs
	ErrorKind      string            `json:"errorKind,omitempty"`
	Slot           *int              `json:"slot,omitempty"` // non-nil on a parsed cluster redirect, including slot 0
	RedirectTarget string            `json:"redirectTarget,omitempty"`
}

// MemcachedDetail carries counts and outcomes only; keys and values are not retained.
type MemcachedDetail struct {
	Command    string `json:"command,omitempty"`
	Outcome    string `json:"outcome,omitempty"`
	Keys       int    `json:"keys,omitempty"`       // requested retrieval keys
	Hits       *int   `json:"hits,omitempty"`       // returned values, including zero on a miss
	ValueBytes *int64 `json:"valueBytes,omitempty"` // submitted (storage) or returned (retrieval)
}

// PGColumn is one RowDescription column.
type PGColumn struct {
	Name    string `json:"name"`
	TypeOID int    `json:"typeOid,omitempty"`
	Type    string `json:"type,omitempty"` // resolved name for common OIDs
}

// PGError is a decoded ErrorResponse.
type PGError struct {
	Severity string `json:"severity,omitempty"`
	Code     string `json:"code,omitempty"`
	Message  string `json:"message,omitempty"`
	Detail   string `json:"detail,omitempty"`
	Hint     string `json:"hint,omitempty"`
	Where    string `json:"where,omitempty"`
}

// PGDetail is the rich Postgres request/response extras.
type PGDetail struct {
	Operation     string     `json:"operation,omitempty"` // extended-protocol operation, e.g. EXECUTE
	StatementName string     `json:"statementName,omitempty"`
	Portal        string     `json:"portal,omitempty"`
	Params        []string   `json:"params,omitempty"`  // bind parameter values (request)
	Columns       []PGColumn `json:"columns,omitempty"` // RowDescription (response)
	Tag           string     `json:"tag,omitempty"`     // CommandComplete tag
	Error         *PGError   `json:"error,omitempty"`
	TxStatus      string     `json:"txStatus,omitempty"` // "I"|"T"|"E" from ReadyForQuery
	RowsAffected  int        `json:"rowsAffected,omitempty"`
	ResultCount   int        `json:"resultCount,omitempty"`
	Results       []PGResult `json:"results,omitempty"` // bounded simple-query results in wire order
}

type PGResult struct {
	Tag          string `json:"tag,omitempty"`
	RowsReturned int    `json:"rowsReturned,omitempty"`
	RowsAffected int    `json:"rowsAffected,omitempty"`
	SQLState     string `json:"sqlstate,omitempty"`
}

// MySQLDetail is the rich MySQL request/response extras (DIS-11).
type MySQLDetail struct {
	// Command is the client command name on the request side
	// ("COM_QUERY"|"COM_STMT_PREPARE"|"COM_STMT_EXECUTE"|...); the SQL text
	// itself reuses the shared Payload.Query field.
	Command string `json:"command,omitempty"`
	// ErrorCode/ErrorMessage decode an ERR packet on the response side.
	ErrorCode    int           `json:"errorCode,omitempty"`
	ErrorMessage string        `json:"errorMessage,omitempty"`
	SQLState     string        `json:"sqlstate,omitempty"`
	ResultState  string        `json:"resultState,omitempty"` // complete|partial|error
	ResultCount  int           `json:"resultCount,omitempty"`
	RowsReturned int           `json:"rowsReturned,omitempty"`
	RowsAffected uint64        `json:"rowsAffected,omitempty"`
	Results      []MySQLResult `json:"results,omitempty"`
}

type MySQLResult struct {
	Kind         string        `json:"kind"` // rows|ok|error
	RowsReturned int           `json:"rowsReturned,omitempty"`
	RowsAffected uint64        `json:"rowsAffected,omitempty"`
	ColumnCount  int           `json:"columnCount,omitempty"`
	Columns      []MySQLColumn `json:"columns,omitempty"`
}

type MySQLColumn struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

// MongoDetail is the rich MongoDB request/response extras (DIS-11). The command
// name + collection are extracted from the OP_MSG section-0 BSON document on the
// request side; ok/errmsg from the reply document on the response side.
type MongoDetail struct {
	Command    string `json:"command,omitempty"`    // "find"|"insert"|"update"|"delete"|"aggregate"|...
	Collection string `json:"collection,omitempty"` // target collection (filter field mongo.collection)
	Database   string `json:"database,omitempty"`   // $db
	OK         bool   `json:"ok,omitempty"`         // response ok:1 (false on error/ok:0)
	ErrMsg     string `json:"errmsg,omitempty"`     // response error message
}

// KafkaDetail is the rich Kafka request/response extras (DIS-8). The api_key
// name + api_version + client_id + topic are extracted from the request header
// and body; error_code from the response body where cheaply parseable. Requests
// and responses are paired exactly by CorrelationID (not FIFO).
type KafkaDetail struct {
	APIKey         string           `json:"apiKey,omitempty"`        // request api_key name ("Produce"|"Fetch"|"Metadata"|"ApiVersions"|...) — filter field kafka.apikey
	APIVersion     int              `json:"apiVersion,omitempty"`    // request api_version
	Topic          string           `json:"topic,omitempty"`         // first topic name for Produce/Fetch/Metadata on non-flexible versions — filter field kafka.topic
	ClientID       string           `json:"clientId,omitempty"`      // request header client_id
	ErrorCode      int              `json:"errorCode,omitempty"`     // first observed nonzero response error_code
	CorrelationID  int32            `json:"correlationId,omitempty"` // request/response correlation id used for pairing
	GroupID        string           `json:"groupId,omitempty"`
	DecodeState    KafkaDecodeState `json:"decodeState,omitempty"`
	ErrorTopic     string           `json:"errorTopic,omitempty"` // name or topic ID
	ErrorPartition *int32           `json:"errorPartition,omitempty"`
}

type KafkaDecodeState string

const (
	KafkaDecoded KafkaDecodeState = "decoded" // a definitive error or all applicable outcomes are known
	KafkaPartial KafkaDecodeState = "partial" // scanned some outcomes, but cannot determine success
	KafkaUnknown KafkaDecodeState = "unknown" // no outcome decoded
)

const (
	PairingUnpairedRequest  = "unpaired-request"
	PairingUnpairedResponse = "unpaired-response"
)

// ICMPv4Info identifies the observed ICMP packet, including zero-valued types.
type ICMPv4Info struct {
	Type uint8  `json:"type"`
	Code uint8  `json:"code"`
	ID   uint16 `json:"id"`
	Seq  uint16 `json:"seq"`
}

// Entry is a single captured L7 interaction. It is the atomic unit streamed
// from worker -> hub -> front.
type Entry struct {
	ID        string    `json:"id"`
	Protocol  Protocol  `json:"protocol"`
	Timestamp time.Time `json:"timestamp"`
	ElapsedMs int64     `json:"elapsedMs"` // request->response latency; not measured on open snapshots
	// LatencyUnknown distinguishes missing timing from a measured zero, even
	// when both sides of an exchange were observed.
	LatencyUnknown bool `json:"latencyUnknown,omitempty"`
	// CaptureEpoch is worker-local metadata for validating queued entries.
	CaptureEpoch uint64 `json:"-"`
	// HubCaptureGeneration is hub-local metadata for matching HTTP completions.
	HubCaptureGeneration string `json:"-"`
	// HTTPStreamFinal is worker queue metadata, sent in Envelope.HTTPUpdates.
	HTTPStreamFinal bool `json:"-"`
	// HTTPStreamRevision is assigned by the hub when an open response ends.
	HTTPStreamRevision bool     `json:"httpStreamRevision,omitempty"`
	Node               string   `json:"node"`             // capturing node/worker
	NodeIP             string   `json:"nodeIp,omitempty"` // capturing node's host IP (status.hostIP; empty when not injected, e.g. demo mode)
	Source             Endpoint `json:"src"`
	Destination        Endpoint `json:"dst"`
	Request            Payload  `json:"request"`
	Response           Payload  `json:"response"`
	// Status is a normalised outcome: "success" | "warning" | "error", or
	// empty when no outcome is known (e.g. unknown or partial Kafka decoding).
	Status string `json:"status"`
	// StatusCode is a protocol-agnostic numeric code (HTTP status, etc.) used
	// for quick colouring in the UI.
	StatusCode int `json:"statusCode"`
	// Pairing marks a one-sided observation for which no latency was measured.
	Pairing       string `json:"pairing,omitempty"`
	PairingReason string `json:"pairingReason,omitempty"`
	OneWay        bool   `json:"oneWay,omitempty"`
	// DirectionalRaw marks generic flow samples assigned to their observed sender.
	DirectionalRaw bool        `json:"directionalRaw,omitempty"`
	ICMPv4         *ICMPv4Info `json:"icmpv4,omitempty"`
	// L4 is connection-level L2/L3/L4 metadata for TCP/UDP entries (nil for
	// entries captured mid-connection or without header context).
	L4 *L4Info `json:"l4,omitempty"`
	// Seq is a hub-assigned monotonic sequence number (see store.add),
	// usable as a pagination anchor that survives the anchored entry itself
	// aging out of the ring buffer (unlike an ID-based anchor). Zero on
	// entries from a hub that predates this field.
	Seq int64 `json:"seq,omitempty"`
	// Rev counts the late corrections (k8s identity, AppSec verdict) the hub
	// has applied to this entry since ingest. Of two copies with the same
	// (ID, Seq), the higher Rev is the newer one.
	Rev int `json:"rev,omitempty"`
	// TraceID is an end-to-end correlation id extracted from an HTTP request's
	// headers (EXT-3): the W3C traceparent trace-id, else x-request-id, else
	// x-correlation-id. It lets a single request be followed across the
	// front->api->db chain (filter field trace.id). Empty when no correlation
	// header was present; never fabricated.
	TraceID string `json:"traceId,omitempty"`
	// Policy is the Cilium network-policy verdict of a ProtocolCilium entry,
	// streamed from Hubble by the hub (nil on every captured entry).
	Policy *PolicyVerdict `json:"policy,omitempty"`
	AppSec *AppSecVerdict `json:"appsec,omitempty"`
	HTTP2  *HTTP2Detail   `json:"http2,omitempty"`
	// Crossings are hub-classified observations: the direct leg and, if
	// inferred, a separate logical ingress path.
	Crossings        []NamespaceCrossing `json:"crossings,omitempty"`
	IngressAmbiguous bool                `json:"ingressAmbiguous,omitempty"`
	// Compact marks a hub-projected row (live stream, /ws?view=compact): no
	// headers, bodies, raw samples or heavy protocol detail. Long previews
	// are clipped. GET /api/entry/{id} returns the full entry.
	Compact bool `json:"compact,omitempty"`
}

// HTTPResponseOpen reports whether this is a provisional response snapshot.
func (e *Entry) HTTPResponseOpen() bool {
	return e.Protocol == ProtocolHTTP && e.Response.HTTP != nil && e.Response.HTTP.BodyState == HTTPBodyOpen
}

// HasLatency reports whether ElapsedMs represents a complete timing observation.
func (e *Entry) HasLatency() bool {
	switch e.Protocol {
	case ProtocolAMQP, ProtocolWS, ProtocolICMP, ProtocolCilium:
		// Older standalone entries do not carry LatencyUnknown.
		return false
	}
	return !e.LatencyUnknown && e.Pairing == "" && !e.HTTPResponseOpen() &&
		!(e.Protocol == ProtocolMemcached && e.Request.Memcached != nil && e.Request.Memcached.Outcome == "noreply")
}

// AppSecVerdict is a detection-only annotation, not an applied remediation.
type AppSecVerdict struct {
	Action     string    `json:"action"`
	HTTPStatus int       `json:"httpStatus,omitempty"` // status received from AppSec, not the original response
	CheckedAt  time.Time `json:"checkedAt"`
}

type NamespaceCrossing struct {
	Src      string   `json:"src"`
	Dst      string   `json:"dst"`
	Via      string   `json:"via"`
	Signals  []string `json:"signals"`
	Expected bool     `json:"expected"`
}

// PolicyVerdict is one Cilium policy decision (a PolicyVerdict or Drop event
// from Hubble): what Cilium did with a new flow, and which
// CiliumNetworkPolicy / CiliumClusterwideNetworkPolicy decided it.
type PolicyVerdict struct {
	// Verdict: "FORWARDED" | "DROPPED" | "AUDIT" | "ERROR" | ...
	Verdict string `json:"verdict"`
	// Direction: "ingress" | "egress" ("" when Hubble doesn't say).
	Direction string `json:"direction,omitempty"`
	// Event: "policy-verdict" (a policy decision on a new flow) or "drop".
	Event string `json:"event,omitempty"`
	// MatchType is how the allowing rule matched: "l3-only", "l3-l4",
	// "l4-only", "all", "none" (policy_match_type).
	MatchType string `json:"matchType,omitempty"`
	// DropReason is Cilium's drop reason, e.g. "POLICY_DENIED".
	DropReason string `json:"dropReason,omitempty"`
	// L4 is the transport of the flow: "TCP" | "UDP" | "ICMPv4" | ...
	L4 string `json:"l4,omitempty"`
	// AllowedBy / DeniedBy are the policies Cilium reports as having
	// allowed / denied the flow in this direction (Cilium >= 1.15). An empty
	// DeniedBy on a POLICY_DENIED drop means "no rule allowed it" (default
	// deny once any policy selects the endpoint).
	AllowedBy []PolicyRef `json:"allowedBy,omitempty"`
	DeniedBy  []PolicyRef `json:"deniedBy,omitempty"`
}

// PolicyRef names a Cilium policy.
type PolicyRef struct {
	Kind      string `json:"kind,omitempty"` // CiliumNetworkPolicy | CiliumClusterwideNetworkPolicy | NetworkPolicy
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name"`
}

// Key is the "namespace/name" (or bare name for cluster-wide) form used by
// the policy.name filter field and the /api/policies counters.
func (r PolicyRef) Key() string {
	if r.Namespace == "" {
		return r.Name
	}
	return r.Namespace + "/" + r.Name
}

// --- Wire messages ---------------------------------------------------------

// MessageType tags a WebSocket frame on both the worker->hub and hub->front
// channels.
type MessageType string

const (
	// worker -> hub / hub -> front
	MsgEntry MessageType = "entry"
	// hub -> front: several entries in one frame (oldest first). The hub
	// coalesces the live feed and history replay into batches to cut
	// frame/syscall count under load; semantically identical to that many
	// MsgEntry frames in order.
	MsgEntryBatch MessageType = "entryBatch"
	// hub -> front: periodic aggregate metrics
	MsgStats MessageType = "stats"
	// worker -> hub: identifies the worker on connect
	MsgHello MessageType = "hello"
	// front -> hub: set/replace the active KFL filter
	MsgFilter MessageType = "filter"
	// hub -> front: a ?filter= or filter frame failed to compile
	MsgFilterError MessageType = "filterError"
	// worker -> hub: periodic worker self-report (drop counters, capture state)
	MsgWorkerStats MessageType = "workerStats"
	// hub -> worker: pause/resume capture (see WorkerCommand)
	MsgWorkerCommand MessageType = "workerCommand"
)

// Envelope wraps every WebSocket frame. Exactly one of the payload pointers is
// set, matching Type.
type Envelope struct {
	Type          MessageType    `json:"type"`
	Entry         *Entry         `json:"entry,omitempty"`
	Entries       []*Entry       `json:"entries,omitempty"`
	HTTPUpdates   []*Entry       `json:"httpUpdates,omitempty"` // worker completion snapshots accompanying an entryBatch
	RemovedIDs    []string       `json:"removedIds,omitempty"`  // hub corrections that no longer match the client's live filter
	Count         int            `json:"count,omitempty"`       // len(Entries), sent first to compact front clients
	Captures      *int           `json:"captures,omitempty"`    // compact batch's non-revision count, when different from Count
	Stats         *Stats         `json:"stats,omitempty"`
	Hello         *Hello         `json:"hello,omitempty"`
	Filter        string         `json:"filter,omitempty"`
	Error         string         `json:"error,omitempty"`
	WorkerStats   *WorkerStats   `json:"workerStats,omitempty"`
	WorkerCommand *WorkerCommand `json:"workerCommand,omitempty"`
	Retracted     []EntryRef     `json:"retracted,omitempty"` // revision-aware counterpart of removedIds

	CaptureGeneration string `json:"captureGeneration,omitempty"` // targeted worker entry frames
}

// EntryRef names one revision of a buffered entry.
type EntryRef struct {
	ID  string `json:"id"`
	Seq int64  `json:"seq"`
	Rev int    `json:"rev"`
}

// WorkerCommand is a hub -> worker control message. Currently just the
// pause/resume toggle for /api/workers/capture; the worker keeps its
// AF_PACKET/eBPF sources open either way (this isn't a start/stop of the
// process) and just stops turning what it reads into entries while paused,
// so resuming is instant rather than needing a reconnect.
type WorkerCommand struct {
	Paused bool `json:"paused"`
}

// Hello is sent by a worker when it connects to the hub.
type Hello struct {
	Node    string `json:"node"`
	Version string `json:"version"`
}

// WorkerStats is a worker's periodic self-report, so the hub (and its API
// consumers) can tell a quiet node from a broken or dropping one.
type WorkerStats struct {
	Node          string `json:"node"`
	EntriesSent   uint64 `json:"entriesSent"`   // entries handed to the hub connection
	Dropped       uint64 `json:"dropped"`       // entries dropped on a full sink buffer
	CaptureLive   bool   `json:"captureLive"`   // AF_PACKET source currently active
	CaptureTLS    bool   `json:"captureTls"`    // eBPF TLS capture currently active
	CapturePaused bool   `json:"capturePaused"` // hub told this worker to stop turning capture into entries
	RingPackets   uint64 `json:"ringPackets"`   // AF_PACKET kernel ring: cumulative packets delivered
	RingDrops     uint64 `json:"ringDrops"`     // AF_PACKET kernel ring: cumulative packets dropped before userspace saw them
	FlowsEvicted  uint64 `json:"flowsEvicted"`  // generic L4 flows dropped by the worker's maxFlows cap
	// TLSLagDrops counts eBPF-decrypted TLS streams abandoned because
	// backpressure forced the drop of one of their interior chunks — the
	// stream is closed with a clean truncation instead of being misparsed.
	TLSLagDrops uint64 `json:"tlsLagDrops,omitempty"`
	// TLSBudgetDrops counts records rejected at the stream or payload budget.
	TLSBudgetDrops uint64 `json:"tlsBudgetDrops,omitempty"`
	// TCPLossEvents counts AF_PACKET TCP stream directions truncated after a
	// lost segment surfaced as tcpreader.DataLost (LossErrors): the
	// connection's pending requests are purged and the direction dropped,
	// rather than misparsing — and mispairing — across the hole. See
	// internal/worker/pipeline.go lossReader.
	TCPLossEvents uint64 `json:"tcpLossEvents,omitempty"`

	// Byte budgets: the largest amounts held since the worker started, and
	// what was refused at the cap. PendingBudgetDrops counts requests that did
	// not fit the pairing state (each one also unpairs what its FIFO
	// connection had queued); QueueBudgetDrops counts the part of Dropped due
	// to the sink queue's byte budget rather than its entry count.
	PendingBytesHighWater uint64 `json:"pendingBytesHighWater,omitempty"`
	PendingBudgetDrops    uint64 `json:"pendingBudgetDrops,omitempty"`
	QueueBytesHighWater   uint64 `json:"queueBytesHighWater,omitempty"`
	QueueBudgetDrops      uint64 `json:"queueBudgetDrops,omitempty"`
}

// WindowStats is a trailing-window slice of traffic, for "current" rates as
// opposed to the cumulative since-start counters.
type WindowStats struct {
	Entries       int64   `json:"entries"`
	Errors        int64   `json:"errors"`
	Warnings      int64   `json:"warnings"`
	EntriesPerSec float64 `json:"entriesPerSec"`
}

// Stats is a rolling aggregate the hub pushes to the front for the header/graphs.
type Stats struct {
	TotalEntries  int64            `json:"totalEntries"`
	EntriesPerSec float64          `json:"entriesPerSec"`
	Workers       int              `json:"workers"`
	ByProtocol    map[string]int64 `json:"byProtocol"`
	ByStatus      map[string]int64 `json:"byStatus"`
	// HubStartedAt identifies the current in-memory observation history's
	// instance. It is not evidence of coverage after that time.
	HubStartedAt *time.Time `json:"hubStartedAt,omitempty"`
	// BroadcastDropped counts entries dropped to slow front clients (send
	// buffer full) since the hub started — a degradation signal beyond the
	// binary connected/disconnected indicator.
	BroadcastDropped int64 `json:"broadcastDropped"`
	// Last1m/Last5m are trailing windows over *ingest*, NOT bounded by the
	// hub's in-memory buffer capacity: they tally every entry the hub observed
	// in the window, including ones already evicted from the ring. (nil on old
	// hubs; additive.)
	//
	// This changed meaning: hubs before the per-second bucket rewrite computed
	// these by walking the ring, so both were implicitly capped at buffer
	// capacity and under-reported whenever the window held more traffic than
	// the buffer. At capacity 10000 and ~2000 entries/s only ~5s of traffic
	// fits in the ring, so Last5m.Entries goes from ~10000 (EntriesPerSec ~33)
	// to ~600000 (EntriesPerSec ~2000) across that upgrade — same field, same
	// JSON, a genuinely different (and correct) number. Anything trending these
	// across a hub upgrade will see a step change; that is expected, and the
	// new value is the real ingest rate rather than a buffer-capacity artefact.
	// Do not clamp these back to the buffer.
	Last1m *WindowStats `json:"last1m,omitempty"`
	Last5m *WindowStats `json:"last5m,omitempty"`
}

// StatsPoint is one sample in the hub's rolling stats history (see
// GET /api/stats/history), used to chart throughput trends — e.g. a
// "entries/sec over the last few minutes" sparkline.
type StatsPoint struct {
	Timestamp     time.Time `json:"timestamp"`
	EntriesPerSec float64   `json:"entriesPerSec"`
	TotalEntries  int64     `json:"totalEntries"`
}
