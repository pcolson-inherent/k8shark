package worker

import (
	"bufio"
	"encoding/binary"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/pablocolson/k8shark/pkg/api"
)

// Kafka wire protocol (DIS-8).
//
// Every request and response is a 4-byte big-endian size prefix followed by a
// payload. A request payload begins with the request header — api_key (INT16),
// api_version (INT16), correlation_id (INT32), client_id (nullable STRING) —
// then an api-specific body. A response payload begins with the response header
// — correlation_id (INT32) — then the response body. Unlike the FIFO-paired
// protocols, Kafka carries an explicit correlation id: the response echoes the
// request's correlation_id, so pairing is exact (a per-connection map keyed by
// correlation_id, mirroring the MongoDB requestID pairing rather than the
// connState FIFO — more robust than head-of-line ordering).
//
// The MVP surfaces, for every request, the api_key name + api_version +
// client_id, and (for Produce/Fetch/Metadata on the common non-flexible
// versions) the first topic name. Response outcomes and group IDs are decoded
// only for known layouts, including their flexible encodings (KIP-482).

// Kafka api_keys the MVP deep-parses (topics / top-level error_code). All other
// keys are still surfaced by name, just without body extraction.
const (
	apiKeyProduce         = 0
	apiKeyFetch           = 1
	apiKeyMetadata        = 3
	apiKeyOffsetCommit    = 8
	apiKeyOffsetFetch     = 9
	apiKeyFindCoordinator = 10
	apiKeyJoinGroup       = 11
	apiKeyHeartbeat       = 12
	apiKeySyncGroup       = 14
	apiKeyAPIVersions     = 18
)

// Per-api_key api_version at which the request/response body switches to the
// flexible (tagged-fields / compact) encoding. The request topic parser only
// handles the classic layouts.
const (
	kafkaProduceFlexible  = 9
	kafkaFetchFlexible    = 12
	kafkaMetadataFlexible = 9
)

const (
	// kafkaMaxFrame bounds a single request/response frame size we'll accept.
	// Kafka's broker default socket.request.max.bytes is 100 MiB; anything
	// larger is treated as a misframed / non-Kafka / TLS-wrapped stream and ends
	// the direction.
	kafkaMaxFrame = 100 << 20
	// Only materialize a bounded prefix for metadata. In particular, do not
	// allocate or parse bulk record batches; missing outcome bytes are neutral.
	kafkaScanBytes = 8 << 10
)

// kafkaPending is a request awaiting its response, keyed by conn+correlation_id.
type kafkaPending struct {
	apiKey      int
	apiVersion  int
	topic       string
	clientID    string
	groupID     string
	corrID      int32
	summary     string
	src, dst    api.Endpoint
	ts          time.Time
	fallbackAge time.Time // insertion time when the wire timestamp is absent
	raw         *api.RawView
	charge      int // see pendingReq.charge
}

// consumeKafkaID dissects one direction of a Kafka connection. isRequest means
// client -> server (requests); the other direction carries responses. Both feed
// the same correlation_id-keyed pairing map.
func (p *pipeline) consumeKafkaID(c connID, r io.Reader, isRequest bool) {
	wire := tcpHTTPWireReader(r)
	if wire != nil {
		r = wire
	}
	r, cr := p.capture(r, p.rawScrubberFor(api.ProtocolKafka, isRequest))
	br := bufio.NewReaderSize(r, httpReadBuffer)
	key := c.key()
	if isRequest {
		src, dst := c.endpoints()
		p.kafkaRequests(br, cr, wire, key, src, dst)
		return
	}
	p.kafkaResponses(br, cr, wire, key)
}

// readKafkaFrame reads the 4-byte big-endian size prefix and materializes a
// bounded prefix (min(size, kafkaScanBytes)) of the payload, discarding the
// rest so the stream stays framed. A negative or oversized size is treated as a
// garbled / non-Kafka stream and ends the direction.
func readKafkaFrame(br *bufio.Reader) ([]byte, error) {
	var sz [4]byte
	if _, err := io.ReadFull(br, sz[:]); err != nil {
		return nil, err
	}
	n := int(int32(binary.BigEndian.Uint32(sz[:])))
	if n < 0 || n > kafkaMaxFrame {
		return nil, io.ErrUnexpectedEOF
	}
	take := n
	if take > kafkaScanBytes {
		take = kafkaScanBytes
	}
	buf := make([]byte, take)
	if _, err := io.ReadFull(br, buf); err != nil {
		return nil, err
	}
	if n > take {
		if _, err := io.CopyN(io.Discard, br, int64(n-take)); err != nil {
			return buf, err
		}
	}
	return buf, nil
}

func (p *pipeline) kafkaRequests(br *bufio.Reader, cr *capReader, wire *httpWireReader, key connTuple, src, dst api.Endpoint) {
	marked := false
	for {
		start := wire.frameStart(br)
		payload, err := readKafkaFrame(br)
		if err != nil {
			return
		}
		if len(payload) < 8 {
			return // too short for a Kafka request header — desynced / not Kafka
		}
		apiKey := int(int16(binary.BigEndian.Uint16(payload[0:2])))
		apiVersion := int(int16(binary.BigEndian.Uint16(payload[2:4])))
		corrID := int32(binary.BigEndian.Uint32(payload[4:8]))
		if !marked {
			p.markL7(key) // L7-dissected: don't also emit a generic L4 flow
			marked = true
		}
		clientID, body := kafkaClientIDAndBody(payload[8:])
		name := kafkaAPIKeyName(apiKey)
		topic := kafkaRequestTopic(apiKey, apiVersion, body)
		pend := &kafkaPending{
			apiKey:     apiKey,
			apiVersion: apiVersion,
			topic:      topic,
			clientID:   clientID,
			groupID:    kafkaRequestGroupID(apiKey, apiVersion, body),
			corrID:     corrID,
			summary:    kafkaSummary(name, apiVersion, topic),
			src:        src,
			dst:        dst,
			ts:         start,
			raw:        rawOf(cr),
		}
		if kafkaProduceNoAck(apiKey, apiVersion, body) {
			e := p.kafkaEntry(pend, "", "")
			e.LatencyUnknown = true
			p.emit(e)
		} else {
			p.kafkaStore(key, corrID, pend)
		}
	}
}

func (p *pipeline) kafkaResponses(br *bufio.Reader, cr *capReader, wire *httpWireReader, key connTuple) {
	for {
		payload, err := readKafkaFrame(br)
		if err != nil {
			return
		}
		if len(payload) < 4 {
			return // too short for a response header (correlation_id) — desynced
		}
		corrID := int32(binary.BigEndian.Uint32(payload[0:4]))
		p.kafkaComplete(key, corrID, payload[4:], rawOf(cr), wire.boundary(br, nil, true))
	}
}

func (p *pipeline) kafkaStore(key connTuple, corrID int32, pend *kafkaPending) {
	charge := pendingOverhead + len(pend.topic) + len(pend.clientID) +
		len(pend.groupID) + len(pend.summary) + rawBytes(pend.raw)
	rk := reqKey{key, corrID}
	p.mu.Lock()
	// A reused id must never leave the older request there to take the reply.
	if previous := p.kafka[rk]; previous != nil {
		delete(p.kafka, rk)
		p.releasePendingLocked(&previous.charge)
	}
	if !p.reservePendingLocked(charge) {
		p.mu.Unlock()
		p.emit(p.kafkaEntry(pend, api.PairingUnpairedRequest, pairingBudget))
		return
	}
	if pend.ts.IsZero() {
		pend.fallbackAge = time.Now()
	}
	pend.charge = charge
	p.kafka[rk] = pend
	if evicted := evictOverCapLocked(p.kafka, p.maxPending, nil); evicted != nil {
		p.releasePendingLocked(&evicted.charge)
	}
	p.mu.Unlock()
}

// kafkaEntry builds the request half of an entry. With a pairing set it is a
// complete one-sided observation.
func (p *pipeline) kafkaEntry(pend *kafkaPending, pairing, reason string) *api.Entry {
	e := &api.Entry{
		ID:          p.sink.nextEntryID(),
		Protocol:    api.ProtocolKafka,
		Timestamp:   captureTimestamp(pend.ts),
		Node:        p.node,
		NodeIP:      p.nodeIP,
		Source:      pend.src,
		Destination: pend.dst,
		Request: api.Payload{
			Summary: pend.summary,
			Raw:     pend.raw,
			Kafka: &api.KafkaDetail{
				APIKey:        kafkaAPIKeyName(pend.apiKey),
				APIVersion:    pend.apiVersion,
				Topic:         pend.topic,
				ClientID:      pend.clientID,
				GroupID:       pend.groupID,
				CorrelationID: pend.corrID,
			},
		},
		Pairing:       pairing,
		PairingReason: reason,
	}
	if pairing != "" {
		e.Status = "warning"
	}
	return e
}

func (p *pipeline) kafkaComplete(key connTuple, corrID int32, body []byte, raw *api.RawView, ts time.Time) {
	mk := reqKey{key, corrID}
	p.mu.Lock()
	pend := p.kafka[mk]
	delete(p.kafka, mk)
	if pend != nil {
		p.releasePendingLocked(&pend.charge)
	}
	p.mu.Unlock()
	if pend == nil {
		return // no matching request (capture started mid-connection)
	}
	respDetail := kafkaResponseOutcome(pend.apiKey, pend.apiVersion, body)
	status, summary := "", "outcome unknown"
	switch {
	case respDetail.ErrorCode != 0:
		status = "error"
		summary = "error " + strconv.Itoa(respDetail.ErrorCode)
	case respDetail.DecodeState == api.KafkaDecoded:
		status, summary = "success", "ok"
	case respDetail.DecodeState == api.KafkaPartial:
		summary = "outcome partially decoded"
	}
	e := p.kafkaEntry(pend, "", "")
	setCaptureLatency(e, pend.ts, ts)
	e.Response = api.Payload{
		Summary: summary,
		Raw:     raw,
		Kafka:   &respDetail,
	}
	e.Status = status
	p.emit(e)
}

// kafkaSummary renders the human one-line description, e.g.
// "PRODUCE topic=orders (v9)" or "APIVERSIONS (v3)".
func kafkaSummary(apiKey string, apiVersion int, topic string) string {
	s := strings.ToUpper(apiKey)
	if topic != "" {
		s += " topic=" + topic
	}
	return s + " (v" + strconv.Itoa(apiVersion) + ")"
}

// kafkaClientIDAndBody reads the request header's client_id (a NULLABLE_STRING:
// INT16 length, -1 = null) and returns it plus the remaining bytes (the request
// body for classic versions; flexible request headers have tagged fields here).
// A truncated length yields ("", nil) so the caller simply doesn't parse a
// topic — the header (api_key/version/correlation_id) was already captured.
func kafkaClientIDAndBody(rest []byte) (string, []byte) {
	if len(rest) < 2 {
		return "", nil
	}
	n := int(int16(binary.BigEndian.Uint16(rest[0:2])))
	rest = rest[2:]
	if n == -1 { // null client_id
		return "", rest
	}
	if n < 0 || n > len(rest) {
		return "", nil
	}
	return string(rest[:n]), rest[n:]
}

// kafkaProduceNoAck recognizes only supported Produce layouts with a complete
// header and acks field. Flexible headers precede the compact transactional ID.
func kafkaProduceNoAck(key, version int, body []byte) bool {
	if key != apiKeyProduce || version < 0 || version > 13 {
		return false
	}
	r := kafkaCursor{b: body, flex: version >= kafkaProduceFlexible}
	if r.flex {
		r.tags()
	}
	if version >= 3 {
		r.text(true)
	}
	acks := r.take(2)
	return !r.bad && binary.BigEndian.Uint16(acks) == 0
}

// kafkaReadNullableString decodes a Kafka NULLABLE_STRING (INT16 length + bytes,
// -1 = null) from the front of b, bounds-checked, returning the value, the
// remaining bytes and whether it could be safely read.
func kafkaReadNullableString(b []byte) (string, []byte, bool) {
	if len(b) < 2 {
		return "", nil, false
	}
	n := int(int16(binary.BigEndian.Uint16(b[0:2])))
	b = b[2:]
	if n < 0 { // null
		return "", b, true
	}
	if n > len(b) {
		return "", nil, false
	}
	return string(b[:n]), b[n:], true
}

// kafkaFirstTopicName reads a non-compact topics array (INT32 element count
// followed by elements whose first field is the topic name STRING) and returns
// the first topic name. A null/empty array (count <= 0) or an unreadable name
// yields "".
func kafkaFirstTopicName(b []byte) string {
	if len(b) < 4 {
		return ""
	}
	count := int32(binary.BigEndian.Uint32(b[0:4]))
	b = b[4:]
	if count <= 0 {
		return ""
	}
	name, _, ok := kafkaReadNullableString(b)
	if !ok {
		return ""
	}
	return name
}

// kafkaRequestTopic best-effort extracts the first topic name from a
// Produce/Fetch/Metadata request body on the common non-flexible versions. For
// flexible (compact-encoded) versions, unknown api_keys, or a truncated body it
// returns "" — the request is still paired and surfaced, just without a topic.
func kafkaRequestTopic(apiKey, apiVersion int, body []byte) string {
	if len(body) == 0 {
		return ""
	}
	switch apiKey {
	case apiKeyProduce:
		if apiVersion >= kafkaProduceFlexible {
			return "" // flexible encoding — don't misparse
		}
		b := body
		if apiVersion >= 3 { // transactional_id (nullable string) added at v3
			_, rest, ok := kafkaReadNullableString(b)
			if !ok {
				return ""
			}
			b = rest
		}
		if len(b) < 6 { // acks(INT16) + timeout_ms(INT32)
			return ""
		}
		return kafkaFirstTopicName(b[6:])
	case apiKeyFetch:
		if apiVersion >= kafkaFetchFlexible {
			return ""
		}
		// Fixed prefix before the topics array grows with the version:
		//   replica_id(4) + max_wait_ms(4) + min_bytes(4)
		//   + max_bytes(4, v3+) + isolation_level(1, v4+)
		//   + session_id(4) + session_epoch(4) (both v7+)
		prefix := 12
		if apiVersion >= 3 {
			prefix += 4
		}
		if apiVersion >= 4 {
			prefix += 1
		}
		if apiVersion >= 7 {
			prefix += 8
		}
		if len(body) < prefix {
			return ""
		}
		return kafkaFirstTopicName(body[prefix:])
	case apiKeyMetadata:
		if apiVersion >= kafkaMetadataFlexible {
			return ""
		}
		// Metadata request body starts with the topics array (each element is
		// just the topic name STRING on v0-v8).
		return kafkaFirstTopicName(body)
	default:
		return ""
	}
}

// kafkaAPIKeyName renders a Kafka api_key number as its protocol name. Unknown
// keys become "APIKEY_<n>" so an unmapped/new key still shows something useful.
func kafkaAPIKeyName(apiKey int) string {
	if name, ok := kafkaAPIKeyNames[apiKey]; ok {
		return name
	}
	return "APIKEY_" + strconv.Itoa(apiKey)
}

// kafkaAPIKeyNames maps the well-known api_key numbers to their protocol names
// (the request-side kafka.apikey field and the summary use these).
var kafkaAPIKeyNames = map[int]string{
	0:  "Produce",
	1:  "Fetch",
	2:  "ListOffsets",
	3:  "Metadata",
	8:  "OffsetCommit",
	9:  "OffsetFetch",
	10: "FindCoordinator",
	11: "JoinGroup",
	12: "Heartbeat",
	13: "LeaveGroup",
	14: "SyncGroup",
	15: "DescribeGroups",
	16: "ListGroups",
	17: "SaslHandshake",
	18: "ApiVersions",
	19: "CreateTopics",
	20: "DeleteTopics",
	21: "DeleteRecords",
	22: "InitProducerId",
	23: "OffsetForLeaderEpoch",
	24: "AddPartitionsToTxn",
	25: "AddOffsetsToTxn",
	26: "EndTxn",
	28: "TxnOffsetCommit",
	32: "DescribeConfigs",
	33: "AlterConfigs",
	36: "SaslAuthenticate",
	37: "CreatePartitions",
	42: "DeleteGroups",
	47: "OffsetDelete",
}
