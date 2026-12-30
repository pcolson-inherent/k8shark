# IFL — the k8shark Filter Language

IFL is the small query language k8shark evaluates **hub-side** to filter the
live feed and the REST history. It powers the FilterBar autocomplete, the
`?filter=` REST/WebSocket parameter, and the MCP tools' `filter` argument.

This page is the field reference. The live catalog is served at
`GET /api/fields` (that's what the FilterBar autocompletes from); this doc
mirrors it. If you add a field, keep `internal/hub/filter.go` (`fieldGetter`)
and `internal/hub/facets.go` (the catalog) in sync — `TestFieldCatalogMatchesGetter`
enforces it — then regenerate this list. The `protocol` row is pinned to the
catalog by `TestIFLDocsProtocolListMatchesCatalog`, so a new protocol without
a doc update fails CI.

## Grammar

```
expr    := or
or      := and ( "or" and )*
and     := not ( "and" not )*
not     := "not" not | primary
primary := "(" expr ")" | comparison | bareToken
comparison := field operator value
```

- **Booleans:** `and`, `or`, `not`, with parentheses. `and` binds tighter than `or`.
- **Bare token (at most 16 per expression):** a value with no `field operator` around it is a full-text
  substring match across the entry (e.g. `checkout`, or `"GET /api"`).
- **Quoting:** string values may be quoted (`"kube-system"`) or bare when
  unambiguous (`dns`, `500`). Quote anything with spaces or special chars.
- **Unknown field names are a compile error**, never a silent match-nothing —
  so a typo fails loudly instead of hiding all traffic.
- The parser is depth- and length-bounded against pathological input.

## Operators

| Operator | Meaning | Applies to |
|----------|---------|-----------|
| `==` `!=` | equal / not equal | all fields |
| `>` `<` `>=` `<=` | numeric compare | number fields |
| `contains` | substring | string / freetext fields |
| `startswith` | prefix | string / freetext fields |
| `matches` | RE2 regex (pattern ≤ 256 bytes, no catastrophic backtracking) | string / freetext fields |
| `in ("a", "b", …)` | membership (list ≤ 64 values) | all fields |

Which operators a given field accepts depends on its **type**:

- **enum** — `== != in`
- **number** — `== != > < >= <= in`
- **string** — `== != contains matches startswith in`
- **freetext** — `== != contains matches startswith`

## Fields

### Core

| Field | Type |
|-------|------|
| `entry.id` | string (the catalog suggests `==` and `!=` for exact, case-sensitive comparisons) |
| `protocol` | enum (`http` `dns` `redis` `valkey` `memcached` `postgres` `mysql` `mongodb` `kafka` `tcp` `udp` `icmp` `amqp` `ws` `cilium`) |
| `status` | enum (`success` `warning` `error`) |
| `pairing` | enum (`unpaired-request` `unpaired-response`; absent for normal entries) |
| `node` | string |
| `elapsedMs` | number (measured timing only. Standalone AMQP, WebSocket, ICMP and Cilium events have no latency.) |
| `namespace` | string (either endpoint's namespace) |
| `bytes` / `packets` | number |
| `flags` | string |
| `summary` | freetext |

### Endpoints

| Field | Type |
|-------|------|
| `src.name` `dst.name` | string (k8s pod/service name) |
| `src.namespace` `dst.namespace` | string |
| `src.workload` `dst.workload` | string (owning Deployment/StatefulSet/…) |
| `src.node` `dst.node` | string (case-sensitive equality; service graph identity: workload, then name, then IP, prefixed with namespace when present) |
| `src.ip` `dst.ip` | string |
| `src.port` `dst.port` | number |

### HTTP

| Field | Type |
|-------|------|
| `http.method` | enum |
| `http.version` | enum |
| `response.status` | number |
| `request.host` | string |
| `request.path` | freetext |
| `request.body` `response.body` | freetext |
| `request.size` `response.size` | number |
| `response.contenttype` | string |
| `http.ttfbms` | number |
| `http.uploadMs` | number |
| `http.finalTtfbMs` | number |
| `http.downloadMs` | number |
| `http.response.bodyState` | enum (`complete` `truncated-preview` `incomplete` `open`) |
| `request.header.<name>` `response.header.<name>` | freetext (any captured header, resolved by prefix) |

`http.ttfbms` is from request start to first final response byte. The capture-only
phases are upload (first to last request byte), final TTFB (last request byte to
first final response byte), and download (first to last observed final response
byte, including framing). Final TTFB is zero if the response starts before the
upload ends; the detail shows the overlap. Incomplete uploads have no upload
duration or final TTFB. Decrypted TLS has no packet phases and is marked
`timingSource: parser`. Missing phases are not recorded zeroes.

`observedBytes` counts body octets after transfer framing is removed and before
content decompression, even when previews are disabled. `truncated-preview`
means the transfer finished but the preview was capped. `incomplete` means the
capture could not confirm the end (e.g. short Content-Length, missing final
chunk, malformed framing, or an unverified close-delimited response). Trailers
are recorded only after complete framing; the allowlist is `Grpc-Status`,
`Server-Timing`, `Digest`, and `Content-Digest`.

SSE emits an open header snapshot immediately; other chunked responses emit one
if the parser is still reading the body after 750 ms. If the matching upload
is still being read, the pair waits for it; if both sides finish first, only
the final snapshot is emitted. A completion replaces the retained open row
with the same ID/sequence, re-evaluates live filters, and does not increment
traffic counts. Open rows do not contribute a latency sample. Completion of
an evicted or missing row is ignored; export and AppSec process only the final
snapshot. A best-effort capture or transport loss may leave only the open
snapshot available.

#### HTTP/2 and gRPC

| Field | Type |
|-------|------|
| `http2.outcome` | enum (`complete`, `incomplete`, `reset`, `unknown`) |
| `grpc.service` | string (fully qualified service) |
| `grpc.method` | string |
| `grpc.status` | number (observed terminal status; `0` is OK, missing does not equal `0`) |

HTTP/2 (h2c and decrypted TLS) uses `protocol == http` and `http.version == "HTTP/2.0"`. HTTP status is still
`response.status`: a gRPC call can fail with HTTP 200. Try `grpc.status > 0` for observed gRPC failures
or `http2.outcome == unknown` for a completed exchange with missing or invalid gRPC status.
`complete` means the response's `END_STREAM` was observed and, for gRPC, a terminal status was decoded;
`incomplete` means the capture ended, lost framing, hit a limit, or the server excluded the stream in
GOAWAY. `reset` means a stream reset was observed before response completion. Only streams with an
observed request are emitted. Packet phases use the stream's initial HEADERS and END_STREAM boundaries
(including CONTINUATION if present); an upload that hasn't finished when the row is emitted has no
upload duration. `elapsedMs` matches only when both the request start and response end were timed;
an entry with `latencyUnknown: true` does not match zero. No query strings, ordinary headers, message
bodies, or raw HTTP/2 bytes are retained in entries.

### DNS

| Field | Type |
|-------|------|
| `dns.question` `dns.answer` | freetext |
| `dns.rcode` | enum |
| `dns.type` | enum |
| `dns.authoritative` `dns.recursionavailable` | enum |
| `dns.outcome` | enum (`answer` `nxdomain` `servfail` `refused` `nodata` `no-reply` `other`) |
| `dns.transport` | enum (`udp` `tcp`) |
| `dns.truncated` | enum (`true` `false`; DNS header TC bit) |

`nodata` is a complete `NOERROR` reply with no answer of the requested type.
`no-reply` means no reply was observed in the capture; it does not establish a
timeout. A truncated `NOERROR` reply has outcome `other`, not `nodata`.

### Redis / Valkey

| Field | Type |
|-------|------|
| `redis.command` | enum |
| `redis.reply` | freetext |
| `redis.db` | number |
| `redis.pipelinedepth` | number |
| `redis.errorKind` | enum (`moved`, `ask`, `wrongtype`, `noauth`, `oom`, `loading`, `busy`, `other`) |
| `redis.slot` | number (0–16383, only on parsed cluster redirects) |
| `redis.redirectTarget` | string (the endpoint announced by the server, not an observed retry) |
| `memcached.command` | enum (`get`, `gets`, `gat`, `gats`, `set`, `add`, `replace`, `append`, `prepend`, `cas`, `delete`, `incr`, `decr`, `touch`) |
| `memcached.outcome` | enum (`hit`, `miss`, `stored`, `not_stored`, `exists`, `not_found`, `deleted`, `touched`, `updated`, `error`, `noreply`) |
| `memcached.keys` | number (requested retrieval keys; names are not retained) |
| `memcached.hits` | number (returned values, including zero on a miss) |
| `memcached.valueBytes` | number (total bytes returned for retrieval, or bytes submitted for storage) |

### Postgres

| Field | Type |
|-------|------|
| `postgres.query` | freetext |
| `postgres.error` | string |
| `postgres.statement` | string |
| `postgres.portal` | string |
| `postgres.txstatus` | enum |
| `postgres.rowcount` | number |

`postgres.error` is the server SQLSTATE. `postgres.portal` matches the portal
named by Execute. `postgres.txstatus` comes from the operation's own
ReadyForQuery (`I` idle, `T` in transaction, `E` failed transaction); it is unset
if that boundary was not observed. `postgres.rowcount` counts returned DataRows,
not mutations. The response detail separately shows affected rows, a capped
list of simple-query statement results, and errors even beyond that display cap.

### MySQL / MariaDB

| Field | Type |
|-------|------|
| `mysql.command` | enum |
| `mysql.error` | number (server error code) |
| `mysql.sqlstate` | string |
| `mysql.resultState` | enum (`complete`, `partial`, `error`) |

Use the shared `query` field for SQL text. A multi-result command has one entry
with separate returned and affected row totals, plus bounded result and column
previews. `partial` means capture could not confirm the end of the command;
`error` means the server sent an ERR packet, possibly after returning rows.

### MongoDB

| Field | Type |
| --- | --- |
| `mongo.command` | enum |
| `mongo.collection` | string |

### Kafka

| Field | Type |
| --- | --- |
| `kafka.apikey` | enum |
| `kafka.topic`, `kafka.groupId` | string |
| `kafka.errorCode` | number |
| `kafka.decodeState` | enum (`decoded`, `partial`, `unknown`) |

Use `kafka.topic == "orders"` to inspect one topic. A partial or unknown
outcome means the decoder could not establish the full result.

### AMQP

| Field | Type |
|-------|------|
| `amqp.class` `amqp.method` | enum |
| `amqp.exchange` `amqp.routingkey` `amqp.queue` | string |
| `amqp.deliverytag` | number |
| `amqp.correlationid` | freetext |
| `amqp.replyto` | string |

### WebSocket

| Field | Type |
|-------|------|
| `ws.opcode` | enum (`text` `binary` `close` `ping` `pong` `continuation`) |

### L4 (connection metadata)

| Field | Type |
|-------|------|
| `l4.ttl` `l4.window` `l4.mss` `l4.retransmits` | number |
| `l4.rttms` `l4.durationms` | number |
| `l4.clientbytes` `l4.serverbytes` `l4.clientpackets` `l4.serverpackets` | number |
| `l4.seqstart` `l4.ackstart` | number |
| `l4.srcmac` `l4.dstmac` | string |
| `l4.ipversion` | enum |
| `l4.ipflags` `l4.clienttcpflags` `l4.servertcpflags` | string |

### TLS

| Field | Type |
|-------|------|
| `tls.sni` | string |

## Examples

```
http.method == "POST" and response.status >= 500
protocol == "dns" or dst.namespace == "kube-system"
dst.namespace in ("prod", "staging") and elapsedMs > 500
request.path matches "^/api/v[0-9]+/" and not (src.name contains "canary")
redis.command == "SET" and redis.db == 3
redis.errorKind in ("moved", "ask") and redis.slot == 0
memcached.command == "gets" and memcached.keys >= 2 and memcached.hits == 0
postgres.query contains "UPDATE" and postgres.rowcount > 100
amqp.replyto startswith "amq." and amqp.correlationid contains "req-"
ws.opcode in ("text", "binary")
request.header.user-agent contains "curl"
"checkout"          # bare token = full-text match across the entry
```

### Policy decision membership

`policy.name` retains its scalar first-reference behavior. `policy.decision` matches any reference credited for the verdict, using `kind|namespace/name` (or `kind|name` for cluster-wide policies). A kindless reference uses `|namespace/name`. The value `implicit|(default deny)` matches a POLICY_DENIED drop with no denying reference.
