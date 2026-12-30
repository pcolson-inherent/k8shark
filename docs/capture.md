# Traffic capture and protocol limits

## Architecture

```
        ┌────────────┐   entries (WS)   ┌──────────┐   entries + stats (WS)   ┌─────────┐
node ──▶│  worker    │ ───────────────▶ │   hub    │ ──────────────────────▶ │  front  │
        │ DaemonSet  │                  │ Deploy   │  ◀── IFL filter (WS) ─── │  nginx  │
        └────────────┘                  └──────────┘                          └─────────┘
   AF_PACKET + eBPF TLS           in-memory ring buffer                  React dashboard
   TCP reassembly                 IFL filtering + k8s enrichment         live table + detail
   L7 dissectors + L4 flows         REST API + /metrics                    + service map
```

The worker, hub and CLI share one Go binary. The dashboard runs separately.

| Component | Role |
|-----------|------|
| **worker** (`k8shark worker`) | Runs as a DaemonSet on eligible nodes during capture. Captures packets, reassembles TCP streams, dissects L7 protocols, and streams paired request/response **entries** to the hub. Optional eBPF uprobes feed supported decrypted streams to application dissectors. |
| **hub** (`k8shark hub`) | Central aggregator. Holds a bounded ring buffer of recent entries, serves a REST API + `/metrics`, resolves captured IPs to pod/service names when running in-cluster, and fans a live, **server-side-filtered** feed out to front-end clients over WebSocket. |
| **front** (nginx + React) | The dashboard: live traffic table, per-entry request/response detail, a live service map, and the IFL filter bar. |
| **CLI** (`k8shark tap/clean/...`) | Deploys everything to the current cluster via an embedded Helm chart and port-forwards the dashboard. |

## Capabilities

- **Packet capture and replay.** Linux workers use AF_PACKET and TCP reassembly. Live capture has no kernel port allowlist. Capture is limited to interfaces visible to the workers and can drop packets under load. Port settings for Redis, Valkey, AMQP and Memcached only guide protocol decoding. Plaintext dissection covers HTTP/1.x and WebSocket, DNS over UDP/TCP, Redis/Valkey, Memcached text, PostgreSQL, MySQL/MariaDB, MongoDB, Kafka and AMQP 0-9-1, alongside generic TCP/UDP and ICMP. Reassembly reserves both directions at the opening SYN, up to 2,048 connections per worker. Connections already in progress or over the limit retain L4 metadata without raw payload; rejected opening SYNs are logged. Memcached retains command and outcome metadata, counts and sizes. Kafka distinguishes decoded errors and successes from partial or unknown outcomes. Pairing gaps are surfaced in entries.
- **HTTP/2 + gRPC** — h2c prior knowledge over packet capture or pcap replay, and HTTP/2 over
  TLS when OpenSSL/BoringSSL uprobes observe the decrypted connection from its start. Filter with
  `http.version == "HTTP/2.0"` and [`grpc.status`, `grpc.service`, `grpc.method`, or `http2.outcome`](ifl.md#http2-and-grpc).
  Captures method, authority, path (without query), HTTP status, and terminal gRPC status, including
  trailers-only responses. Each observed client-initiated stream produces one row at response end, reset,
  or a known interruption; active streams do not produce preview rows. Missing or invalid terminal
  gRPC status is unknown, not success. No ordinary headers, trailers, query strings, message bodies, or
  raw payloads are exported, regardless of capture flags. These metadata-only entries are not mirrored to
  CrowdSec AppSec.
  Detection requires the connection start and the client preface. HTTP/1.1 `Upgrade: h2c` is not decoded
  past the HTTP/1.1 handshake. Server push is unsupported. h2c can be observed on any port not assigned to a different dissector.
  Decrypted HTTP/2 entries have unknown latency because TLS records carry no wire timestamps. Capture gaps, invalid framing/HPACK, and decoder limits
  stop decoding the connection rather than trying to resynchronize. Limits include 16 KiB per frame
  (even if a peer advertised more), 32 KiB per compressed or decoded header block, 32 header fragments,
  4 KiB per field string or directional HPACK table, 1 KiB retained path or authority,
  64 in-flight streams per connection, 256 active HTTP/2 decoders, and 8,192 candidate TCP bindings.
  Pending HTTP/2 streams share `--pending-budget-bytes` with other protocols; exhausting it stops
  decoding that connection and emits outstanding requests as incomplete.
- **Optional TLS capture.** OpenSSL/BoringSSL uprobes read plaintext in-process. The TLS path recognizes HTTP/1.x (including WebSocket upgrades), HTTP/2 and gRPC, PostgreSQL, RESP and AMQP 0-9-1. Endpoints are synthetic: a thread's last-used TCP socket isn't proof of an SSL object's peer. Workers report TLS capture active only with attached uprobes. A loss that cannot be attributed to one SSL object stops TLS capture until restart; AF_PACKET is unaffected. Go TLS and Java JSSE hooks are unavailable.
- **Traffic queries.** IFL filters run on the hub for live traffic and REST queries. The dashboard shares filters and time scope across incident views. HTTP packet capture and replay expose upload, wait and download timing and body completeness. Decrypted HTTP/1.x uses parser timing. See the [IFL reference](ifl.md).

  ```text
  http.method == "POST" and response.status >= 500
  protocol == "dns" or dst.namespace == "kube-system"
  not (src.name contains "canary")
  "checkout"
  ```

- **Exports.** Dashboard JSON retrieves full details where retained and marks missing details as compact. CSV contains summary columns. PCAP export generates synthetic packets from entries. Cilium policy events and legacy ICMP entries without a recorded type and code are skipped. HTTP, Redis, Valkey, PostgreSQL, MySQL, MongoDB, Kafka and AMQP use the selected message’s body or one-line summary and omit connection-wide raw samples. Message-local samples such as DNS and packet-local samples such as ICMP remain eligible. Generic TCP and UDP exports use directional raw samples; legacy generic flow samples are omitted because they may mix senders. Flow summaries remain visible in the dashboard. Continuous export supports private, rotating JSONL files or batched HTTPS webhooks without redirects (HTTP only to a literal loopback address). Workers can separately replay an existing PCAP offline.
- **Integrations.** The hub exposes health, Prometheus metrics and recent traffic queries. MCP runs over stdio and includes read tools for verdicts, HTTP comparison and capture status, the `investigate_incident` prompt, and IFL and entry resources. Optional CrowdSec AppSec mirroring adds detection verdicts to HTTP entries. See the [MCP guide](mcp.md) and [AppSec guide](crowdsec-appsec.md).

For observed HTTP 5xx responses, the dashboard offers [Explain this error](error-explanation.md).
