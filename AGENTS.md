# AGENTS.md

Guidance for AI coding agents (Codex, Claude Code, Copilot…) working in this repository. This is the
only agent instruction file — do not add a CLAUDE.md; keep everything here.

## What this is

**k8shark** — a from-scratch, Kubeshark-style network-observability tool for Kubernetes. A single Go binary
captures L7 traffic across a cluster (userspace **AF_PACKET**, plus optional **eBPF uprobes** for TLS-encrypted
traffic), reconstructs it into request/response **entries**, and streams them to a real-time React dashboard.
Module: `github.com/pablocolson/k8shark`.

> This is an **original MVP**, not a fork of Kubeshark. It reproduces Kubeshark's shape and workflow (worker
> DaemonSet → hub → live filtered dashboard) but is written from scratch — see the "Scope vs. Kubeshark"
> section in `README.md`. Do not copy code from the Kubeshark project; only files under this repo are
> authoritative for how this codebase works.

## Architecture

One binary, role chosen by sub-command (same image ships everywhere):

```
node ─▶ worker (DaemonSet) ──entries (WS)──▶ hub (Deployment) ──entries+stats (WS)──▶ front (React/nginx)
        AF_PACKET + eBPF TLS capture          in-mem ring buffer                       live table, detail,
        TCP reassembly                        REST + WebSocket                         service map, IFL bar
        L7 dissect → api.Entry                server-side IFL filter + k8s enrichment
```

- **worker** (`k8shark worker`): gopacket AF_PACKET capture → `tcpassembly` TCP reassembly → L7 dissectors →
  paired `api.Entry` → hub over WebSocket. Optional `--enable-tls` attaches eBPF uprobes to OpenSSL/boringssl
  (`internal/worker/ebpf/`) to also capture decrypted TLS traffic, fed through the TLS dispatch described below. Falls back
  to a synthetic **demo** feed only when `--demo` is passed explicitly (never silently, even if live capture
  fails — a broken capture should be loud, not disguised as traffic).
- **hub** (`k8shark hub`): bounded in-memory ring buffer, REST API, WebSocket fan-out to front clients,
  server-side IFL filtering, `/metrics` (Prometheus text), and best-effort k8s IP→pod/service name enrichment
  (`internal/hub/k8s.go`, no-op outside a cluster).
- **front** (`ui/`): Vite + React + TS, served by nginx in-cluster (nginx proxies `/api` and `/ws` to the hub).
- **CLI**: `tap` (helm-install + port-forward + open browser), `clean`, `proxy`, `console`, `hub`, `worker`,
  `mcp`, `version`.
- **hubble** (optional, `--hubble-relay`): the hub itself streams Cilium PolicyVerdict/Drop events from
  hubble-relay (`internal/hub/hubble.go`, hand-rolled gRPC over net/http h2c + `pbwire.go`, no grpc/protobuf
  deps) into `protocol == cilium` entries with `Entry.Policy`; `/api/policies` (`policies.go`) joins them with
  the CNP/CCNP/NetworkPolicy inventory. Viewer-gated (no stream while nobody is watching) unless
  `--hubble-always-on`.
- **mcp** (`k8shark mcp`): hand-rolled JSON-RPC-over-stdio MCP server (stdlib only, no SDK) that exposes the
  hub's data to AI agents (tool list under "Features" below). Aggregations run hub-side (`/api/summary`,
  `/api/error-clusters`, `/api/traffic/diff`, `/api/timeline`, `/api/graph`, `/api/workers`); the MCP mostly
  relays.

## Features (inventory)

Everything below is on `main`. Keep this list in sync when you add, change or remove a
user-visible capability.

### Capture (worker DaemonSet)
- **AF_PACKET capture** (Linux, cgo) on all ports, with a TPACKET_V3 ring, kernel drop counters
  (`ringPackets`/`ringDrops`), IPv4 + IPv6 (incl. ICMPv6), dedup of packets seen twice on `any`.
- **TCP reassembly** (gopacket `tcpassembly`) with bounded memory, loss detection (`tcpLossEvents`) that purges
  pending pairing state instead of mispairing.
- **eBPF TLS capture** (`--enable-tls`): uprobes on OpenSSL/BoringSSL `SSL_read`/`SSL_write`, CO-RE, needs BTF;
  degrades to AF_PACKET-only on failure. Go `crypto/tls` and Java JSSE hooks are unavailable (`--enable-go-tls` is reserved).
- **Targeted capture** (opt-in): AF_PACKET workers admit packets with a selected Kubernetes pod IP before
  protocol processing. Selection by namespace, exact pod name, or label selector uses expiring inventory from the hub.
  See [targeted capture](docs/targeted-capture.md).
- **Pcap replay** (`--pcap-file`): run a capture file through the dissectors, any OS.
- **Demo feed** (`--demo`, opt-in only — never a silent fallback).
- **Pause/resume** from the hub (closes/reopens the AF_PACKET socket); **self-restart** if a running AF_PACKET
  source dies (pod exits, Kubernetes restarts it); **bounded shutdown drain** (≤2 s) of queued entries.
- **Redaction**: credential headers, sensitive query params, Redis `AUTH`/`HELLO`/`CONFIG SET requirepass`,
  optional Postgres bind params (`--redact-pg-params`); the **raw hex view is scrubbed too** (HTTP, RESP,
  Postgres password/bind, MySQL auth, AMQP SASL, Kafka SASL, Mongo SASL), length-preserving.
- **Capture profiles** (`--capture-profile=full|metadata`, Helm `worker.capture.profile`; default `full`):
  `metadata` drops bodies, raw samples, the L2-L4 header dump, non-essential headers (`--capture-headers`) and
  payload values (Redis values, WS/AMQP payloads, PG params/columns), keeping what filters, pairing, timing and
  namespaces need; explicit capture flags override it. Loses body filters, PCAP payloads, cURL bodies and most
  AppSec detection.
- Capture tuning: `--body-bytes`, `--raw-bytes` (<0 disables raw), `--capture-bodies`, `--iface`, protocol dispatch ports
  (`--redis-ports`, `--valkey-ports`, `--amqp-ports`, `--memcached-ports`).
- **Byte budgets** (`--pending-budget-bytes`, `--queue-budget-bytes`; Helm `worker.budgets.*`; 32 MiB each):
  requests awaiting a reply and entries queued for the hub are capped in bytes, not only in count. A request
  that does not fit is emitted unpaired (FIFO protocols quarantine the connection); the queue drops newest.
  High-water marks and drops are in the worker self-report.

### Protocols dissected (`pkg/api` `Protocol*`)
- **HTTP/1.x** (methods, status, headers, bodies with bounded gzip/deflate decoding, HEAD and 1xx handling,
  capture-time upload/final response wait/download and overlap (parser-time estimate for decrypted TLS),
  body framing state and observed bytes, open SSE/slow chunked response snapshots completed on the same row,
  W3C `traceparent` / `x-request-id` correlation → `trace.id`, WebSocket upgrade → `ws` frames).
- **HTTP/2 + gRPC** (h2c prior knowledge and decrypted OpenSSL/BoringSSL streams, metadata only,
  directional bounded HPACK, stream ID correlation, packet timing for h2c, terminal `grpc-status`,
  explicit incomplete/reset/unknown outcomes).
- **DNS** over UDP and TCP (question/answers, rcode, flags), keyed by both endpoints + transport + ID with the
  echoed question checked; `dns.outcome` (answer/nxdomain/servfail/refused/nodata/no-reply/other),
  `dns.transport`, `dns.truncated`; unanswered queries reported as "no reply observed" (not "timeout").
- **Honest FIFO pairing**: when a pending request is lost (backlog overflow, connection eviction, or no answer
  within 30 s on a closed stream / 10 min on a live one), the connection stops pairing and entries are emitted
  as `unpaired-request` / `unpaired-response` with a reason (`pairing` filter field, UI badge) — never attached
  to the wrong request.
- **Redis / Valkey** (RESP2/RESP3, pipelined subscription confirmations and standalone pub/sub messages,
  DB tracking from successful `SELECT`, filterable errors and `MOVED`/`ASK` targets; Valkey by port).
- **Memcached** (text commands, FIFO replies, one-way `noreply`; command, outcome, key/hit counts and value sizes only. Keys, values, error text and raw
  payloads are omitted in every profile. Binary and meta protocols are skipped).
- **PostgreSQL** (simple + extended query, named portals and bind params, Sync error recovery, returned vs
  affected rows, SQLSTATE errors, current-cycle tx status, bounded per-statement simple-query results,
  PortalSuspended).
- **MySQL/MariaDB** (COM_QUERY, prepared statements incl. PREPARE_OK definition blocks, text and binary rows,
  chained results with bounded column metadata, returned vs affected rows, SQLSTATE and partial-capture
  status).
- **MongoDB** (OP_MSG / OP_QUERY / OP_REPLY, command, collection, database, ok/errmsg).
- **Kafka** (correlation-id pairing, API key/version, topic, client id; Produce errors per partition,
  consumer-group RPC outcomes and group ids; `kafka.decodeState` is `decoded` for a definite error or verified success, `partial`
  for some readable codes with an incomplete scan, or `unknown` when no outcome was decoded. Partial and
  unknown outcomes carry an empty status. `kafka.errorCode` is zero only for decoded success).
- **AMQP 0-9-1** (standalone sender→receiver method events with channel, delivery tag, ack/nack/reject scope,
  requeue, redelivered; publish/deliver bodies).
- **Generic L4**: TCP/UDP flows and ICMP, with L2/L3/L4 metadata (TTL, MSS, window, flags, retransmits, RTT,
  bytes/packets per side, TLS SNI).
- **Cilium verdicts** (`protocol == cilium`): see Hubble below.
- See [dispatch](#protocols--dispatch) for port selection and the smaller TLS protocol set.

### Hub
- **Ring buffer** bounded by entry count and serialized-byte budget; immutable entries, late corrections by
  copy-and-swap: each applies its own fields to the latest copy of `(id, seq)` and bumps `rev`, so independent
  corrections compose in any order; evicted entries are never brought back. Exports carry the entry as
  captured, without later corrections.
- **IFL filter language** (`internal/hub/filter.go`, reference in `docs/ifl.md`): `== != contains matches
  startswith in > < >= <=`, `and/or/not`, parentheses, CIDR containment on IP fields, typed numeric
  comparisons, unknown field = compile error. ~90 fields (catalog in `internal/hub/facets.go`, values for
  autocomplete via `/api/fields`).
- **k8s enrichment**: IP → pod/Service name, namespace, workload (ReplicaSet → Deployment), late re-enrichment
  of entries seen before their pod (published to the ring, REST and live views, namespace crossings re-derived
  and counted once; waits up to 2 min for at most 8,192 entries, newest kept, without holding the entries);
  paused while on-demand capture is stopped.
- **REST API**: `/api/entries` (filter, `since`/`until` half-open, cursor pagination, `sort=elapsedMs`),
  `/api/entry/{id}`, `/api/entry/{id}/comparison` (nearest retained HTTP success on the same dst/host/method/
  path, optional `sameCaller`, timing-aware differences and same-route success/failure/inconclusive counts), `/api/stats`, `/api/stats/history`, `/api/summary` (group by workload/namespace/
  `http_route`/any field, ranked by `count|errors|errorRate|p95|p50` before `limit`, `minCount`),
  `/api/error-clusters` (namespace-qualified signatures, baseline seen/absent/unknown), `/api/traffic/diff`
  (two windows or `lookback`, coverage-aware novelty), `/api/timeline`, `/api/graph` (service graph, ranked and bounded;
  `direction=outbound|inbound` around `focus`, `examples=true`, per-edge `protocols`, `focusCandidates`),
  `/api/pcap` (synthesized pcap), `/api/workers`, `/api/fields`, `/api/policies`, `/api/policy-verdicts`, `/api/appsec`,
  `/api/namespaces/flows`, capture session endpoints. Summary, graph and diff report latency
  sample counts separately from volume. Diff marks percentile deltas unavailable when either group has no timing samples.
- **Observation coverage history** (`GET /api/coverage`): bounded worker heartbeat/lifecycle and relay-wide
  Hubble evidence, with separate entry-buffer occupancy. Requires an API token; see `docs/observation-coverage.md`.
- **Kubernetes change timeline** (`GET /api/changes`, opt-in `changes.enabled`/`--change-timeline`):
  namespace-scoped rollout/pod lifecycle markers for a bounded `[since, until)` window, without event
  messages or annotations. Streaming item/page/byte limits report `partial`; markers use only recorded
  first/last observations inside the window (creation time only when no observation time is available).
  Spanning rollups with neither observation inside are counted as `unplacedAggregates`. Requires `list`
  on core v1 events.
- **WebSocket fan-out** to dashboards with live server-side filters (`MsgFilter`), shared batch bytes per
  distinct filter and view mode, slow-client drop accounting. A corrected entry is filtered on its corrected
  fields: sent again if it matches, retracted in the same live batch format if it no longer matches.
- **Compact rows** (`/ws?view=compact`, opt-in; other clients get full entries): an allow-list projection
  (`internal/hub/row.go`, marked `compact`) without headers, bodies, raw samples or heavy protocol detail.
  Payload previews are clipped at 512 bytes before the ellipsis. Filters evaluate full entries; compact
  batches lead with `count` and, when different, `captures` (rows without a revision). They use the same
  revision and retraction semantics as full batches.
  Row JSON is cached on first use for each retained revision and counts toward the ring's byte budget.
  Classify new `api.Entry`/`Payload` fields in the projection and its test.
- **Auth**: separate API (read), worker (ingest) and admin (mutations) bearer tokens; WebSocket bearer via
  `Sec-WebSocket-Protocol`; same-origin CORS + `--allow-origin`; **cross-site mutation guard** (Origin /
  Sec-Fetch-Site); loud WARN + Helm NOTES when running unauthenticated; optional TLS (`--tls-cert/--tls-key`).
- **On-demand capture sessions**: the hub schedules/unschedules the worker DaemonSet (reserved nodeSelector,
  GitOps/Argo CD compatible). Helm enables sessions by default with a 15m duration, 1h maximum and 10m
  idle timeout. Check eligibility, worker state, drops and the retained span before interpreting absent traffic.
  The capture-live signal is specific to AF_PACKET.
  `/api/capture/session` is served from the 5 s reconcile pass's snapshot (`observedAt`; refreshed on
  start/stop/expiry, live read only past 10 s), so Kubernetes API calls don't grow with open dashboards.
- **Continuous export**: JSONL file (rotating, writable volume in Helm, `k8shark_hub_export_file_disabled`) and
  batched webhook (`hub.export.file` / `hub.export.webhook`, both unset by default). A 32 MiB payload
  budget covers queued entries and in-flight webhook bodies. The hub closes worker sockets before the
  final export drain and counts entries dropped at the shutdown deadline.
- **Hubble integration** (`--hubble-relay`, h2c or TLS/mTLS, hand-rolled gRPC): streams Cilium PolicyVerdict +
  Drop events while someone is watching; `/api/policies` joins CNP/CCNP/NetworkPolicy inventory with live
  allowed/denied/audit counters (incl. implicit default-deny); `/api/policy-verdicts` (`policy_verdicts.go`)
  searches retained verdicts or correlates them with one entry (`entryId`, endpoints ± time, `matchedOn`),
  attributes drops (`named-policy|default-deny|non-policy`) and reports `matched|no_observed_match|
  coverage_unknown` from the current stream span (`hubble.connectedSince`).
- **Self-observability**: `/metrics` (Prometheus text: ingest, buffer, fan-out drops, export, per-worker
  connected/capture_live/drops and byte-budget high-water marks/drops, enrichment failures), `/healthz`.
- **CrowdSec AppSec mirror** (`crowdsec.appsec.*`, off by default): asynchronous, bounded, detection-only
  mirroring of captured HTTP to an AppSec endpoint using the remediation-component protocol; verdict attached
  to the entry as `appsec.action` (late copy-and-swap update), `/api/appsec` status, metrics; requires a
  notification-only CrowdSec profile for pod/service CIDRs — see `docs/crowdsec-appsec.md`.
- **Namespace isolation** (`isolation.*`, off by default): classifies entries into namespace crossings —
  `direct` or `ingress` hairpin (DNS query / HTTP Host / TLS SNI for an Ingress or Traefik IngressRoute host,
  connection to the ingress LB IP, or `X-Forwarded-For` from the ingress controller) — with an allowlist
  (`expected`), `crossing.*` filter fields, `/api/namespaces/flows`, bounded
  `k8shark_namespace_crossing_total{src_namespace,dst_namespace,via,expected}` and optional PrometheusRule
  alerts. `cilium.hubble.alwaysOn` keeps direct-crossing detection running without viewers or workers. See
  `docs/namespace-isolation.md`.

### Dashboard (`ui/`)
- **Incident capture coverage**: fixed-range timeline and coverage share the selected window, with
  worker states and expandable evidence in Top and Diff. Capture controls preview deployment targets.
- **gRPC pivots**: filter by service, method, or terminal status from entry detail.
- **Capture coverage** overlay on the timeline shows observed loss, pauses, and disconnections.
- **Follow IPs and ports** pivots from an entry to both directions of its endpoint pair.
- **Live corrections** are merged by `(id, seq)`, keeping the highest `rev`: rows update in place, newly
  matching entries are inserted by `seq`, entries that stopped matching are removed. Paused and cleared views
  stay as they are.
- **List**: virtualized live table, pause/resume, protocol pills and status chips, entry detail (overview,
  request/response, headers, bodies with JSON rendering, raw hex, L4 metadata, Cilium verdict panel), copy as
  cURL, pin + **Compare** two entries (body diff), and a previewable plain-text finding with an entry permalink.
- **Detail on demand**: opening or pinning a live row fetches `/api/entry/{id}`; compare can use the full pinned
  snapshot even after eviction. The detail cache is bounded (50 entries, 30 s) and live corrections invalidate
  it. If full detail is unavailable, the panel identifies the summary row; paused compact batches can be
  counted without decoding the entries.
- **Shared incident scope**: one Live/fixed time range (presets, editable bounds, URL-backed) across List, Top,
  Map and Failures; **drill-downs add removable filter chips** (`(base) and (chip)…`) instead of replacing the query;
  "open whole trace" with one-click restore of the previous scope.
- **Filter bar**: IFL with autocomplete (fields, operators, observed values), recent filters, examples, locally saved incident views, and a Copy link action for the current scope and
  selected entry. A missing linked entry leaves the incident scope open.
- **Timeline** with drag or keyboard selection of a bucket range; **Top** (server-ranked groups by calls/errors/error %/p50/p95 with
  min-samples, "slowest requests"); **Map** (live overview and hub-ranked inbound/outbound dependencies for the focused service, with
  directed call/error drill-downs); **Policies** (Cilium); **Namespaces** (crossing
  matrix, ingress hairpins, policy readiness).
- **Compare windows**: server-ranked volume, error-rate, and p95 changes by workload, namespace, or HTTP
  route, with retained coverage and one-click switching between windows in List drill-downs.
- **Failures**: ranked error/warning signatures, baseline status and retained coverage, and scoped examples.
  Automatic failure-to-success comparison is available through the REST route and MCP. The dashboard compares
  two manually pinned entries or two traffic windows.
- **Explain a connection** in Failures queries retained metadata for a `namespace/pod` source via read-authenticated
  `GET /api/explain-connection?source=&destination=&since=&until=`. Both bounds are required, the end is
  exclusive, and the window is limited to one hour. Bounds accept RFC3339, Unix seconds or relative durations,
  with `until=now` supported. Destination forms are `ip:<address>[:port]` (bracket IPv6 with a port),
  `service:<namespace>/<name>` (retained label candidates plus current EndpointSlice readiness), and
  `dns:<name>` (DNS queries only). Search-suffix attribution is heuristic. The result separates retained
  observations, timestamped current Service inventory, and unknowns. Worker and Hubble signals cannot
  establish continuous historical coverage.
- Badges for unpaired entries and non-allow AppSec verdicts; DNS, Kafka (decode state, error partition, group)
  and AMQP (direction, channel, ack scope) details in entry detail.
- **DNS troubleshooting**: scoped observations and reply states, with a source-pod selector and inferred
  UDP-to-TCP fallback and search-suffix retries (anchored to an observed unsuffixed query).
- **Explained empty/stale states** (capture off, workers starting, no matches, request failed, stale Top).
- **Capture controls**: start/stop on-demand sessions with duration, restart during stopping, "capture off"
  state, auto-off notice.
- **Exports**: JSON (fetches full entries; unavailable details remain marked `compact` in a `-partial` file),
  CSV (summary columns), PCAP (synthetic packets reconstructed from retained entries; an explicit partial export uses only full visible rows when the hub export fails).
- Light/dark theme, keyboard sorting and row navigation, a focus-trapped comparison dialog with focus
  restoration, and a resizable detail panel.

### MCP server (`k8shark mcp`, stdio JSON-RPC, no SDK)
- Tools: `get_stats`, `list_entries` (bounded JSON pages, `nextCursor`, `sort: newest|slowest`), `get_entry`
  (`detail: summary|full`), with pairing and timing state in compact list and detail results, `get_traffic_summary` (ranked), `get_service_graph` (bounded, `totalEdges`, `direction`, `rank_by`,
  `include_examples`, per-edge protocols, candidates for an ambiguous focus),
  `diff_traffic` (hub-side, coverage-aware), `find_error_clusters` (hub-side, baseline), `find_policy_verdicts`
  (Cilium drop evidence, coverage-aware), `compare_http_examples` (failure vs nearest success),
  `get_namespace_flows` (crossings, `unexpected_only`, bounded edges, explicit `enabled=false`), `get_appsec_status`
  (mirror counters by action/error kind; `/api/appsec` gained additive `filter`/`mirrored`/`dropped`/`verdicts`/`errors`), `get_timeline`
  (auto-coarsened buckets), `get_workers`, `get_capture_status` (continuous vs on-demand session state + worker
  capturing/paused rollup, so "no traffic" is distinguishable from "capture off"), `list_filter_fields` (`prefix`, `include_values`), `list_namespaces`,
  `list_workloads`, gated `start_pcap` (callable via the `export_pcap` alias, `--allow-capture`, single rolling
  `latest.pcap`). This tool exports synthetic PCAP from retained entries.
- Prompt `investigate_incident(service, since?, symptom?)` (cheap-first triage order, validated args); resources
  `k8shark://ifl/quick-reference` (generated from `/api/fields`) and template `k8shark://entry/{id}` (compact
  record, explicit `expired`). `initialize` advertises tools, prompts and resources.
- Argument validation (unknown/mistyped args → tool error), structured results for capable clients, logs on
  stderr only. Guide: `docs/mcp.md`.

### CLI
- `tap` (Helm install from the embedded chart + port-forward + browser, auto-generates separate read, worker and admin tokens unless
  `--no-auth`), `clean`, `proxy`, `console`, `hub`, `worker`, `mcp`, `version`; global `--log-level`,
  `--log-format=text|json`.

### Deployment & operations
- **Helm chart** (`helm/k8shark`, embedded in the binary): distinct read, worker and admin tokens for authenticated installs,
  scoped dashboard capture credential, TLS, default-on ingress NetworkPolicies and PDB, opt-in ServiceMonitor,
  priority classes, worker grace period, GOMEMLIMIT derived from limits, on-demand capture
  (`capture.onDemand.*` incl. `idleTimeout`), Hubble (`cilium.hubble.*` incl. `alwaysOn`), CrowdSec AppSec
  (`crowdsec.appsec.*`), namespace isolation + alerts (`isolation.*`), change timeline (`changes.*`, grants
  `list` on events when on), export, `logFormat`, images from `ghcr.io/pcolson-inherent`.
- **Plain manifests** (`deploy/`, kustomize) kept in sync by `make deploy-manifest-check`.
- **CI**: Go vet/test (-race)/golangci-lint, fuzz smoke on every dissector and IFL, UI build/lint/tests, Helm
  lint + render tests (`scripts/test-helm.rb`), Trivy image scan, kind e2e smoke (demo), informational
  benchmarks, image publish on `main`; these checks run on native x86-64 and ARM64 runners. Nightly kind
  e2e tests real AF_PACKET capture on both architectures; optional eBPF TLS capture is tested only on
  x86-64 and is not supported on ARM64.

## Repo layout

| Path | What |
|---|---|
| `cmd/k8shark/main.go` | entrypoint → `internal/cli` |
| `internal/cli/*.go` | cobra command tree (one file per command) |
| `internal/hub/{server,store,filter,k8s}.go` | hub server, ring buffer, IFL filter language, k8s enrichment |
| `internal/worker/worker.go` | capture loop + `route()` (packet → assembler / DNS / L4) |
| `internal/worker/pipeline.go` | protocol-agnostic req/resp pairing (`enqueueRequest`/`completeResponse`, `connKey`) |
| `internal/worker/dissect_*.go` | per-protocol dissectors (redis, postgres, amqp, l4) + `dissect_test.go` |
| `internal/worker/capture/` | AF_PACKET source (`afpacket_linux.go`, cgo/linux) + non-linux stub |
| `internal/worker/ebpf/` | eBPF TLS uprobe capture (CO-RE, Linux-only) — `--enable-tls` |
| `internal/worker/demo.go` | synthetic traffic generator (`--demo` only) |
| `internal/mcp/server.go` | MCP JSON-RPC server |
| `pkg/api/types.go` | **wire contract** shared by worker/hub/front (`Entry`, `Payload`, `Endpoint`, `Stats`, `Envelope`) |
| `ui/src/` | React front (`App.tsx`, `useHub.ts`, `types.ts`, `components/*.tsx`, `styles.css`) |
| `helm/k8shark/` | Helm chart (embedded into the binary via `helm/embed.go` for `k8shark tap`) |
| `deploy/` | standalone plain-manifest deploy example (no Helm) |
| `build/*.Dockerfile`, `Makefile` | container images + build/dev targets |

## Build, test, run

Use the Makefile. Key targets: `build`, `ui`, `dev`, `test`, `helm-lint`, `docker-build`, `docker-push`, `clean`.

```bash
make dev        # build UI + run hub (serving the UI) + a demo worker → http://localhost:8898  (no cluster needed)
make test       # go unit tests
make build      # native binary → bin/k8shark
make ui         # React build → ui/dist
```

- **`ui/dist` is served by the hub** via `k8shark hub --serve-ui ui/dist` (that's what `make dev` does), so you
  can exercise the whole app locally without Kubernetes.
- Verify runtime changes by driving the real flow (worker → hub → front / MCP) and observing — not only tests.

## ⚠️ Gotchas (read before building/running)

- **macOS:** the Go internal linker can omit `LC_UUID` on some toolchain/OS combinations, causing binaries to
  crash with `missing LC_UUID load command`. The Makefile already handles it: `build` uses
  `-ldflags="-linkmode=external"` **and** ad-hoc `codesign`. For tests, run
  `go test -ldflags="-linkmode=external" ./...` (the `test` target does this). None of this affects
  Linux/container builds.
- **Toolchain:** builds pin `GOTOOLCHAIN=local`. Don't bump the `go`/`toolchain` directive above what's
  installed unless you intend to pull a newer toolchain.
- **Live capture is Linux-only + cgo:** `gopacket/afpacket` uses cgo + kernel headers, so it **only compiles on
  Linux** (build the worker image via `docker build -f build/k8shark.Dockerfile`, not cross-compile from
  macOS). On macOS the worker auto-falls back to demo mode **only if `--demo` was passed**; otherwise it logs
  an error and stays idle. `go build ./...` on macOS excludes the afpacket file.
- **eBPF TLS capture is Linux-only, needs BTF + privileges:** `--enable-tls` requires `/sys/kernel/btf/vmlinux`
  and BPF/PERFMON/SYS_ADMIN/SYS_RESOURCE/SYS_PTRACE capabilities (see `helm/k8shark/values.yaml`
  `worker.tls.enabled`). It degrades gracefully — if it can't load/attach, the worker logs a warning and
  continues on AF_PACKET alone. Go's `crypto/tls` is not hooked yet (only OpenSSL/boringssl).

## Protocols & dispatch

Dissected today: **HTTP/1.x (+ WebSocket), HTTP/2 + gRPC (h2c and decrypted TLS), DNS (UDP/TCP), Redis/Valkey (RESP2/RESP3, incl. pub/sub), Memcached (text), Postgres,
MySQL, MongoDB, Kafka, AMQP 0-9-1, generic L4 (tcp/udp flows + icmp)** — see "Features" above. `route()` in
`worker.go`: TCP → `tcpassembly` → `consumeStream()` dispatches by **server port** (6379 Redis, 5432 Postgres,
3306 MySQL, 27017 MongoDB, 9092 Kafka, 5672 AMQP, 53 DNS-over-TCP, 11211 Memcached, configurable extra ports, else content
sniff / HTTP); UDP → DNS handler or generic UDP flow; ICMP →
per-packet entry. Any TCP conn that produced an L7 entry is flagged (`markL7`) so it isn't also emitted as a
generic L4 flow. Redis/Valkey groups subscription confirmations and applies `SELECT` in reply order.
The TLS path in `internal/worker/tls_pipeline.go` sniffs content for HTTP/2, PostgreSQL, RESP (labeled Redis)
and AMQP 0-9-1, with HTTP/1.x as the fallback (including its WebSocket upgrade handling).

Adding a protocol: write `internal/worker/dissect_<proto>.go` with a `consume<Proto>` that calls
`enqueueRequest`/`completeResponse` (or emits standalone for async protocols); wire it in `consumeStream`; add
the `Protocol` const + any `Payload` fields in `pkg/api/types.go`; add filter fields in `internal/hub/filter.go`;
add a UI colour + `EntryDetail` case + demo traffic. Add real-bytes unit tests in `dissect_test.go`.

## IFL — the filter language

`internal/hub/filter.go` compiles an IFL expression to a predicate (recursive-descent parser, depth- and
length-bounded against pathological input). Fields resolved via `fieldGetter()` (e.g. `protocol`,
`elapsedMs`, `http.method`, `response.status`, `src.name`, `dst.namespace`, `dst.workload`, `request.path`,
`redis.command`, `postgres.query`, `bytes`, `packets`, `flags`). Operators: `== != contains > < >= <=`;
boolean `and`/`or`/`not`; a bare token = full-text match. **Unknown field names are a compile error** (never
a silent match-nothing) — so `fieldGetter` returns nil for unknown fields, and every catalog entry must have
a getter (see `TestFieldCatalogMatchesGetter`). Filtering runs **hub-side** (REST `?filter=` plus optional
`?since=`/`?until=`, and the front WebSocket, live via a `MsgFilter` control frame). Keep `fieldGetter` and
the front autocomplete (`internal/hub/facets.go`, `/api/fields`) in sync when adding a field.

## Conventions

- Logging: `log/slog`. **The `mcp` command must log only to stderr** (stdout is the JSON-RPC channel).
- `pkg/api` changes are **additive**, `json:",omitempty"`, nil-safe — old entries must still deserialize.
- Match surrounding style; keep comments at the density of the file you're editing.
- Commit/push only when asked; branch off `main` for PRs.
