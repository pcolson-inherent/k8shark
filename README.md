# k8shark

**Cluster-wide network observability for Kubernetes.**

k8shark captures and reconstructs L7 traffic across a Kubernetes cluster and
streams it to a real-time dashboard — a from-scratch, self-hostable take on
the Kubeshark model. Capture is **userspace AF_PACKET** (gopacket, no kernel
modules, no libpcap) with an optional **eBPF uprobe layer** that also
decrypts OpenSSL/boringssl TLS traffic for clusters that are mostly HTTPS.

## Top features

1. **Inspect live traffic across workloads.** Filter on Kubernetes endpoints, protocol fields and trace IDs. Open a row for headers, body previews, timing and pairing details.
2. **Triage incidents from one scope.** Rank error signatures in **Failures**, inspect dependencies in **Map**, and compare volume, error rate and p95 across time windows. Use **Explain a connection** to compare retained network evidence with current Kubernetes backend readiness. Pin two entries for a side-by-side diff. The API and MCP can also find the nearest retained successful HTTP call for a failed route.
3. **Collect policy evidence.** Opt in to Hubble for Cilium verdicts and drops, and to namespace isolation analysis for expected and unexpected crossings, including suspected ingress hairpins.
4. **Capture when needed.** Helm defaults to expiring dashboard sessions. Choose full detail or a smaller metadata profile, and check worker and retention coverage before interpreting missing traffic.
5. **Take findings out of the dashboard.** Share a scoped link, export JSON or CSV, or query the hub from an MCP client using the incident prompt and read tools.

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

A single Go binary provides three roles, selected by sub-command:

| Component | Role |
|-----------|------|
| **worker** (`k8shark worker`) | Runs as a DaemonSet on eligible nodes during capture. Captures packets, reassembles TCP streams, dissects L7 protocols, and streams paired request/response **entries** to the hub. Optional eBPF uprobes feed supported decrypted streams to application dissectors. |
| **hub** (`k8shark hub`) | Central aggregator. Holds a bounded ring buffer of recent entries, serves a REST API + `/metrics`, resolves captured IPs to pod/service names when running in-cluster, and fans a live, **server-side-filtered** feed out to front-end clients over WebSocket. |
| **front** (nginx + React) | The dashboard: live traffic table, per-entry request/response detail, a live service map, and the IFL filter bar. |
| **CLI** (`k8shark tap/clean/...`) | Deploys everything to the current cluster via an embedded Helm chart and port-forwards the dashboard. |

## Capabilities

- **Packet capture and replay.** Linux workers use AF_PACKET and TCP reassembly. Live capture has no kernel port allowlist. Capture is limited to interfaces visible to the workers and can drop packets under load. Port settings for Redis, Valkey, AMQP and Memcached only guide protocol decoding. Plaintext dissection covers HTTP/1.x and WebSocket, DNS over UDP/TCP, Redis/Valkey, Memcached text, PostgreSQL, MySQL/MariaDB, MongoDB, Kafka and AMQP 0-9-1, alongside generic TCP/UDP and ICMP. Reassembly reserves both directions at the opening SYN, up to 2,048 connections per worker. Connections already in progress or over the limit retain L4 metadata without raw payload; rejected opening SYNs are logged. Memcached retains command and outcome metadata, counts and sizes. Kafka distinguishes decoded errors and successes from partial or unknown outcomes. Pairing gaps are surfaced in entries. See the [protocol inventory](AGENTS.md#protocols--dispatch).
- **HTTP/2 + gRPC** — h2c prior knowledge over packet capture or pcap replay, and HTTP/2 over
  TLS when OpenSSL/BoringSSL uprobes observe the decrypted connection from its start. Filter with
  `http.version == "HTTP/2.0"` and [`grpc.status`, `grpc.service`, `grpc.method`, or `http2.outcome`](docs/ifl.md#http2-and-grpc).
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
- **Traffic queries.** IFL filters run on the hub for live traffic and REST queries. The dashboard shares filters and time scope across incident views. HTTP packet capture and replay expose upload, wait and download timing and body completeness. Decrypted HTTP/1.x uses parser timing. See the [IFL reference](docs/ifl.md).

  ```text
  http.method == "POST" and response.status >= 500
  protocol == "dns" or dst.namespace == "kube-system"
  not (src.name contains "canary")
  "checkout"
  ```

- **Exports.** Dashboard JSON retrieves full details where retained and marks missing details as compact. CSV contains summary columns. PCAP export generates synthetic packets from entries. Cilium policy events and legacy ICMP entries without a recorded type and code are skipped. HTTP, Redis, Valkey, PostgreSQL, MySQL, MongoDB, Kafka and AMQP use the selected message’s body or one-line summary and omit connection-wide raw samples. Message-local samples such as DNS and packet-local samples such as ICMP remain eligible. Generic TCP and UDP exports use directional raw samples; legacy generic flow samples are omitted because they may mix senders. Flow summaries remain visible in the dashboard. Continuous export supports private, rotating JSONL files or batched HTTPS webhooks without redirects (HTTP only to a literal loopback address). Workers can separately replay an existing PCAP offline.
- **Integrations.** The hub exposes health, Prometheus metrics and recent traffic queries. MCP runs over stdio and includes read tools for verdicts, HTTP comparison and capture status, the `investigate_incident` prompt, and IFL and entry resources. Optional CrowdSec AppSec mirroring adds detection verdicts to HTTP entries. See the [MCP guide](docs/mcp.md) and [AppSec guide](docs/crowdsec-appsec.md).

For observed HTTP 5xx responses, the dashboard offers [Explain this error](docs/error-explanation.md).

## Quick start

### Locally, no cluster (`make dev`)

```bash
make dev        # builds the UI, runs the hub (serving the UI) + a demo worker
# open http://localhost:8898
```

### On a cluster, via the CLI (`k8shark tap`)

```bash
make build                                          # native CLI binary -> bin/k8shark
make docker-buildx REGISTRY=ghcr.io/you/k8shark      # build + push both images, multi-arch
./bin/k8shark tap --set image.registry=ghcr.io/you/k8shark
# ... or try it with no real capture:
./bin/k8shark tap --demo
```

`tap` installs the hub, the worker DaemonSet and the front via an embedded
Helm chart, then port-forwards the dashboard to <http://localhost:8899> and
opens a browser. Start a dashboard capture session to schedule workers, including
when using `--demo`. Uninstall the Helm release with `k8shark clean`; the
namespace is kept by default (see the cleanup options below).

### Upgrading dashboard access

Ingress NetworkPolicies are now **on by default**. The hub permits the k8shark
worker and front pods; the front permits no pod-network ingress by default.
`kubectl port-forward` is unaffected and should be restricted to trusted users
via Kubernetes RBAC. For an ingress controller or Prometheus, allow only its
namespace and pod labels (combine selectors in one peer), for example:

```yaml
networkPolicy:
  frontExtraFrom:
    - namespaceSelector:
        matchLabels: { kubernetes.io/metadata.name: ingress-nginx }
      podSelector:
        matchLabels: { app.kubernetes.io/component: controller }
  hubExtraFrom:
    - namespaceSelector:
        matchLabels: { kubernetes.io/metadata.name: monitoring }
      podSelector:
        matchLabels: { app.kubernetes.io/name: prometheus }
```

Peer rules operate on the whole port, not just `/metrics`. Require authentication
at any ingress exposing the front: anyone allowed through it can read traffic
and use capture controls. nginx injects a capture-only credential for the
dashboard's capture POSTs; the hub's Origin/Sec-Fetch-Site guard blocks cross-site
browser mutations, not direct clients on allowed networks. nginx never receives
the admin or worker token and does not proxy worker ingest. Allowing host-network
workers depends on the CNI; if namespaced peer rules do not match them, use
narrowly scoped `hubExtraFrom` node peers or CNI-specific policy and keep worker
auth enabled. NetworkPolicy enforcement requires a supporting CNI.

With `hub.apiToken` configured, Helm requires three distinct high-entropy
tokens. Provide `hub.workerToken` and `hub.adminToken` before upgrading (deploy
the hub and front images together). `hub.allowSharedToken: true` temporarily
restores shared-token behavior, including its broader authority. Values must
be supplied explicitly for deterministic GitOps renders; Helm does not generate
credentials or call `lookup`. `k8shark tap` generates separate tokens by default.

### On a cluster, via Helm directly

```bash
helm install k8shark ./helm/k8shark \
  --namespace k8shark --create-namespace \
  --set image.registry=ghcr.io/you/k8shark \
  --set image.tag=v0.1.0
```

Enable eBPF TLS capture (currently requires an x86-64 Linux node with BTF,
i.e. `/sys/kernel/btf/vmlinux`):

```bash
helm upgrade k8shark ./helm/k8shark --reuse-values --set worker.tls.enabled=true
```

CI runs Go race and fuzz tests, UI tests including Chromium, Helm checks, image scans,
and kind smoke tests on native x86-64 and ARM64 runners. The nightly kind workflow
tests live AF_PACKET capture on both architectures. Optional eBPF TLS capture is
currently tested only on x86-64 Linux; it is not supported on ARM64. The TLS smoke test sends synthetic HTTPS to an OpenSSL-backed
nginx pod and requires the hub to report the decrypted HTTP request paired with
its response.

### On a cluster, via plain manifests (no Helm)

See [`deploy/`](deploy/) for a single-file `kubectl apply -k deploy/` example
rendered from the same chart — useful if you don't want a Helm dependency.
It documents both a kustomize-based and a `sed`-based way to substitute the
registry/tag, plus how to wire an `imagePullSecrets` for a private registry.

## CLI

| Command | Description |
|---------|-------------|
| `k8shark tap` | Deploy to the cluster and open the dashboard (`--demo` for synthetic traffic, `--set` for extra Helm values). |
| `k8shark clean` | Uninstall the Helm release; keep the namespace unless `--delete-namespace` is explicitly passed. |
| `k8shark proxy` | Port-forward the dashboard of an existing install. |
| `k8shark console` | Stream component logs (`--component hub\|worker\|front`). |
| `k8shark hub` | Run the hub server (used by the hub container). `--port`, `--serve-ui <dir>` for local dev. |
| `k8shark worker` | Run the node worker (used by the worker DaemonSet). See the [worker inventory](AGENTS.md#capture-worker-daemonset). |
| `k8shark mcp` | Serve stdio MCP. Use `--hub-token` for an authenticated hub and `--print-config` for client configuration. See the [MCP setup guide](docs/mcp.md). |
| `k8shark version` | Print the version. |

Use `--log-format=json` for structured JSON logs (default: `text`). Logs
always go to stderr, leaving stdout available for MCP's JSON-RPC messages.

Cleanup keeps the namespace even with `--keep-namespace=false`; the legacy
`--keep-namespace` flag remains accepted. **`k8shark clean --delete-namespace`
deletes the entire namespace and ALL remaining resources**, including unrelated
Secrets, PVCs, ConfigMaps and custom resources. Use it only when you intend that
full deletion: namespace/PSA labels and `kubectl get all` do not prove exclusive
ownership. It cannot be combined with `--keep-namespace=true`. If Helm uninstall
fails, `clean` returns the error and never attempts namespace deletion.

### Capture profiles

`--capture-profile` (`worker.capture.profile`) picks how much each entry
carries.

| | `full` (default) | `metadata` |
|---|---|---|
| Use it for | A targeted investigation where you need to read payloads. | Broad, long-running capture: smaller entries, more history in the hub's ring buffer. |
| Bodies, raw samples, L2-L4 header dump | captured | none |
| HTTP headers | all | `content-type`, `content-length`, `content-encoding`, `user-agent`, `server`, `retry-after`, `upgrade`, `traceparent`, `x-request-id`, `x-correlation-id`, `x-forwarded-for` and the AppSec check headers |
| Redis values, WebSocket and AMQP payloads, Postgres bind params and result columns, parsed query map | captured | none |

`metadata` keeps methods, paths with their query string, hosts, SQL text, Redis
command lines with their arguments, status and error messages, sizes, timing,
pairing, trace ids and namespaces. It is therefore not a privacy mode: paths,
query text and commands can still hold sensitive values.

What loses fidelity under `metadata`:

- `request.body` / `response.body` filters, full-text matches on payload
  content and the body comparison find nothing.
- `request.header.*` / `response.header.*` filters only see the headers listed
  above; `redis.reply` only sees errors and status replies.
- PCAP export carries one-line summaries instead of payloads.
- Copy as cURL has no body and few headers.
- The CrowdSec AppSec mirror receives no body and few headers, so its detection
  is much weaker.

Explicit options override the profile: `--capture-bodies=true` (which also
brings back the payload values in the table's last row), `--raw-bytes=N` (also
restores the header dump) and `--capture-headers=all`. `--body-bytes` only sets
the size of bodies that are captured. The broader idea of a metadata-only mode
with a maximum retention age is tracked in
[#70](https://github.com/pcolson-inherent/k8shark/issues/70).

See the [hub and worker inventory](AGENTS.md#features-inventory) for byte budgets, API routes and worker metrics.

With an API token configured, [`GET /api/coverage`](docs/observation-coverage.md)
shows recent worker and Hubble observation evidence, independently of captured
entry retention. In the dashboard, expand **Capture coverage** below the traffic
timeline to see recent losses, pauses, and disconnections.

From an entry with both endpoint IPs and ports, **Follow IPs and ports** adds
a filter for the same addresses and ports in either direction. Separate
connections that reuse those addresses and ports can appear together. The
action requires known ports, which synthetic TLS endpoints may lack.

## Configuration (Helm values)

| Value | Default | Description |
|-------|---------|-------------|
| `image.registry` | `ghcr.io/pcolson-inherent` | Image registry/repo prefix. |
| `image.tag` | `latest` | Image tag — pin this for real deployments (`latest` + `IfNotPresent` silently no-ops on upgrade). |
| `imagePullSecrets` | `[]` | Pull-secret names (e.g. `[{name: my-secret}]`) added to all three workloads, for a private `image.registry`. |
| `logFormat` | `text` | Hub and worker log format on stderr. Set `json` for structured log ingestion. |
| `hub.nodeSelector` / `worker.nodeSelector` / `front.nodeSelector` | `{}` | Per-component scheduling constraints (`affinity` and `tolerations` exist too). |
| `priorityClassName` / `worker.priorityClassName` | `""` | Independent hub and worker priority classes; empty uses the cluster default. Set `worker.priorityClassName=system-node-critical` to match the plain manifest. |
| `worker.tolerations` | `[{operator: Exists}]` | Defaults to tolerating every taint so the capture DaemonSet covers all nodes — narrow it to exclude nodes. |
| `worker.terminationGracePeriodSeconds` | `10` | Seconds Kubernetes gives each worker to terminate before forcing it to stop. |
| `hub.port` | `8898` | Hub listen port. |
| `hub.replicas` | `1` | Hub replica count (state is per-pod; there is no shared backing store). |
| `hub.bufferSize` | `0` | Entry ring size (`0` = 10000). ~10s of history at 1k entries/s — raise for busy clusters. |
| `hub.apiToken` | `""` | Read token for API and dashboard WebSocket; injected by the front proxy. |
| `hub.workerToken` | `""` | Worker ingest token for `/ws/worker`. Required with `hub.apiToken` unless shared-token mode is enabled. |
| `hub.adminToken` | `""` | Admin token for reads and mutations. Required with `hub.apiToken` unless shared-token mode is enabled. |
| `hub.allowSharedToken` | `false` | Allow legacy shared tokens during migration. |
| `networkPolicy.enabled` | `true` | Default ingress isolation for hub and front. |
| `hub.tls.enabled` | `false` | Serve the hub over HTTPS/wss from `hub.tls.secretName` (a `kubernetes.io/tls` Secret, cert-manager compatible). Workers, the front proxy, probes and scrape config all switch automatically. |
| `hub.export.file` | `""` | Rotating JSONL file, e.g. `/var/lib/k8shark/export/entries.jsonl`. Must be directly under `/var/lib/k8shark/export`, a writable volume lost when the hub pod is replaced. Alert on `k8shark_hub_export_file_disabled == 1` in `/metrics` to detect failures. |
| `pdb.enabled` | `true` | PodDisruptionBudget protecting the hub during node drains. |
| `worker.demo` | `false` | Generate synthetic traffic instead of capturing (opt-in only). |
| `worker.iface` | `""` | Capture interface (`""` = any). |
| `worker.privileged` | `true` | AF_PACKET needs elevated privileges + host network. |
| `worker.valkeyPorts` / `worker.amqpPorts` | `[]` | Extra RESP/AMQP ports beyond the 6379/5672 defaults. |
| `worker.memcachedPorts` | `[]` | Extra Memcached text ports beyond the 11211 default (`--memcached-ports`). |
| `worker.budgets.pendingBytes` / `worker.budgets.queueBytes` | `0` (32 MiB each) | Byte caps on requests awaiting a reply and on entries queued for the hub. |
| `worker.capture.profile` | `full` | `full` or `metadata`, see [Capture profiles](#capture-profiles). |
| `worker.capture.*` | see values.yaml | Overrides of the profile (`captureBodies`, `rawBytes`, `headers`), body cap and header redaction (`redactHeaders`, default on). |
| `worker.tls.enabled` | `false` | Read application plaintext through OpenSSL/BoringSSL uprobes. Needs `hostPID` + `BPF`/`PERFMON`/`SYS_ADMIN`/`SYS_RESOURCE`/`SYS_PTRACE` and a node with BTF. |
| `capture.onDemand.enabled` | `true` | Keep workers stopped until a UI capture session starts; the hub stops them automatically at expiry. Set `false` for legacy always-on capture. |
| `capture.onDemand.defaultDuration` / `maxDuration` | `15m` / `1h` | Default and bounded maximum duration for an on-demand session. |

See [`helm/k8shark/values.yaml`](helm/k8shark/values.yaml) for the full,
commented list.

### On-demand capture and Argo CD

Set `capture.onDemand.enabled=true` to run workers only during an expiring
dashboard session. The hub persists session intent and expiry on the worker
DaemonSet, reconciles expiry after a hub restart, and needs its included
namespaced Role limited to `get`/`patch` on that one DaemonSet. If the hub is
unavailable at the deadline, cleanup happens when it returns.
For defense in depth, consider field-level admission that limits the hub's
DaemonSet patches to the capture annotations and reserved node selector.

For Argo CD, ignore only these runtime-owned fields on `DaemonSet/k8shark-worker`
and enable `RespectIgnoreDifferences=true` on the Application sync options:

```yaml
ignoreDifferences:
  - group: apps
    kind: DaemonSet
    name: k8shark-worker
    namespace: k8shark
    jqPathExpressions:
      - .metadata.annotations["k8shark.io/capture-state"]
      - .metadata.annotations["k8shark.io/capture-expiry"]
      - .spec.template.spec.nodeSelector["k8shark.io/capture-disabled"]
syncPolicy:
  syncOptions:
    - RespectIgnoreDifferences=true
```

Stopping adds the reserved `k8shark.io/capture-disabled: "true"` node selector;
starting removes only that key. Never apply this label to nodes or configure it
in `worker.nodeSelector`. A stopped DaemonSet targets zero nodes, so Kubernetes
removes worker pods and standard Argo CD health checks remain usable. The
dashboard offers **restart capture** while Kubernetes is finishing a stop.

When upgrading from scheduling gates, the hub removes only the legacy
`k8shark.io/capture-stopped` gate and preserves an active session's expiry.
Update the Application (or its generating ApplicationSet) exclusions before
rolling out the new hub/chart. During migration, retain the old gate exclusion
as well; remove it after all installations use the selector. Update any plain
manifests too. Do not roll back only the hub image: restore the old manifests
and gate-based ownership rules together, with capture stopped.

Do not ignore the whole pod specification: image, resources, and all other
Helm scheduling configuration remain GitOps-managed.

A running session stops by itself after `capture.onDemand.idleTimeout`
(default 10m) without any dashboard, API or MCP client, and while capture is
stopped the hub also pauses its cluster-wide pod/service re-list. The hub and
front stay up. Check worker status, capture drops and retained time coverage
before interpreting an empty query. The worker capture-live metric measures
AF_PACKET activity. Demo and TLS-only workers report zero on that metric.

### Cilium network policies (Hubble)

```bash
helm upgrade k8shark helm/k8shark --reuse-values \
  --set cilium.hubble.enabled=true \
  --set cilium.hubble.relayAddress=hubble-relay.kube-system.svc.cluster.local:80
```

The hub opens one gRPC stream to hubble-relay for PolicyVerdict and Drop
events, by default while a dashboard or API/MCP client is active. The
**Policies** view shows observed verdict counts alongside the policy inventory.
Entry detail can show correlated verdicts when available. Coverage depends on
when Hubble was connected and what it observed.
Set `cilium.hubble.alwaysOn=true` to keep streaming without viewers. It needs read
access to `ciliumnetworkpolicies`, `ciliumclusterwidenetworkpolicies` and
`networkpolicies` (added to its ClusterRole by the chart) for the inventory.
Filter fields: `policy.verdict`, `policy.name` (`namespace/name`, bare name
for cluster-wide), `policy.direction`, `policy.dropReason`, `policy.matchType`.
Policy names in verdicts need Cilium ≥ 1.15; a relay with TLS takes
`cilium.hubble.tls.*` (a client cert Secret in the k8shark namespace). Prefer
authenticated TLS/mTLS; use plaintext h2c only on a trusted network. Malformed
or oversized flow records are rejected, and an inventory refresh failure
keeps the last complete inventory.

### CrowdSec AppSec

The optional hub mirror sends selected reconstructed HTTP requests to CrowdSec
AppSec during capture and annotates entries with `appsec.action`. It never
blocks traffic. It requires verified HTTPS by default and sends no body and
only allowlisted headers unless configured otherwise. See the [AppSec setup guide](docs/crowdsec-appsec.md) for Helm
settings and the notification-only profile needed to protect internal IPs.

### Namespace isolation

Enable `isolation.enabled` for the **Namespaces** dashboard, cross-namespace
counters and suspected ingress hairpin detection. See the [namespace isolation
guide](docs/namespace-isolation.md) for audit-first rollout, alerting and
coverage limits.

## Building

```bash
make build          # Go binary (native; on macOS uses the external linker + ad-hoc sign)
make ui              # React dashboard -> ui/dist
make docker-build    # both container images for $PLATFORM (default linux/amd64)
make docker-buildx   # multi-arch build + push (linux/amd64,linux/arm64)
make helm-lint       # lint the chart
make test            # Go unit tests
make bench           # hub and worker benchmarks with allocation reporting
```

> **Live capture requires Linux.** `AF_PACKET` (and its cgo build) only exist
> on Linux, so real capture runs in-cluster or in the Linux container build.
> On macOS, use `--demo` for synthetic traffic or `--pcap-file` for offline replay.

## Scope vs. Kubeshark

k8shark is an original MVP inspired by Kubeshark's shape and workflow
(worker DaemonSet → hub → live filtered dashboard + service map + query
language) — not a fork, and not aiming for Kubeshark's full ~20-protocol
coverage or its enterprise features. It's a good fit if you want something
small, self-hostable, and easy to read end-to-end; reach for Kubeshark
itself if you need broader protocol support or its managed offering.

## Contributing

Issues and PRs welcome — see [`CONTRIBUTING.md`](CONTRIBUTING.md). `AGENTS.md`
documents the architecture and conventions in more depth if you're extending a
dissector or the filter language.

## License

[Apache License 2.0](LICENSE).
