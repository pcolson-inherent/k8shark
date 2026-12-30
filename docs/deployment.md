# Deploying k8shark

See the [installation steps](../README.md#deploy-to-kubernetes) for the CLI and Helm.

## Dashboard access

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

## Optional TLS capture

Enable eBPF TLS capture (currently requires an x86-64 Linux node with BTF,
i.e. `/sys/kernel/btf/vmlinux`):

```bash
helm upgrade k8shark ./helm/k8shark -n k8shark --reuse-values --set worker.tls.enabled=true
```

CI runs Go race and fuzz tests, UI tests including Chromium, Helm checks, image scans,
and kind smoke tests on native x86-64 and ARM64 runners. The nightly kind workflow
tests live AF_PACKET capture on both architectures. Optional eBPF TLS capture is
currently tested only on x86-64 Linux; it is not supported on ARM64. The TLS smoke test sends synthetic HTTPS to an OpenSSL-backed
nginx pod and requires the hub to report the decrypted HTTP request paired with
its response.

## CLI

| Command | Description |
|---------|-------------|
| `k8shark tap` | Deploy to the cluster and open the dashboard (`--demo` for synthetic traffic, `--set` for extra Helm values). |
| `k8shark clean` | Uninstall the Helm release; keep the namespace unless `--delete-namespace` is explicitly passed. |
| `k8shark proxy` | Port-forward the dashboard of an existing install. |
| `k8shark console` | Stream component logs (`--component hub\|worker\|front`). |
| `k8shark hub` | Run the hub server (used by the hub container). `--port`, `--serve-ui <dir>` for local dev. |
| `k8shark worker` | Run the node worker (used by the worker DaemonSet). |
| `k8shark mcp` | Serve stdio MCP. Use `--hub-token` for an authenticated hub and `--print-config` for client configuration. See the [MCP setup guide](mcp.md). |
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

See the [chart values](../helm/k8shark/values.yaml) for worker and hub memory budgets.

With an API token configured, [`GET /api/coverage`](observation-coverage.md)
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
| `worker.privileged` | `false` | The default worker uses host networking with `NET_RAW` and `NET_ADMIN`. |
| `worker.valkeyPorts` / `worker.amqpPorts` | `[]` | Extra RESP/AMQP ports beyond the 6379/5672 defaults. |
| `worker.memcachedPorts` | `[]` | Extra Memcached text ports beyond the 11211 default (`--memcached-ports`). |
| `worker.budgets.pendingBytes` / `worker.budgets.queueBytes` | `0` (32 MiB each) | Byte caps on requests awaiting a reply and on entries queued for the hub. |
| `worker.capture.profile` | `full` | `full` or `metadata`, see [Capture profiles](#capture-profiles). |
| `worker.capture.*` | see values.yaml | Overrides of the profile (`captureBodies`, `rawBytes`, `headers`), body cap and header redaction (`redactHeaders`, default on). |
| `worker.tls.enabled` | `false` | Read application plaintext through OpenSSL/BoringSSL uprobes. Needs `hostPID` + `BPF`/`PERFMON`/`SYS_ADMIN`/`SYS_RESOURCE`/`SYS_PTRACE` and a node with BTF. |
| `capture.onDemand.enabled` | `true` | Keep workers stopped until a UI capture session starts; the hub stops them automatically at expiry. Set `false` for legacy always-on capture. |
| `capture.onDemand.defaultDuration` / `maxDuration` | `15m` / `1h` | Default and bounded maximum duration for an on-demand session. |

See [`helm/k8shark/values.yaml`](../helm/k8shark/values.yaml) for the complete list.

## On-demand capture and Argo CD

Set `capture.onDemand.enabled=true` to run workers only during an expiring
dashboard session. The hub persists session intent and expiry on the worker
DaemonSet, reconciles expiry after a hub restart, and needs its included
namespaced Role limited to `get`/`patch` on that one DaemonSet. If the hub is
unavailable at the deadline, cleanup happens when it returns.
For defense in depth, consider field-level admission that limits the hub's
DaemonSet patches to the capture annotations and reserved node selector.

See [Argo CD sync settings and migration](argo-cd.md). The dashboard offers **restart capture** while Kubernetes finishes stopping workers.

A running session stops by itself after `capture.onDemand.idleTimeout`
(default 10m) without any dashboard, API or MCP client, and while capture is
stopped the hub also pauses its cluster-wide pod/service re-list. The hub and
front stay up. Check worker status, capture drops and retained time coverage
before interpreting an empty query. The worker capture-live metric measures
AF_PACKET activity. Demo and TLS-only workers report zero on that metric.

## Cilium network policies (Hubble)

```bash
helm upgrade k8shark helm/k8shark -n k8shark --reuse-values \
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

## CrowdSec AppSec

The optional hub mirror sends selected reconstructed HTTP requests to CrowdSec
AppSec during capture and annotates entries with `appsec.action`. It never
blocks traffic. It requires verified HTTPS by default and sends no body and
only allowlisted headers unless configured otherwise. See the [AppSec setup guide](crowdsec-appsec.md) for Helm
settings and the notification-only profile needed to protect internal IPs.

## Namespace isolation

Enable `isolation.enabled` for the **Namespaces** dashboard, cross-namespace
counters and suspected ingress hairpin detection. See the [namespace isolation
guide](namespace-isolation.md) for audit-first rollout, alerting and
coverage limits.
