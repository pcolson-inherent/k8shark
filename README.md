# k8shark

**See which Kubernetes services talk to each other and inspect individual requests.**
k8shark captures traffic on Linux nodes, pairs requests with responses and shows
the pods, services and workloads involved. Run it in your own cluster without
changing application code or adding sidecars.

[Try the demo](#try-the-demo) · [Deploy to Kubernetes](#deploy-to-kubernetes) · [Filter reference](docs/ifl.md) · [Helm values](helm/k8shark/values.yaml) · [MCP guide](docs/mcp.md)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/traffic-dark.png">
  <img src="docs/screenshots/traffic-light.png" alt="Filtered API calls in the shop namespace. The selected GET /api/cart from frontend to catalog returned 502 Bad Gateway in 139 ms, with its JSON response visible.">
</picture>

*Two `GET /api/cart` calls from `frontend` to `catalog`, two different outcomes.
The first returned 204, the next 502. Pin both rows and choose **compare pinned**
to see what changed.*

## Try the demo

You need Go 1.27, a C compiler, Make and Node.js 26 with npm. Start the demo from the repository root.

```sh
make dev
```

Open [localhost:8898](http://localhost:8898). The hub serves the dashboard and a
demo worker streams synthetic traffic. The screenshots show an earlier
dashboard build using this demo feed.
You can run it on macOS or Linux without a cluster or packet capture privileges.
Press **Ctrl+C** to stop both processes.

### Find a slow or failing request

Press **/** to focus the filter bar, paste one expression, then press **Enter**.
The hub evaluates the same filter language (IFL) on live traffic and recent
entries in memory.

| What to look for | IFL expression |
| --- | --- |
| API calls taking at least 100 ms inside `shop` | `src.namespace == "shop" and dst.namespace == "shop" and request.path startswith "/api" and elapsedMs >= 100` |
| HTTP server errors | `protocol == http and response.status >= 500` |
| DNS replies reporting a nonexistent name | `dns.rcode == "NXDOMAIN"` |
| PostgreSQL deadlocks | `postgres.error == "40P01"` |
| Kafka calls for the orders topic | `kafka.topic == "orders"` |

Drag across the timeline to inspect a time range. Selecting a row pauses the
list while capture continues. Check **Body** for the payload, **Raw** for the
captured bytes, or **L4** for transport details. Press **Esc** to close the panel.
For HTTP entries with a trace or request ID, **Open whole trace** finds related calls.

### See which services are affected

Try this filter and open **Map** to see which services in `shop` call Redis,
PostgreSQL and Kafka.

```text
src.namespace == "shop" and protocol in ("redis", "postgres", "kafka")
```

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/map-dark.png">
  <img src="docs/screenshots/map-light.png" alt="Service map from five shop services to Kafka, PostgreSQL and Redis. The cart to PostgreSQL link shows 33 calls, 88 ms average latency and two errors.">
</picture>

Thicker arrows mean more calls. A red arrow means at least one error.
Hover over a link for counts and latency. Select a service to inspect its
inbound and outbound dependencies.

Switch to **Top** with the same filter and sort by **error %** or **p95 ms**.
Each workload counts calls it sent or received, so one call can appear in two rows.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/top-dark.png">
  <img src="docs/screenshots/top-light.png" alt="Top view sorted by error rate, with calls, error percentage, median latency and p95 latency for eight workloads.">
</picture>

Open **Failures** to group recurring errors, or **Window diff** to compare
traffic before and after a change. For an HTTP 5xx, use
[Explain this error](docs/error-explanation.md) to review the available evidence.
Check [Capture coverage](docs/observation-coverage.md) for missing workers,
packet loss and pauses before drawing conclusions from an empty result.

## Deploy to Kubernetes

### Use the CLI

Install Helm and kubectl, then check your current context. `tap` installs the
embedded chart and applies the **privileged Pod Security Admission profile** to
the dedicated `k8shark` namespace, even if it already exists.

```sh
make build
kubectl config current-context
./bin/k8shark tap
```

The dashboard opens at [localhost:8899](http://localhost:8899). **Capture starts
off.** Choose a duration and click **start capture** to schedule the workers.
The default session lasts 15 minutes, with a maximum of one hour. Stop early
with **stop capture**. Use `tap --demo` for synthetic traffic in the cluster.

By default, `tap` generates separate read, worker and admin tokens. The
dashboard proxy supplies credentials automatically. Anyone who can reach the
front can read traffic and control capture. Restrict port-forward permissions
and require authentication at any ingress. See the [access and upgrade
guide](docs/deployment.md#dashboard-access) before exposing either Service.

| Task | Command |
| --- | --- |
| Stop the local port-forward and leave the release running | **Ctrl+C** |
| Reopen an existing dashboard | `./bin/k8shark proxy` |
| Follow worker logs during a session | `./bin/k8shark console --component worker` |
| Uninstall the release and keep its namespace | `./bin/k8shark clean` |

> [!WARNING]
> `clean --delete-namespace` deletes **everything** left in the namespace after
> a successful Helm uninstall, including unrelated Secrets, PVCs and custom
> resources. Only use it when the whole namespace can be removed.

### Use Helm or plain manifests

For direct Helm installs, prepare a dedicated namespace that admits host networking
and the worker capabilities. Supply a private values file with three distinct,
random credentials (`hub.apiToken`, `hub.workerToken` and `hub.adminToken`) and
a pinned `image.tag`. Use the [release version](docs/releases.md) without
the leading `v`. The chart defaults to an open API and the `latest` tag.

```sh
helm upgrade --install k8shark ./helm/k8shark \
  --namespace k8shark --values /path/to/private-values.yaml --wait
kubectl -n k8shark port-forward svc/k8shark-front 8899:80
```

Use [plain manifests](deploy/) for Kustomize. With Argo CD, configure
[on-demand capture](docs/argo-cd.md) so syncs preserve the current session.
Never set the reserved `k8shark.io/capture-disabled` selector on a node.
Idle sessions stop after 10 minutes by default.

### Choose what to capture

The `full` profile includes bodies and raw samples where available. To retain
less data, set `worker.capture.profile=metadata`. SQL, paths, query strings
and command arguments can still contain secrets. Treat captures and exports
as sensitive in either profile.

| Goal | Guide |
| --- | --- |
| Limit workers to traffic involving selected pods | [Targeted capture](docs/targeted-capture.md) |
| Tune payloads, retention, access and network policies | [Deployment settings](docs/deployment.md) |
| Investigate Cilium policy verdicts and drops | [Hubble](docs/deployment.md#cilium-network-policies-hubble) |
| Find unexpected cross-namespace traffic | [Namespace isolation](docs/namespace-isolation.md) |
| Annotate HTTP entries with detection verdicts | [CrowdSec AppSec](docs/crowdsec-appsec.md) |

## How it works

1. **Worker** · A DaemonSet uses Linux `AF_PACKET` and reassembles TCP streams.
   Live capture has no kernel port allowlist. Workers use host networking, `NET_RAW` and `NET_ADMIN`
   by default, with `privileged: false`. Optional eBPF probes feed the same decoders.
   Synthetic traffic requires `--demo`.
2. **Hub** · One replica receives entries over WebSocket, resolves IPs to pods,
   Services and workloads, and evaluates filters. It evicts old entries when it
   reaches 10,000 entries or 64 MiB of serialized history by default. Tune
   `hub.bufferSize` and `hub.bufferBytes` alongside the pod memory limit.
3. **Dashboard** · React displays the live feed. In Kubernetes, nginx serves the
   UI and proxies dashboard requests to the hub. The CLI, worker, hub and MCP server
   share one Go binary.

| Traffic | What you can inspect |
| --- | --- |
| HTTP/1.x and WebSocket | Methods, paths, headers, status, time to first byte, bodies and upgraded frames |
| HTTP/2 and gRPC | Per-stream metadata, method, path, HTTP status and terminal gRPC status when observed |
| DNS over UDP and TCP | Questions, answers, response codes and flags |
| Redis and Valkey | RESP2/RESP3 commands, pipelines, databases and pub/sub |
| Memcached | Text commands, outcomes, key counts and sizes |
| PostgreSQL, MySQL/MariaDB and MongoDB | Queries, commands, collections and errors |
| Kafka and AMQP 0-9-1 | Kafka APIs and topics, AMQP methods, exchanges and routing keys |
| TCP, UDP and ICMP | Flow metadata, packet counts, retransmissions and TLS SNI when available |

Optional eBPF uprobes can read OpenSSL/BoringSSL plaintext on x86-64 Linux
with BTF and additional privileges. Go TLS and Java JSSE are unsupported.
See [capture limits](docs/capture.md) and [TLS resource budgets](docs/tls-resource-budgets.md).

Counts reflect what the workers observed. A single call can appear twice when
the worker sees both the Service IP and the backing pod IP across address translation.

Live capture requires Linux and cgo. To inspect an existing file on macOS or
Linux, run `make ui build`, start `./bin/k8shark hub --serve-ui ui/dist` and run
`./bin/k8shark worker --pcap-file capture.pcap` in another terminal.

## API, exports and MCP

With the local demo running, query the hub from another terminal.

```sh
curl -fsSG http://localhost:8898/api/summary \
  --data-urlencode 'filter=protocol == http and response.status >= 500' \
  --data-urlencode 'groupBy=dst.name'
```

- **API** · Use `/api/entries` for individual calls, `/api/fields` for the live
  [IFL catalog](docs/ifl.md), and `/api/graph` for service dependencies.
  The hub also exposes `/healthz` and Prometheus metrics at `/metrics`.
- **Exports** · Save JSON, CSV or PCAP from the dashboard. PCAP files reconstruct
  packets from retained data and can contain truncated payloads. The hub also
  supports rotating JSONL files and batched webhooks.
- **MCP** · Run `./bin/k8shark mcp --print-config` for a client configuration.
  The [MCP guide](docs/mcp.md) covers hub access, traffic comparisons, error
  clusters and optional PCAP export. Keep the output private if it contains a token.

## Development

```sh
make build          # Native CLI in bin/k8shark
make ui             # Production dashboard in ui/dist
make test           # Go tests with the race detector
make test-ui        # Front-end tests
make lint           # Go and TypeScript lint checks
make helm-lint      # Validate the chart
make docker-build   # Build both images locally
```

## Scope vs. Kubeshark

k8shark is an independent implementation inspired by Kubeshark's worker, hub
and dashboard workflow. It focuses on short investigations with a bounded
in-memory history and the protocols listed above.

[Contributing](CONTRIBUTING.md) · [Apache 2.0 license](LICENSE)
