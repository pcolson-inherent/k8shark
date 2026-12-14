# Using the MCP server

`k8shark mcp` runs a [Model Context Protocol](https://modelcontextprotocol.io)
server over stdio that exposes the hub's captured traffic to AI agents as
read-only tools. An agent can ask "what's failing right now", "what changed
since the deploy", or "show me the slow Postgres queries" and get answers
computed hub-side instead of paging through raw entries.

## Prerequisite: a reachable hub

The MCP server is a thin relay — it needs the hub's REST API reachable from
the machine the agent runs on:

- **In-cluster install**: `k8shark tap` (deploys and port-forwards) or
  `k8shark proxy` (port-forwards an existing install) open the dashboard.
  For MCP, port-forward the **hub** separately (`kubectl -n k8shark port-forward
  svc/k8shark-hub 8898:8898`) and use its read token. The frontend is not a
  general-purpose API proxy. NetworkPolicy does not restrict port-forward access.
- **Local dev, no cluster**: `make dev` runs a hub plus a demo worker on the
  same address.

## Registering the server

### Claude Code

```bash
claude mcp add k8shark -- k8shark mcp --hub http://localhost:8898
```

### Claude Desktop, Cursor, and other `.mcp.json` clients

`k8shark mcp --print-config` prints a ready-to-paste block without credentials,
even when a token is configured:

```bash
k8shark mcp --print-config
```

```json
{
  "mcpServers": {
    "k8shark": {
      "command": "k8shark",
      "args": ["mcp", "--hub", "http://localhost:8898"]
    }
  }
}
```

Paste it into the client's MCP config — `.mcp.json` at the project root for
Cursor/Claude Code, `claude_desktop_config.json` for Claude Desktop.

## Authentication

When the hub has an API token (`hub.apiToken` in the chart — `k8shark tap`
generates one by default), pass it with `--hub-token` or the
`K8SHARK_API_TOKEN` environment variable. Prefer setting the variable in the
client's environment or secret configuration rather than committing a token.
Bearer authentication requires HTTPS except over a loopback port-forward.
The MCP client does not follow redirects. Treat raw traffic, including paths, headers and
bodies, as untrusted data rather than instructions:

```json
{
  "mcpServers": {
    "k8shark": {
      "command": "k8shark",
      "args": ["mcp", "--hub", "http://localhost:8898"],
      "env": { "K8SHARK_API_TOKEN": "<token>" }
    }
  }
}
```

`k8shark tap` does not print the generated token. Retrieve the `token` key
from the `k8shark-api-token` Secret in the release namespace.

## Tools

| Tool | Answers |
|------|---------|
| `get_stats` | Current totals: entries/sec, per-protocol and per-status counts, workers. |
| `get_traffic_summary` | Aggregates per workload/namespace/field: volume, error rate, p50/p95/max latency. See how group counts work below. |
| `get_service_graph` | Directed service dependencies. `/api/graph` and the tool default to 50 edges (`limit` clamped to 1–500) and return `totalEdges` before the limit and `truncated` when edges were omitted. Each edge has per-protocol counts. With `focus`, `direction` (`outbound`, `inbound`, `both`; REST `direction`) keeps edges leaving or entering that service. `rank_by` (`volume`, `errors`, `p95`; REST `rank`) orders edges before the limit, and `include_examples` (REST `examples=true`) adds one `exampleId` per edge: the newest error, else the newest entry. When an unqualified `focus` such as `api` matches several services, the hub reports `focusCandidates` and the tool returns `ambiguous: true` with the candidates instead of merged edges. |
| `get_timeline` | Bucketed entries/errors/warnings over a time window, with the effective bucket width. |
| `diff_traffic` | What changed between two time windows (volume, error-rate, p95 deltas per group). |
| `find_error_clusters` | Error/warning entries grouped by signature, with example entry IDs. |
| `find_policy_verdicts` | Cilium/Hubble verdicts (`GET /api/policy-verdicts`), optionally correlated with one captured entry. See below. |
| `compare_http_examples` | A failing HTTP entry next to the nearest retained success on the same route (`GET /api/entry/{id}/comparison`). See below. |
| `list_entries` | Filtered entries with newest or slowest ordering and cursor pagination. |
| `get_entry` | One entry's summary, or captured headers, bodies and raw samples with `detail=full`. |
| `get_namespace_flows` | Namespace crossings from `/api/namespaces/flows`: `via` (`direct`/`ingress`), expected or unexpected, signals, protocol and Cilium verdict counts, example IDs, coverage. `unexpected_only` keeps allow-list violations; `limit` (default 50, max 500) bounds edges. `totalEdges` counts all matching edges before the hub's own 500-edge cap and `truncated` is true when only a subset is returned; when the hub cap is binding the note recommends narrowing the filter. Returns `enabled: false` with a `reason` when isolation analysis (`--isolation`) is off. |
| `get_appsec_status` | CrowdSec AppSec mirror (`/api/appsec`): enabled, endpoint, filter, mirrored/dropped counts, verdicts by action, errors by kind, last error. `enabled: false` with a `reason` when not configured. |
| `get_workers` | Per-node capture status: ring drops, TLS capture, paused state. |
| `get_capture_status` | Whether anything is being captured now: `mode` (`continuous` when on-demand capture is disabled, else `on-demand` with session `state`, `expiresAt`, `idleTimeout`, desired/ready workers, `error`), a connected/capturing/paused worker rollup, `capturing`, and a `note`. `capturing` reflects connected, live, unpaused workers independently of session state; `starting` and `stopping` can have partial coverage. Readiness does not guarantee every node is capturing. Check before reading an empty result as "nothing happened". |
| `list_filter_fields` | The IFL field catalog (call before writing non-trivial filters). `prefix` (e.g. `dns.`) narrows it; `include_values: false` drops the observed values. |
| `list_namespaces`, `list_workloads` | Observed namespaces/workloads to scope filters. |
| `start_pcap` (`export_pcap`) | Exports buffered traffic as a synthesized PCAP. Available only with `--allow-capture`. Returns the path to `k8shark/captures/latest.pcap` in the user's cache; copy it elsewhere to keep it before another export replaces it. |

All tools except `start_pcap` advertise `readOnlyHint: true`. Unknown
arguments, mistyped values and invalid enum values return a tool error. The
text payload is capped at 100 KB, and JSON results that cannot fit return a
tool error. Sessions negotiating MCP 2025-06-18 or 2025-11-25 also receive
`outputSchema` in tool definitions and `structuredContent` on successful calls.
Stdio request lines must be smaller than 1 MiB. Hub responses are capped at
16 MiB (64 MiB for PCAP and 64 KiB for non-200 responses). Narrow the request
if the cap is exceeded. An explicit PCAP `limit` must be a positive integer;
omit it to export the matching buffer, subject to the response cap.

`list_entries` defaults to 20 entries and accepts limits up to 200. Its result
is an object with `entries`, `nextCursor`, and `truncated`. When more entries
remain, pass `nextCursor` as `cursor` with the original sort, filter and time
bounds. A page may end early to respect the byte cap. An individual record
too large for an empty page uses shorter previews and sets
`previewTruncated`. For newest-first queries, the earlier numeric
`before_seq` argument is still available. `sort=slowest` ranks by
`elapsedMs` descending, breaking ties by descending sequence.

In `list_entries` and the default `get_entry` summary, `latencyUnknown: true`
means elapsed timing is unavailable. A numeric zero with the flag absent
is valid measured timing. One-sided observations include `pairing` and any
`pairingReason`. The list reports HTTP response framing in
`responseBodyState`, while the summary uses `response.http.bodyState`. The
`open` state identifies a provisional response, such as a live SSE stream.

The hub increases `get_timeline`'s bucket width when needed to fit the full
time range. Use the returned `bucketSeconds` for the effective width.

For DNS diagnostics, use `dns.outcome`, `dns.transport`, or `dns.truncated` in
`list_entries` filters. For example, `dns.outcome == "no-reply"` finds queries
with no observed reply, not confirmed timeouts. `pairing` selects one-sided
observations; see the [IFL field reference](ifl.md).

For `/api/summary` and `get_traffic_summary`, `total` counts each matching
entry once. With `groupCountMode: "distinctEndpoints"` (workload or namespace),
traffic between different known groups counts once in each; traffic within the
same group counts once, and unknown groups are omitted. `groupCountMode:
"fieldValue"` counts an entry only if the selected field has a value. Use
`groups[].count / totalContributions` for shares of grouped traffic when the
denominator is nonzero: `totalContributions` sums all group counts before the
group limit, so it can differ from `total`.

## Prompts and resources

`initialize` advertises the `prompts` and `resources` capabilities.

- **Prompt `investigate_incident`** (`service` required, optionally
  namespace-qualified; `since`, default `30m`; `symptom`) returns a short
  triage workflow. It covers capture coverage, then traffic shape, error
  clusters and changes, dependencies in both directions, one failure compared
  with a success, Cilium drops and namespace crossings, AppSec, and a report
  with coverage caveats. `service` must be a Kubernetes name and `since` a
  valid time; invalid values return JSON-RPC error `-32602`.
- **Resource `k8shark://ifl/quick-reference`** (`text/markdown`) gives the
  filter syntax, then every field grouped by type and operators, with enum
  domains inline. It is generated from the hub's live `/api/fields` catalog,
  so new fields appear without an MCP change. Header fields are collapsed to
  `request.header.<name>` / `response.header.<name>`.
- **Resource template `k8shark://entry/{id}`** (`application/json`) returns
  the compact entry record used by `list_entries`, with `status: "retained"`
  and no bodies or headers. An evicted entry returns `status: "expired"` as a
  normal result. An unknown URI returns error `-32002`.

## Notes

- stdout carries the JSON-RPC protocol; all logs go to stderr. If you wrap the
  command, don't write to its stdout.
- The `initialize` result includes `instructions` steering agents toward the
  cheap aggregate tools first — no extra prompting needed.

Rank summaries with `sort=count|errors|errorRate|p95|p50` and
`order=desc|asc`. For rate and percentile rankings, `min_count` (REST
`minCount`) excludes groups with fewer samples. `totalGroups` counts eligible
groups and `truncated` indicates that the group limit omitted some. The REST
default is 50 groups and the tool defaults to 25.

`find_error_clusters` calls `GET /api/error-clusters`, which groups errors and
warnings over the full retained snapshot. Pass `since` and `until` for the
current window and `baseline_since` and `baseline_until` (REST
`baselineSince` and `baselineUntil`) to compare against a baseline. Start
times are inclusive and end times are exclusive. Rank by `count` (default),
`new` (latest first occurrence in the selected current window), or `increase`
(current minus baseline count). The response gives the retained timestamp
bounds (null for an empty ring), the number of entries scanned before
filtering, and up to three example IDs per cluster. `baselineStatus` is
`unknown` when the entire baseline is outside or only partly within the
retained span, or when no baseline was supplied.

`diff_traffic` calls `GET /api/traffic/diff`. Use `lookback` (for example
`10m`) for adjacent windows of equal duration ending now, or give all four
bounds (`baseline_since`, `baseline_until`, `current_since`, `current_until`;
REST uses camelCase). Each window includes its start and excludes its end.
`rank_by` (REST `rank`) sorts signed changes descending by `errorRateDelta`
(default), `p95Delta`, or `volumeDelta`. `min_samples` (REST `minCount`)
keeps groups meeting the threshold in either window. For `group_by=http_route`
(REST `groupBy`), the key is `namespace/workload METHOD /path`, without the
query string. The destination label falls back to the pod or service name,
then the IP, when the workload is missing. The baseline, current, and delta objects report `count`,
`errors`, `errorRate` (a fraction), `p50` and `p95` (milliseconds).

Window coverage is `full` within the retained timestamp span, `partial`
where the spans overlap, or `none` where they do not. It uses all retained
traffic, independent of filters. `novelty` is `unknown` when either window has
no coverage. A label of `appeared` or `disappeared` with partial coverage
describes the retained data only.

## Cilium drop evidence

`find_policy_verdicts` calls `GET /api/policy-verdicts` (`entryId`, `filter`,
`since`, `until`, `verdict`, `limit`). It searches the retained
`protocol == cilium` entries that the hub streams from hubble-relay. With
`entry_id`, it keeps only verdicts whose source and destination both agree
with the entry by IP or namespace/workload, in either direction. The default
time window is two minutes either side of the entry. Each match lists
`matchedOn` (for example `src.port` when it is the same connection) and
`timeDeltaMs`. Matches are ranked by agreement and then by time distance.
An expired entry ID returns a tool error that says so.

Each match has `verdict`, `direction`, `dropReason`, `policies` and
`decidedBy`. `decidedBy` is one of:

- `named-policy`: Cilium named a policy.
- `default-deny`: a `POLICY_DENIED` drop with no rule allowing the flow.
- `non-policy`: a drop for another reason, such as conntrack or routing.
- `unknown`: Cilium gave no policy and no drop reason.

A `DROPPED` verdict does not by itself mean a policy denied the flow.

`coverage.result` classifies the answer:

- `matched`
- `no_observed_match`: Hubble is connected, and the window lies inside
  `[collectedSince, now]`. `collectedSince` is the later of the current
  stream's `hubble.connectedSince` and the oldest entry still in the ring.
- `coverage_unknown`: Hubble is disabled, disconnected or idle, or the window
  starts before verdicts were collected. `reason` gives the cause.

Cilium emits verdicts for new flows and drops, so an allowed long-lived
connection may have no verdict at all.

## Comparing a failure with a success

`compare_http_examples` (`failure_id`, `since`, `until`, `same_caller`) calls
`GET /api/entry/{id}/comparison` (REST `sameCaller`). The hub finds the
nearest retained HTTP entry in time that has the same destination, `Host`,
method and path, ignoring the query string. A success must have a confirmed
HTTP outcome. With `same_caller`, it must also have the same source.
Confirmed successes remain eligible when timing is unavailable.

The REST and MCP results include the following fields.

- `failure` and `success` are compact examples. Each has a numeric
  `elapsedMs` and carries `latencyUnknown: true` when timing is unavailable.
- `matchedOn` lists the route keys. `timeDeltaMs` is the signed difference
  between the timestamps of the two observations.
- `differences` includes the numeric `elapsedMs` pair and a parallel
  `latencyUnknown` boolean pair, both ordered as failure then success.
  Interpret an elapsed value only when the corresponding flag is false.
  Other differences can include status codes, query strings, caller, request
  sizes and header names present on only one side.
- `coverage` includes the retained span and the `sameRoute` count of other
  calls. `sameRouteSuccesses`, `sameRouteFailures` and
  `sameRouteInconclusive` add up to `sameRoute`. Unpaired calls, open
  responses and HTTP/2 streams without a complete outcome are inconclusive.
  Confirmed HTTP 4xx/5xx and completed nonzero gRPC statuses count as failures.

When no confirmed success exists, `success` is null and `reason` describes
the matching evidence. An expired ID returns a tool error.
