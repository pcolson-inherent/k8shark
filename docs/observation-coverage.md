# Observation coverage history

`GET /api/coverage` reads one hub's recent observation telemetry. Configure
`--api-token` (`hub.apiToken` in Helm); the endpoint returns `503` without it.
Send the hub read or admin credential in `Authorization: Bearer …`. These
requests do not count as viewer activity for capture idle-stop or Hubble gating.

| Parameter | Meaning |
|---|---|
| `since`, `until` | Half-open range `[since, until)` in hub observation time. Uses the same RFC3339, Unix-second or relative-duration syntax as entry queries. `until` defaults to now and `since` to five minutes before `until`. The range must increase, cannot be in the future, and is limited to 30 minutes. |
| `node` | Exact worker node name. Returns just that node's worker series, even if its history is unavailable. Does not select Hubble evidence. |
| `source` | `worker` or `hubble`; omit to include both. Cannot combine `source=hubble` and `node`. |
| `limit` | Newest retained samples to return per series, from 1 to 60 (default 60). Samples are returned oldest first. |

For example, `GET /api/coverage?node=node-a&since=10m` returns a `window` and
one worker series. Within each series, `samples` contains observed points only:
`at` is when the hub received or sampled the evidence, `basis` identifies the
signal (`worker_connection`, `worker_heartbeat`, or `hubble_status`), and
`state` describes that point. There are no implied intervals or coverage
percentages.

- **Worker** (`source: worker`, with `node`): hello starts at `no_telemetry`,
  including on reconnect. A heartbeat reports `afPacket` and `ebpfTls`
  independently as `reported_active` or `not_reported_active`; a negative flag
  does not explain why a source was not active. The overall point is
  `reported_active`, `degraded`, `not_reported_active`, or `paused`. A pause is
  a worker report, not a command acknowledgement inferred by the hub. On a
  paused point, a source can still report attached; that is not capture coverage.
  `disconnected` is an observed worker connection close, not evidence that the
  node itself went offline. Demo and replay have no positive mode attestation
  in worker heartbeats.
- **Relay** (`source: hubble`, no `node`): one hub-wide series, sampled every
  ten seconds. `reported_active` confirms the relay stream, not the status of
  each node or the presence or absence of Cilium verdicts. `paused` is the
  viewer gate, `disconnected` is a sampled lack of connection, `disabled` means
  no relay was configured, and `unavailable` can mean client setup failed.
  Short transitions between polls can be missed.
- **Changes in counters**: `deltaSince` brackets a comparison to a preceding
  compatible active report no more than 30 seconds earlier. The two endpoints
  do not prove continuous observation. No delta is computed at first report,
  after a lifecycle/mode change or gap, or across a detected reset
  (`counterReset: true` when a comparison detects a decrease). If any compared
  counters increased, the point is `degraded` and `loss` carries only positive
  deltas. A bracket can start before the requested window. `ringDrops`,
  `tcpLossEvents` and `flowsEvicted` are packet/stream/L4 worker signals;
  `tlsLagDrops` and `tlsBudgetDrops` are TLS signals. `sinkDropped`,
  `pendingBudgetDrops` and `queueBudgetDrops` are worker-wide, not attributable
  to one source. Queue-budget drops are a subset of sink drops. The Hubble
  `relayRejected` signal counts rejected records, not policy drop verdicts.
  These counters have different units and must not be added together.

`latest` refers only to the last retained point strictly before `until`. Its
`observedAt` can precede `since`. The reported state is not a claim about the
entire window or the moment the window ends; `stale` is derived when the latest
heartbeat or relay sample is over 30 seconds old relative to `until`. If no
such point was retained, `latest.state` is `unavailable` with no timestamp.
Time before `oldestRetained` is not covered by retained evidence. Missing
samples, flat counters, and inactive states do not establish that there was no
traffic or identify a network cause.

History is in memory only, resets with the hub, and retains no entries,
payloads, or packet bytes. `retentionCutoff` is the oldest possible retained
time (30 minutes before the request). There are at most 180 samples per series
and 128 worker series plus one relay series. Sample overflow discards the
oldest point; worker-series overflow discards the least recently observed
node. `workerSeriesCapped` flags an overflow eviction in the retention
horizon, not necessarily in the selected window. Responses return at most 16
series (relay first, then workers by name). `moreSeries` and `moreSamples`
indicate response truncation, not storage loss. Query one node or a narrower
window to avoid truncation.

The dashboard uses `hubStartedAt` from the existing stats feed to tell a hub
restart from a WebSocket reconnect. A fixed range that reaches before the
current hub started shows an observation-history warning, even after reloading
the page. This is a hub lifetime boundary, not the exact interval of missing
traffic or proof of coverage since startup. The dashboard does not need
access to `/api/coverage` to show the warning.

Expand **Capture coverage** below the traffic timeline for cluster-wide
samples. In Live mode the histogram shows the latest 15 minutes. A fixed
incident range sets both the histogram bounds and the coverage request. The
dashboard passes `endExclusive=true` to `/api/timeline` so records at the
ending timestamp are excluded, matching the traffic list.
Coverage requests support windows up to 30 minutes, ending at or before hub
time. Only telemetry from the last 30 minutes is retained. Markers show when
the hub observed loss, a disconnect, a pause, or an inactive worker.
The worker list shows the latest reported state relative to the window end,
including stale or unavailable evidence. The traffic filter does not narrow
the coverage data. Top and Diff offer expandable capture coverage alongside
their results. Samples do not establish continuous capture.

`entryBuffer` gives separately timestamped **current** ring occupancy (entry
count, capacity, serialized bytes and byte budget), even for historical
queries. It is not a count of evictions and says nothing about which node or
query has retained traffic.
