# Explain this error

Open an observed HTTP 5xx entry in the dashboard and select **Explain this error**. The panel separates the recorded response, candidate correlations, and missing evidence.

The dashboard calls `GET /api/entry/{id}/explanation` through the same authenticated read path as entry details. The hub resolves the exact retained entry ID. It returns 404 for an unavailable entry and 400 for an entry without an observed HTTP 5xx. The response includes `id`, `statusCode`, `timestamp`, and an optional `backendReset` timestamp identifying when the evidence entry started. The endpoint reads retained data only.

The hub considers up to 32 downstream HTTP entries within ten seconds on either side of the selected entry's timestamp. A downstream entry must share the exact trace ID and originate from the selected destination IP. The entry must also come from a known capturing node with a full IP/port tuple. A server-side TCP reset is taken only from that downstream entry's own L4 snapshot (`l4.serverTcpFlags` containing `RST`). In live capture this is typically the downstream request emitted as `unpaired-request` after the backend reset the connection. The worker never emits a separate generic TCP entry for a connection that carried a dissected HTTP request, so the hub does not look for one. A reset is never inferred from timing alone. The panel presents at most one reset candidate. Trace reuse and incomplete capture can limit interpretation.

The L4 snapshot exists only while the worker still tracks the connection. Idle connection state is dropped about 20 seconds after its last packet, while an unanswered request is retired about 30 seconds after it was sent. When the backend resets the connection within roughly ten seconds of the request, the retired leg can therefore arrive without L4 data. A missing `backendReset` does not show that no reset occurred.

Historical capture coverage and backend readiness at request time are unknown. Missing correlations describe the retained evidence. If a future backend supplies `currentReadiness: { observedAt, readyBackends }`, the panel displays that snapshot with its own timestamp. The current hub omits this field.
