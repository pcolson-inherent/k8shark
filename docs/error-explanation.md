# Explain this error

Open an observed HTTP 5xx entry in the dashboard and select **Explain this error**. The panel separates the recorded response, candidate correlations, and missing evidence.

The dashboard calls `GET /api/entry/{id}/explanation` through the same authenticated read path as entry details. The hub resolves the exact retained entry ID. It returns 404 for an unavailable entry and 400 for an entry without an observed HTTP 5xx. The response includes `id`, `statusCode`, `timestamp`, and an optional `backendReset` timestamp identifying when the evidence entry started. The endpoint reads retained data only.

The hub considers up to 32 downstream HTTP entries within ten seconds on either side of the selected entry's timestamp. A downstream entry must share the exact trace ID and originate from the selected destination IP. A server-side TCP reset can appear in that entry's L4 flags or in a retained TCP entry with the same capturing node and directed IP/port tuple. For the TCP entry, the downstream request must fall within the connection lifetime and the connection end must fall within the evidence window. The panel presents at most one reset candidate. Trace reuse, tuple reuse, and incomplete capture can limit interpretation.

Historical capture coverage and backend readiness at request time are unknown. Missing correlations describe the retained evidence. If a future backend supplies `currentReadiness: { observedAt, readyBackends }`, the panel displays that snapshot with its own timestamp. The current hub omits this field.
