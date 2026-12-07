// DNS troubleshooting view: the DNS entries in the current scope (filter +
// time range), grouped into conservative, always-inferred retry sequences.
//
// Data comes from the existing authenticated /api/entries REST endpoint — no
// new storage, no backend changes. The hub returns full entries (request and
// response DNS details are present), so grouping runs client-side over the
// wire data via dnsGrouping.ts. Coverage stays honest: the page is bounded,
// failed polls surface through InvestigationStatus, a full page says so, and
// sequences are labelled inferred — resolver configuration (search domains,
// ndots) is never captured, and "no reply observed" is the worker's own
// conclusion, never rendered as a timeout.
import { useMemo, useState } from "react";
import { groupDns, replyLabel } from "../dnsGrouping";
import { entryIdsClause } from "../iflClause";
import { effectiveFilter, trafficParams, type HistoricalRange } from "../query";
import type { Entry } from "../types";
import { usePollingJson } from "../usePollingJson";
import { InvestigationStatus } from "./InvestigationStatus";
import { EmptyState } from "./ui/EmptyState";
import { LoadingState } from "./ui/LoadingState";
import { Notice } from "./ui/Notice";

// Bounded page of the most recent DNS entries in scope. The hub clamps limit
// to the retention capacity; a full page is reported as partial coverage.
const DNS_VIEW_LIMIT = 500;

const SEQUENCE_LABELS = {
  "search-suffix": "Search-suffix retries (inferred)",
  "udp-tcp-fallback": "UDP→TCP fallback (inferred)",
} as const;

function timeCell(ts: number) {
  const iso = new Date(ts).toISOString();
  return <time dateTime={iso}>{new Date(ts).toLocaleString()}</time>;
}

function latencyCell(o: { replyState: string; elapsedMs: number }) {
  // Only a paired entry has a measured request→response latency; a one-sided
  // observation was never timed, which is not the same as "0 ms".
  return o.replyState === "observed" ? `${o.elapsedMs} ms` : "—";
}

export function DnsView({ filter, range, onOpenEntry }: {
  filter: string;
  range: HistoricalRange | null;
  onOpenEntry: (clause: string, id?: string) => void;
}) {
  const [pod, setPod] = useState("");
  const dnsFilter = effectiveFilter(filter, [{ kind: "clause", value: "protocol == dns" }]);
  const { result, retry } = usePollingJson<Entry[]>(
    `/api/entries?${trafficParams(dnsFilter, range, { limit: String(DNS_VIEW_LIMIT) })}`,
    range ? 30_000 : undefined,
  );
  const data = result?.data;

  const all = useMemo(() => groupDns(data ?? []), [data]);
  const grouping = useMemo(() => (pod ? groupDns(data ?? [], pod) : all), [data, pod, all]);
  const { sequences, scoped: rows } = grouping;
  const capped = (data?.length ?? 0) >= DNS_VIEW_LIMIT;

  return (
    <section className="top-view" aria-label="DNS troubleshooting">
      <div className="top-controls">
        <label>
          Source pod{" "}
          <select value={pod} onChange={(event) => setPod(event.target.value)}>
            <option value="">All pods</option>
            {pod && !all.pods.includes(pod) && <option value={pod}>{pod} (not in sample)</option>}
            {all.pods.map((name) => <option key={name} value={name}>{name}</option>)}
          </select>
        </label>
        {data && (
          <span className="top-total" role="status">
            {pod ? `${rows.length} of ${all.observations.length} DNS entries from ${pod}` : `${rows.length} DNS entries`}
            {` · ${sequences.length} inferred sequence${sequences.length === 1 ? "" : "s"}`}
          </span>
        )}
        <InvestigationStatus error={result?.error} updatedAt={result?.updatedAt} retry={retry} />
      </div>
      <p className="top-samples">
        Sequences are inferred from observed queries within one source pod — resolver configuration
        (search domains, ndots) is not captured. “No reply observed” is the worker's conclusion, not a
        timeout; a reply the worker stopped tracking is reported separately.
      </p>
      {capped && (
        <Notice role="status">
          Results are capped at the most recent {DNS_VIEW_LIMIT} DNS entries in scope — narrow the
          filter or time range to see more.
        </Notice>
      )}
      {!result && <LoadingState label="Loading DNS observations…" />}
      {data && data.length === 0 && (
        <EmptyState title="No DNS observations" description="No DNS traffic matches this scope." />
      )}
      {data && data.length > 0 && pod && rows.length === 0 && (
        <EmptyState title="No observations for this pod" description={`No DNS entries from ${pod} in this sample.`} />
      )}
      {!!sequences.length && (
        <div className="dns-sequences" role="list" aria-label="Inferred DNS sequences">
          {sequences.map((s) => (
            <div className="dns-sequence" role="listitem" key={`${s.kind}-${s.observations[0]?.id}`}>
              <span className="investigation-badge">{SEQUENCE_LABELS[s.kind]}</span>
              <p className="top-samples">{s.summary}</p>
              <ol className="top-samples dns-seq-steps">
                {s.observations.map((o) => (
                  <li key={o.id}>
                    <span className="top-key">{o.qname}</span> · {o.qtype} · {o.transport || "transport not observed"} ·{" "}
                    {replyLabel(o)}{o.truncated ? " · truncated" : ""}
                  </li>
                ))}
              </ol>
            </div>
          ))}
        </div>
      )}
      {!!rows.length && (
        <table className="top-table">
          <thead>
            <tr>
              <th scope="col">Time</th>
              <th scope="col">Source pod</th>
              <th scope="col">Query name</th>
              <th scope="col">Type</th>
              <th scope="col">Transport</th>
              <th scope="col">Result</th>
              <th scope="col">Rcode</th>
              <th scope="col">Truncated</th>
              <th scope="col" className="num">Latency</th>
              <th scope="col">Coverage note</th>
              <th scope="col" />
            </tr>
          </thead>
          <tbody>
            {rows.map((o) => (
              <tr key={o.id}>
                <td>{timeCell(o.ts)}</td>
                <td>{o.pod}</td>
                <td className="top-key">{o.qname}</td>
                <td>{o.qtype || "—"}</td>
                <td>{o.transport || "—"}</td>
                <td className={o.outcome === "nxdomain" || o.outcome === "servfail" || o.outcome === "refused" ? "has-err" : undefined}>
                  {replyLabel(o)}
                </td>
                <td>{o.rcode || "—"}</td>
                <td>{o.truncated ? "yes" : "—"}</td>
                <td className="num">{latencyCell(o)}</td>
                <td>{o.pairingReason || "—"}</td>
                <td>
                  <button type="button" className="toggle" onClick={() => onOpenEntry(entryIdsClause([o.id]), o.id)}>
                    Open
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  );
}
