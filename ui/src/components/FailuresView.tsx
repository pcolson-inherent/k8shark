import { useState } from "react";
import { entryIdsClause } from "../iflClause";
import { DEFAULT_LIVE_MINUTES, precedingRange, trafficParams, trailingRange, type HistoricalRange } from "../query";
import type { ErrorCluster, ErrorClustersResponse } from "../types";
import { usePollingJson } from "../usePollingJson";
import { BaselineControl, type Baseline } from "./BaselineControl";
import { InvestigationStatus } from "./InvestigationStatus";
import { ExplainConnection } from "./ExplainConnection";
import { EmptyState } from "./ui/EmptyState";
import { LoadingState } from "./ui/LoadingState";

const RANKS = [
  { key: "count", label: "Count" },
  { key: "new", label: "Latest first seen" },
  { key: "increase", label: "Count increase" },
] as const;
type Rank = typeof RANKS[number]["key"];

const BASELINE_LABELS: Record<ErrorCluster["baselineStatus"], string> = {
  seen: "Seen in baseline",
  absent_in_retained_baseline: "Absent in retained baseline",
  unknown: "Unknown",
};

function clusterParams(filter: string, range: HistoricalRange | null, baseline: Baseline, rank: Rank) {
  const params = trafficParams(filter, range, { rank });
  if (baseline === null) return params;
  if (!range) params.set("since", `${DEFAULT_LIVE_MINUTES}m`);

  const bounds = baseline !== "previous" ? baseline : range
    ? precedingRange(range)
    : { since: `${2 * DEFAULT_LIVE_MINUTES}m`, until: `${DEFAULT_LIVE_MINUTES}m` };
  params.set("baselineSince", bounds.since);
  params.set("baselineUntil", bounds.until);
  return params;
}

function seenTime(iso: string) {
  return <time dateTime={iso}>{new Date(iso).toLocaleString()}</time>;
}

export function FailuresView({ filter, range, onExamples }: {
  filter: string;
  range: HistoricalRange | null;
  onExamples: (clause: string, id?: string) => void;
}) {
  const [baseline, setBaseline] = useState<Baseline>(null);
  const [rank, setRank] = useState<Rank>("count");
  const { result, retry } = usePollingJson<ErrorClustersResponse>(`/api/error-clusters?${clusterParams(filter, range, baseline, rank)}`);
  const data = result?.data;

  return (
    <section className="top-view" aria-label="Failures">
      <ExplainConnection range={range} />
      <div className="top-controls">
        <BaselineControl value={baseline} previous={() => precedingRange(range ?? trailingRange(DEFAULT_LIVE_MINUTES))}
          onChange={(next) => {
            setBaseline(next);
            if (next === null && rank === "increase") setRank("count");
          }} allowNone />
        <label>
          Rank by{" "}
          <select value={rank} onChange={(event) => setRank(event.target.value as Rank)}>
            {RANKS.map(({ key, label }) => <option key={key} value={key} disabled={key === "increase" && baseline === null}>{label}</option>)}
          </select>
        </label>
        {!range && baseline !== null && <span className="top-total">Current · Last {DEFAULT_LIVE_MINUTES} minutes</span>}
        <InvestigationStatus error={result?.error} updatedAt={result?.updatedAt} retry={retry} />
      </div>
      {data && (
        <div className="top-total" role="status">
          {data.clusters.length}{data.truncated ? ` of ${data.totalClusters}` : ""} clusters · {data.scannedEntries} entries scanned
          {data.coverage.oldestRetained && data.coverage.newestRetained
            ? <> · Retained span {seenTime(data.coverage.oldestRetained)} – {seenTime(data.coverage.newestRetained)}</>
            : " · No retained traffic"}
        </div>
      )}
      {!result && <LoadingState label="Loading failure clusters…" />}
      {data && data.clusters.length === 0 && (
        <EmptyState title="No observed failures" description="No failures match this scope." />
      )}
      {!!data?.clusters.length && (
        <table className="top-table">
          <thead>
            <tr>
              <th scope="col">Signature</th>
              <th scope="col">Protocol</th>
              <th scope="col">Destination</th>
              <th scope="col">Status / code</th>
              <th scope="col" className="num" aria-sort={rank === "count" ? "descending" : undefined}>
                <button type="button" className="th-sort" onClick={() => setRank("count")}>Count</button>
              </th>
              <th scope="col" className="num" aria-sort={rank === "increase" ? "descending" : undefined}>
                <button type="button" className="th-sort" disabled={baseline === null} onClick={() => setRank("increase")}>Count change</button>
              </th>
              <th scope="col" aria-sort={rank === "new" ? "descending" : undefined}>
                <button type="button" className="th-sort" onClick={() => setRank("new")}>First seen</button>
              </th>
              <th scope="col">Last seen</th>
              <th scope="col">Baseline status</th>
              <th scope="col">Examples</th>
            </tr>
          </thead>
          <tbody>
            {data.clusters.map((cluster) => {
              const clause = entryIdsClause(cluster.exampleIds);
              const change = cluster.count - cluster.baselineCount;
              return (
                <tr key={cluster.signature}>
                  <td className="top-key">{cluster.summary || "No response summary"}</td>
                  <td>{cluster.protocol}</td>
                  <td>{[cluster.dstNamespace, cluster.dstWorkload].filter(Boolean).join("/") || "—"}</td>
                  <td>{cluster.status}{cluster.statusCode !== 0 ? ` · ${cluster.statusCode}` : ""}</td>
                  <td className={cluster.status === "error" ? "num has-err" : "num"}>{cluster.count}</td>
                  <td className="num" title="Current count minus retained baseline count">
                    {baseline === null ? "—" : change > 0 ? `+${change}` : change}
                  </td>
                  <td>{seenTime(cluster.firstSeen)}</td>
                  <td>{seenTime(cluster.lastSeen)}</td>
                  <td>
                    <span className="investigation-badge">{BASELINE_LABELS[cluster.baselineStatus]}</span>
                    {baseline !== null && <small className="top-samples"> {cluster.baselineCount} retained</small>}
                  </td>
                  <td>
                    <div className="failure-examples">
                      <button type="button" className="toggle" onClick={() => onExamples(clause)}>View examples</button>
                      {cluster.exampleIds.map((id, index) => (
                        <button type="button" className="toggle" key={id} title={id}
                          onClick={() => onExamples(clause, id)}>Example {index + 1}</button>
                      ))}
                    </div>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      )}
    </section>
  );
}
