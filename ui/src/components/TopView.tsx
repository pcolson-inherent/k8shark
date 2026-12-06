import { CaptureCoverageSummary } from "./CaptureCoverageSummary";
import { useEffect, useMemo, useState } from "react";
import type { HistoricalRange } from "../query";
import type { GroupSummary } from "../types";
import { useSummary, type SummaryGroupBy, type SummaryOrder, type SummarySort } from "../useSummary";
import { groupClause } from "../iflClause";

const GROUPS: { key: SummaryGroupBy; label: string }[] = [
  { key: "workload", label: "Workload" },
  { key: "namespace", label: "Namespace" },
  { key: "dst.workload", label: "Incoming workload" },
  { key: "src.workload", label: "Outgoing workload" },
];

const COLUMNS: { key: SummarySort; label: string; value: (g: GroupSummary) => number }[] = [
  { key: "count", label: "Calls", value: (g) => g.count },
  { key: "errors", label: "Errors", value: (g) => g.errors },
  { key: "errorRate", label: "Error %", value: (g) => (g.count ? g.errors / g.count : 0) },
  { key: "p50", label: "p50 ms", value: (g) => g.p50Ms },
  { key: "p95", label: "p95 ms", value: (g) => g.p95Ms },
];

const EMPTY_GROUPS: GroupSummary[] = [];

export function TopView({
  filter,
  range = null,
  onApply,
  onSlowestRequests,
}: {
  filter: string;
  range?: HistoricalRange | null;
  onApply: (clause: string) => void;
  onSlowestRequests?: () => void;
}) {
  const [groupBy, setGroupBy] = useState<SummaryGroupBy>("workload");
  const [sort, setSort] = useState<SummarySort>("count");
  const [order, setOrder] = useState<SummaryOrder>("desc");
  const [sampleInput, setSampleInput] = useState("");
  const defaultMin = sort === "count" || sort === "errors" ? 1 : 5;
  const minCount = Math.max(1, Math.trunc(Number(sampleInput || defaultMin)));
  const { result, retry } = useSummary(filter, groupBy, range, sort, order, minCount);
  const summary = result?.data;
  const updatedAt = result?.updatedAt;
  const [now, setNow] = useState(Date.now);
  useEffect(() => {
    if (updatedAt == null) return;
    const id = setInterval(() => setNow(Date.now()), 1_000);
    return () => clearInterval(id);
  }, [updatedAt]);
  const groups = summary?.groups ?? EMPTY_GROUPS;
  const rankedByHub = summary?.totalGroups !== undefined;

  const rows = useMemo(() => {
    if (rankedByHub) return groups;
    const col = COLUMNS.find((c) => c.key === sort)!;
    return groups.filter((group) => group.count >= minCount).sort((a, b) => {
      const diff = (col.value(a) - col.value(b)) * (order === "asc" ? 1 : -1);
      return diff || b.count - a.count || b.errors - a.errors || a.key.localeCompare(b.key);
    });
  }, [groups, rankedByHub, sort, order, minCount]);

  const toggleSort = (key: SummarySort) => {
    setOrder(sort === key && order === "desc" ? "asc" : "desc");
    setSort(key);
  };

  return (
    <div className="top-view">
      <CaptureCoverageSummary range={range} label={range ? "Capture coverage for this window" : "Capture coverage for the last 15 minutes"} />
      <div className="top-controls">
        <label>
          Group by{" "}
          <select value={groupBy} onChange={(event) => {
            const group = GROUPS.find(({ key }) => key === event.target.value);
            if (group) setGroupBy(group.key);
          }}>
            {GROUPS.map(({ key, label }) => <option key={key} value={key}>{label}</option>)}
          </select>
        </label>
        <label>
          Min samples{" "}
          <input type="number" min={1} step={1} value={sampleInput} placeholder={String(defaultMin)}
            onChange={(event) => setSampleInput(event.target.value)} />
        </label>
        {onSlowestRequests && <button type="button" className="toggle" onClick={onSlowestRequests}>Slowest requests</button>}
        <span className="top-total" aria-live="polite">
          {rows.length}{summary?.truncated ? ` of ${summary.totalGroups}` : ""} groups · {summary?.total ?? 0} entries
          {summary && !rankedByHub && groups.length > 0 ? ` · ranked among the busiest ${groups.length}` : ""}
        </span>
        {updatedAt != null && (
          <span className="top-total">
            Updated {Math.max(0, Math.floor((now - updatedAt) / 1_000))}s ago
            <span className="top-stale" role="status">{result?.error ? " · stale" : ""}</span>
          </span>
        )}
      </div>
      <table className="top-table">
        <thead>
          <tr>
            <th scope="col">{GROUPS.find(({ key }) => key === groupBy)?.label}</th>
            {COLUMNS.map((c) => (
              <th
                key={c.key}
                scope="col"
                className="num"
                aria-sort={sort === c.key ? (order === "desc" ? "descending" : "ascending") : undefined}
              >
                <button type="button" className="th-sort" onClick={() => toggleSort(c.key)}>
                  {c.label}
                  {sort === c.key ? (order === "desc" ? " ▾" : " ▴") : ""}
                </button>
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.length === 0 ? (
            <tr>
              <td colSpan={COLUMNS.length + 1} className="top-empty">
                {result?.error && !summary ? (
                  <div className="traffic-empty">
                    <span role="alert">Request failed.</span>
                    <button type="button" className="toggle" onClick={retry}>Retry</button>
                  </div>
                ) : summary ? "No groups meet the current filter and sample minimum." : "Loading groups…"}
              </td>
            </tr>
          ) : (
            rows.map((g) => {
              const errPct = g.count ? (g.errors / g.count) * 100 : 0;
              const samples = <small className="top-samples" title={`${g.count} samples`}>n={g.count}</small>;
              return (
                <tr key={g.key} className="top-row" onClick={() => onApply(groupClause(groupBy, g.key))}>
                  <td className="top-key"><button type="button" className="top-pivot">{g.key}</button></td>
                  <td className="num">{g.count}</td>
                  <td className="num">{g.errors}</td>
                  <td className={"num" + (errPct > 0 ? " has-err" : "")}>
                    {errPct.toFixed(errPct > 0 && errPct < 1 ? 1 : 0)}% {samples}
                  </td>
                  <td className="num">{g.p50Ms} {samples}</td>
                  <td className="num">{g.p95Ms} {samples}</td>
                </tr>
              );
            })
          )}
        </tbody>
      </table>
    </div>
  );
}
