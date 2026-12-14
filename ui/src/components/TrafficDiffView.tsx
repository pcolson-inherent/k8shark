import { CaptureCoverageSummary } from "./CaptureCoverageSummary";
import { Fragment, useCallback, useState } from "react";
import { groupClause } from "../iflClause";
import { DEFAULT_LIVE_MINUTES, precedingRange, rangeLabel, trafficParams, trailingRange, type HistoricalRange } from "../query";
import type { TrafficDiffGroup, TrafficDiffResponse, TrafficDiffWindows } from "../types";
import { usePollingJson } from "../usePollingJson";
import { BaselineControl, type Baseline } from "./BaselineControl";
import { InvestigationStatus } from "./InvestigationStatus";
import { EmptyState } from "./ui/EmptyState";
import { LoadingState } from "./ui/LoadingState";

// Go's time.Duration stores signed 64-bit nanoseconds.
const MAX_LOOKBACK_MINUTES = Math.floor(2 ** 63 / 60_000_000_000);

const GROUPS = [
  { key: "workload", label: "Workload" },
  { key: "namespace", label: "Namespace" },
  { key: "http_route", label: "HTTP route" },
] as const;
type GroupBy = typeof GROUPS[number]["key"];

const METRICS = [
  { key: "count", label: "Volume", rank: "volumeDelta" },
  { key: "errorRate", label: "Error rate", rank: "errorRateDelta" },
  { key: "p95", label: "p95 latency", rank: "p95Delta" },
] as const;
type Metric = typeof METRICS[number];
type Rank = Metric["rank"];

function percent(value: number) {
  return Number((value * 100).toFixed(2)).toString();
}

function formatMetric(value: number, metric: Metric, delta = false) {
  const sign = delta && value > 0 ? "+" : "";
  if (metric.key === "errorRate") return `${sign}${percent(value)}${delta ? " pp" : "%"}`;
  return `${sign}${value}${metric.key === "p95" ? " ms" : ""}`;
}

function noveltyLabel(novelty: TrafficDiffGroup["novelty"], coverage: TrafficDiffResponse["coverage"]) {
  if (coverage.baseline === "none" || coverage.current === "none" || novelty === "unknown") return "Unknown";
  if (novelty === "both") return "Seen in both";
  const label = novelty === "appeared" ? "Appeared" : "Disappeared";
  return coverage.baseline === "partial" || coverage.current === "partial" ? `${label} in retained traffic` : label;
}

export function TrafficDiffView({ filter, range, onPivot }: {
  filter: string;
  range: HistoricalRange | null;
  onPivot: (clause: string, windows: TrafficDiffWindows) => void;
}) {
  const [baseline, setBaseline] = useState<Exclude<Baseline, null>>("previous");
  const [lookbackInput, setLookbackInput] = useState("");
  const [groupBy, setGroupBy] = useState<GroupBy>("workload");
  const [rank, setRank] = useState<Rank>("errorRateDelta");
  const [sampleInput, setSampleInput] = useState("");
  const lookback = Math.min(MAX_LOOKBACK_MINUTES, Math.max(1, Math.trunc(Number(lookbackInput || DEFAULT_LIVE_MINUTES))));
  const minCount = Math.min(Number.MAX_SAFE_INTEGER, Math.max(1, Math.trunc(Number(sampleInput || 1))));

  const request = useCallback(() => {
    const params = trafficParams(filter, null, { groupBy, rank, minCount: String(minCount) });
    if (!range && baseline === "previous") {
      params.set("lookback", `${lookback}m`);
    } else {
      const current = range ?? trailingRange(lookback);
      const previous = baseline === "previous" ? precedingRange(current) : baseline;
      params.set("baselineSince", previous.since);
      params.set("baselineUntil", previous.until);
      params.set("currentSince", current.since);
      params.set("currentUntil", current.until);
    }
    return `/api/traffic/diff?${params}`;
  }, [filter, range, groupBy, rank, minCount, lookback, baseline]);

  const { result, retry } = usePollingJson<TrafficDiffResponse>(request);
  const data = result?.data;

  return (
    <section className="top-view" aria-label="Compare traffic windows">
      <div className="top-controls">
        <BaselineControl value={baseline} previous={() => precedingRange(range ?? trailingRange(lookback))}
          onChange={(next) => { if (next !== null) setBaseline(next); }} />
        {!range && (
          <label>
            Live window (minutes){" "}
            <input type="number" min={1} max={MAX_LOOKBACK_MINUTES} step={1} value={lookbackInput} placeholder={String(DEFAULT_LIVE_MINUTES)}
              onChange={(event) => setLookbackInput(event.target.value)} />
          </label>
        )}
        <label>
          Group by{" "}
          <select value={groupBy} onChange={(event) => setGroupBy(event.target.value as GroupBy)}>
            {GROUPS.map(({ key, label }) => <option key={key} value={key}>{label}</option>)}
          </select>
        </label>
        <label>
          Rank by{" "}
          <select value={rank} onChange={(event) => setRank(event.target.value as Rank)}>
            {METRICS.map((metric) => <option key={metric.rank} value={metric.rank}>{metric.label} delta</option>)}
          </select>
        </label>
        <label>
          Min samples{" "}
          <input type="number" min={1} max={Number.MAX_SAFE_INTEGER} step={1} value={sampleInput} placeholder="1"
            onChange={(event) => setSampleInput(event.target.value)} />
        </label>
        <InvestigationStatus error={result?.error} updatedAt={result?.updatedAt} retry={retry} />
      </div>
      {data && (
        <div className="top-controls top-total" aria-label="Window coverage" role="group">
          <span>{data.groups.length}{data.truncated ? ` of ${data.totalGroups}` : ""} groups</span>
          <strong>Retained entry coverage</strong>
          <span>Baseline · {rangeLabel(data.windows.baseline)} · <span className="investigation-badge">{data.coverage.baseline} coverage</span></span>
          <span>Current · {rangeLabel(data.windows.current)} · <span className="investigation-badge">{data.coverage.current} coverage</span></span>
        </div>
      )}
      {data && (
        <>
          <CaptureCoverageSummary range={data.windows.baseline} label="Baseline capture coverage" />
          <CaptureCoverageSummary range={data.windows.current} label="Current capture coverage" />
        </>
      )}
      {!result && <LoadingState label="Loading traffic comparison…" />}
      {data && data.groups.length === 0 && (
        <EmptyState title="No comparable groups" description="No groups meet the current filter and sample minimum." />
      )}
      {!!data?.groups.length && (
        <table className="top-table traffic-diff-table">
          <colgroup />
          {METRICS.map(({ key }) => <colgroup key={key} span={3} />)}
          <colgroup />
          <thead>
            <tr>
              <th scope="col" rowSpan={2}>{GROUPS.find(({ key }) => key === groupBy)?.label}</th>
              {METRICS.map(({ key, label }) => <th key={key} scope="colgroup" colSpan={3}>{label}</th>)}
              <th scope="col" rowSpan={2}>Novelty</th>
            </tr>
            <tr>
              {METRICS.map((metric) => (
                <Fragment key={metric.key}>
                  <th scope="col" className="num">Baseline</th>
                  <th scope="col" className="num">Current</th>
                  <th scope="col" className="num" aria-sort={rank === metric.rank ? "descending" : undefined}>
                    <button type="button" className="th-sort" onClick={() => setRank(metric.rank)}
                      aria-label={`${metric.label} delta`}>
                      Δ{rank === metric.rank ? " ▾" : ""}
                    </button>
                  </th>
                </Fragment>
              ))}
            </tr>
          </thead>
          <tbody>
            {data.groups.map((group) => (
              <tr className="top-row" key={group.key}
                onClick={() => onPivot(groupClause(groupBy, group.key), data.windows)}>
                <th scope="row" className="top-key"><button type="button" className="top-pivot">{group.key}</button></th>
                {METRICS.map((metric) => (
                  <Fragment key={metric.key}>
                    <td className="num">{data.coverage.baseline === "none" || (metric.key === "p95" && group.baseline.latencySamples === 0) ? "—" : formatMetric(group.baseline[metric.key], metric)}</td>
                    <td className="num">{data.coverage.current === "none" || (metric.key === "p95" && group.current.latencySamples === 0) ? "—" : formatMetric(group.current[metric.key], metric)}</td>
                    <td className={metric.key === "errorRate" && group.delta.errorRate > 0 &&
                      data.coverage.baseline !== "none" && data.coverage.current !== "none" ? "num has-err" : "num"}>
                      {data.coverage.baseline === "none" || data.coverage.current === "none" ||
                        (metric.key === "p95" && group.latencyDeltaUnavailable)
                      ? "—" : formatMetric(group.delta[metric.key], metric, true)}</td>
                  </Fragment>
                ))}
                <td><span className="investigation-badge">{noveltyLabel(group.novelty, data.coverage)}</span></td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  );
}
