import { useState } from "react";
import type { HistoricalRange } from "../query";
import { useTimelineCoverage } from "../useTimelineCoverage";

export function CaptureCoverageSummary({ range, label }: { range?: HistoricalRange | null; label: string }) {
  const [expanded, setExpanded] = useState(false);
  const tooLong = !!range && Date.parse(range.until) - Date.parse(range.since) > 30 * 60_000;
  const coverage = useTimelineCoverage(expanded && !tooLong ? range?.since ?? "15m" : undefined, range?.until);
  const report = coverage?.kind === "loaded" ? coverage.report : undefined;
  const workers = report?.series.filter(({ source }) => source === "worker") ?? [];
  const interruptions = workers.filter(({ samples }) => samples.some(({ state }) =>
    state === "degraded" || state === "disconnected" || state === "paused" || state === "not_reported_active"
  )).length;
  return (
    <details onToggle={(event) => setExpanded(event.currentTarget.open)}>
      <summary>{label}</summary>
      {tooLong && <p>Capture telemetry is available for windows of up to 30 minutes.</p>}
      {!tooLong && !coverage && <p role="status">Loading capture coverage…</p>}
      {coverage?.kind === "unconfigured" && <p>Capture coverage requires a configured hub API token.</p>}
      {coverage?.kind === "error" && <p role="status">Capture coverage could not be loaded.</p>}
      {report && (
        <>
          <p>Cluster-wide worker telemetry. Samples do not establish continuous coverage.</p>
          {workers.every(({ samples }) => samples.length === 0)
            ? <p>No worker capture evidence retained in this window.</p>
            : <p>{interruptions} of {workers.length} returned workers reported loss, disconnection, pause, or inactive capture in this window.</p>}
          {workers.length > 0 && (
            <ul>
              {workers.map(({ node, latest }) => (
                <li key={node}>{node} · {latest?.state.replace(/_/g, " ") ?? "unavailable"}</li>
              ))}
            </ul>
          )}
          {(report.moreSeries || report.workerSeriesCapped || workers.some(({ moreSamples }) => moreSamples)) &&
            <p>The hub returned limited coverage history.</p>}
        </>
      )}
    </details>
  );
}
