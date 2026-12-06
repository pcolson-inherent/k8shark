import { useState } from "react";
import type { HistoricalRange } from "../query";
import { useTimelineCoverage } from "../useTimelineCoverage";

export function CaptureCoverageSummary({ range, label }: { range?: HistoricalRange | null; label: string }) {
  const [expanded, setExpanded] = useState(false);
  const tooLong = !!range && Date.parse(range.until) - Date.parse(range.since) > 30 * 60_000;
  const coverage = useTimelineCoverage(expanded && !tooLong ? range?.since ?? "15m" : undefined, range?.until);
  const report = coverage?.kind === "loaded" ? coverage.report : undefined;
  const workers = report?.series.filter(({ source }) => source === "worker") ?? [];
  const hasSamples = workers.some(({ samples }) => samples.length > 0);
  const hasPriorState = workers.some(({ latest }) => latest?.observedAt);
  const affected = workers.filter(({ samples, latest }) =>
    (latest && latest.state !== "reported_active" && latest.state !== "unavailable") ||
    samples.some(({ state }) =>
      state === "degraded" || state === "disconnected" || state === "paused" || state === "not_reported_active")
  ).length;
  const cutoff = Date.parse(report?.retentionCutoff ?? "");
  const fullyExpired = !!range && Date.parse(range.until) <= cutoff;
  const partlyExpired = !!range && Date.parse(range.since) < cutoff && !fullyExpired;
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
          {fullyExpired && <p>This window is older than the retained capture telemetry.</p>}
          {partlyExpired && <p>Part of this window is older than the retained capture telemetry.</p>}
          {!hasSamples && (
            <p>{hasPriorState ? "No worker samples in this window. Latest observations are shown below."
              : "No worker capture evidence retained in this window."}</p>
          )}
          {affected > 0 && <p>{affected} of {workers.length} returned workers have interruption, inactive capture, or stale evidence.</p>}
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
