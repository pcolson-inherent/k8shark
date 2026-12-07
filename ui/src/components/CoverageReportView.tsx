import type { HistoricalRange } from "../query";
import { timestampNs } from "../timelineTime";
import type { CoverageResult } from "../useTimelineCoverage";
import { Notice } from "./ui/Notice";
import "./coverage-analysis.css";

const SIGNALS = new Set(["degraded", "disconnected", "paused", "not_reported_active"]);
const STATE_LABELS = {
  reported_active: "Reported active",
  degraded: "Degraded",
  disconnected: "Disconnected",
  paused: "Paused",
  not_reported_active: "Not reported active",
  no_telemetry: "Connected, no telemetry yet",
  unavailable: "Unavailable",
  other: "Other reported state",
};

function stateGroup(state: string): keyof typeof STATE_LABELS {
  return Object.prototype.hasOwnProperty.call(STATE_LABELS, state) ? state as keyof typeof STATE_LABELS : "other";
}

const humanize = (state: string) => state.replace(/_/g, " ");

export function CoverageReportView({ coverage, range, tooLong, plot }: {
  coverage: CoverageResult | null;
  range?: HistoricalRange | null;
  tooLong: boolean;
  plot?: HistoricalRange;
}) {
  if (tooLong) return <Notice>Capture coverage is available for windows of up to 30 minutes.</Notice>;
  if (!coverage) return <Notice role="status">Loading capture coverage…</Notice>;
  if (coverage.kind !== "loaded") {
    return coverage.kind === "unconfigured"
      ? <Notice>Capture coverage requires a configured hub API token.</Notice>
      : <Notice tone="warn" role="status">Capture coverage could not be loaded.</Notice>;
  }

  const { report } = coverage;
  const bounds = range ?? report.window ?? plot;
  const since = bounds && timestampNs(bounds.since);
  const until = bounds && timestampNs(bounds.until);
  const cutoff = report.retentionCutoff ? timestampNs(report.retentionCutoff) : undefined;
  const fullyExpired = until !== undefined && cutoff !== undefined && until <= cutoff;
  const partlyExpired = since !== undefined && cutoff !== undefined && since < cutoff && !fullyExpired;
  const limited = report.moreSeries || report.workerSeriesCapped || report.series.some(({ moreSamples }) => moreSamples);
  const workers = report.series.filter(({ source }) => source === "worker");
  // A relay that was never configured is not a coverage gap: say so once
  // instead of plotting a permanent lane of "disabled" samples.
  const hubbleDisabled = report.series.some(({ source, samples, latest }) => source === "hubble" &&
    (latest?.state === "disabled" || samples.some(({ state }) => state === "disabled")));
  const points = report.series.flatMap(({ source, node, samples }) => samples.flatMap((sample, index) => {
    const time = timestampNs(sample.at);
    const hubble = source === "hubble";
    if (time === undefined || (hubble && sample.state === "disabled")) return [];
    return [{
      ...sample, time, node, worker: source === "worker", kind: hubble ? "hubble" : "worker",
      label: hubble ? "Hubble relay" : node ?? source,
      key: `${source}/${node ?? ""}/${sample.at}/${index}`,
    }];
  })).filter(({ time }) => (since === undefined || time >= since) && (until === undefined || time < until))
    .sort((a, b) => a.time < b.time ? -1 : Number(a.time > b.time));
  const signals = points.filter(({ state }) => SIGNALS.has(state));
  const affectedNodes = new Set(signals.filter(({ worker }) => worker).map(({ node }) => node));
  const affected = workers.filter(({ node, latest }) =>
    (latest && (SIGNALS.has(latest.state) || latest.state === "stale")) || affectedNodes.has(node)
  ).length;

  // Position each mark on the histogram's bucket axis when available.
  const axis = plot ?? bounds;
  const axisStart = axis ? timestampNs(axis.since) : undefined;
  const axisEnd = axis ? timestampNs(axis.until) : undefined;
  const plotted = axisStart !== undefined && axisEnd !== undefined && axisStart < axisEnd
    ? points.filter(({ time }) => time >= axisStart && time < axisEnd).map((point) => ({
      ...point, offset: Number(point.time - axisStart) / Number(axisEnd - axisStart),
    }))
    : [];
  const lanes = Object.entries(STATE_LABELS).map(([state, label]) => ({
    state, label, points: plotted.filter((point) => stateGroup(point.state) === state),
  })).filter((lane) => lane.points.length > 0);
  const relayPlotted = plotted.some(({ worker }) => !worker);

  return (
    <>
      {lanes.length > 0 && (
        <div className="coverage-strip">
          <div className="coverage-track" role="img" aria-label="Capture coverage samples at recorded times only">
            {lanes.map((lane) => (
              <div className="coverage-lane" key={lane.state} data-state={lane.state} aria-hidden="true">
                {lane.points.map(({ key, offset, at, label, kind, state }) => (
                  <span className="coverage-mark" key={key} data-source={kind} style={{ left: `${offset * 100}%` }}
                    title={`${new Date(at).toLocaleTimeString()} · ${label} · ${humanize(state)}`} />
                ))}
              </div>
            ))}
          </div>
          <ul className="coverage-legend" aria-label="Capture coverage legend">
            {lanes.map(({ state, label }) => <li key={state} data-state={state}>{label}</li>)}
            {relayPlotted && <>
              <li data-source="worker">Worker sample (solid)</li>
              <li data-source="hubble">Hubble relay sample (outlined)</li>
            </>}
          </ul>
        </div>
      )}
      <Notice tone={signals.length || affected || fullyExpired || partlyExpired || limited ? "warn" : "info"}>
        <div className="coverage-report">
          <strong>Observation evidence</strong>
          <p>Cluster-wide worker and Hubble samples. Samples do not establish continuous coverage.</p>
          <p>Retained traffic comes from the hub’s entry buffer.</p>
          {hubbleDisabled && <p>Hubble relay is not configured; only worker samples are reported.</p>}
          {fullyExpired && <p>This window is older than the retained capture telemetry.</p>}
          {partlyExpired && <p>Part of this window is older than the retained capture telemetry.</p>}
          {points.length === 0 && <p>No capture evidence retained in this window.</p>}
          {!points.some(({ worker }) => worker) && (workers.some(({ latest }) => latest?.observedAt)
            ? <p>No worker samples in this window. Latest observations are shown below.</p>
            : points.length > 0 && <p>No worker capture evidence retained in this window.</p>)}
          {points.some(({ state }) => state === "reported_active") && signals.length === 0 &&
            <p>No loss, disconnection, pause, or inactive capture in the returned samples.</p>}
          {limited && <p>Coverage history is limited to the retained series and samples returned by the hub.</p>}
          {affected > 0 && <p>{affected} of {workers.length} returned workers have interruption, inactive capture, or stale evidence.</p>}
          {workers.length > 0 && (
            <ul aria-label="Worker capture state">
              {workers.map(({ node, latest }) => (
                <li key={node}><span>{node} · {latest ? humanize(latest.state) : "unavailable"}</span>
                  {latest?.observedAt && <> · <time dateTime={latest.observedAt}>{new Date(latest.observedAt).toLocaleTimeString()}</time></>}
                </li>
              ))}
            </ul>
          )}
          {signals.length > 0 && (
            <ul aria-label="Capture coverage signals">
              {signals.slice(-10).reverse().map(({ key, at, label, state, loss, deltaSince }) => (
                <li key={key}>
                  <time dateTime={at}>{new Date(at).toLocaleTimeString()}</time> · {label} · {humanize(state)}
                  {loss && Object.entries(loss).map(([name, count]) => ` · ${name} +${count}`)}
                  {deltaSince && ` since the ${new Date(deltaSince).toLocaleTimeString()} sample`}
                </li>
              ))}
            </ul>
          )}
          {signals.length > 10 && <p>Showing 10 of {signals.length} signals.</p>}
        </div>
      </Notice>
    </>
  );
}
