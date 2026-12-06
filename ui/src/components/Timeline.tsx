import { memo, useRef, useState } from "react";
import type { HistoricalRange } from "../query";
import { useTimeline } from "../useTimeline";
import { useTimelineCoverage } from "../useTimelineCoverage";
import type { TimelineBucket } from "../types";

const VB_W = 1000;
const VB_H = 64;
const BAR_GAP = 1;

interface Tooltip {
  x: number;
  y: number;
  bucket: TimelineBucket;
}

interface Props {
  filter: string;
  range?: HistoricalRange | null;
  onRangeSelect: (since: string, until: string) => void;
}

// Timeline is a dependency-free inline-SVG stacked histogram of recent
// traffic (matches ServiceMap/Sparkline's "no charting lib" approach):
// success/warning/error counts per bucket, with a mouse-drag brush to select
// a sub-range. Releasing the drag reports the selected window's [since,
// until) as ISO timestamps — the caller decides what to do with it (this
// component has no opinion on live vs. historical viewing).
//
// memo()'d: both props are stable (a filter string and a useCallback), while
// App re-renders on every rAF flush of the live entry stream. The buckets this
// draws come from its own polling hook and change every few seconds at most,
// so without the memo the whole histogram was reconciled ~60 times a second
// for nothing.
export const Timeline = memo(function Timeline({ filter, range, onRangeSelect }: Props) {
  const { buckets, bucketSeconds } = useTimeline(filter, range);
  const svgRef = useRef<SVGSVGElement>(null);
  const wrapRef = useRef<HTMLDivElement>(null);
  const rangeTrigger = useRef<HTMLButtonElement>(null);
  const [rangePicker, setRangePicker] = useState<{ buckets: TimelineBucket[]; bucketSeconds: number } | null>(null);
  const [drag, setDrag] = useState<{ start: number; end: number } | null>(null);
  const [hover, setHover] = useState<Tooltip | null>(null);

  const [showCoverage, setShowCoverage] = useState(false);
  const firstBucket = buckets[0]?.start;
  const coverageWindowTooLong = !!range && Date.parse(range.until) - Date.parse(range.since) > 30 * 60_000;
  const coverage = useTimelineCoverage(showCoverage && !coverageWindowTooLong ? range?.since ?? firstBucket : undefined, range?.until);
  const chartStart = Date.parse(firstBucket ?? "");
  const chartDuration = buckets.length * bucketSeconds * 1000;
  const report = coverage?.kind === "loaded" ? coverage.report : undefined;
  const points = (report?.series ?? []).flatMap(({ source, node, samples }) => samples.map((sample) => ({
    ...sample, source: node ?? source, key: `${source}/${node ?? ""}/${sample.at}/${sample.state}`,
    offset: (Date.parse(sample.at) - chartStart) / chartDuration,
  }))).filter(({ offset }) => offset >= 0 && offset < 1).sort((a, b) => a.offset - b.offset);
  const signals = points.filter(({ state }) => state === "degraded" || state === "disconnected" || state === "paused" || state === "not_reported_active");

  const barW = buckets.length > 0 ? VB_W / buckets.length : 0;
  const maxEntries = Math.max(1, ...buckets.map((b) => b.entries));
  const scale = (VB_H - 2) / maxEntries;

  const indexAt = (clientX: number): number => {
    const rect = svgRef.current!.getBoundingClientRect();
    const frac = (clientX - rect.left) / rect.width;
    return Math.min(buckets.length - 1, Math.max(0, Math.floor(frac * buckets.length)));
  };

  const onMouseDown = (e: React.MouseEvent<SVGSVGElement>) => {
    if (buckets.length === 0) return;
    const i = indexAt(e.clientX);
    setDrag({ start: i, end: i });
  };
  const onMouseMoveSvg = (e: React.MouseEvent<SVGSVGElement>) => {
    if (!drag) return;
    setDrag((d) => (d ? { ...d, end: indexAt(e.clientX) } : d));
  };
  const applyBuckets = (first: string | undefined, last: string | undefined, seconds: number) => {
    if (first && last) {
      const [since, end] = first <= last ? [first, last] : [last, first];
      const start = range ? Math.max(Date.parse(since), Date.parse(range.since)) : Date.parse(since);
      const bucketEnd = Date.parse(end) + seconds * 1000;
      const until = Math.min(bucketEnd, range ? Date.parse(range.until) : Date.now());
      if (start < until) onRangeSelect(new Date(start).toISOString(), new Date(until).toISOString());
    }
  };
  const endDrag = () => {
    if (!drag) return;
    applyBuckets(buckets[drag.start]?.start, buckets[drag.end]?.start, bucketSeconds);
    setDrag(null);
  };

  const closeRangePicker = () => {
    setRangePicker(null);
    rangeTrigger.current?.focus();
  };

  const showTooltip = (e: React.MouseEvent, bucket: TimelineBucket) => {
    const rect = wrapRef.current?.getBoundingClientRect();
    if (!rect) return;
    setHover({ x: e.clientX - rect.left, y: e.clientY - rect.top, bucket });
  };

  if (buckets.length === 0 && !rangePicker) {
    return null; // nothing meaningful to draw yet
  }

  return (
    <div className="timeline-wrap" ref={wrapRef}>
      <svg
        ref={svgRef}
        viewBox={`0 0 ${VB_W} ${VB_H}`}
        preserveAspectRatio="none"
        className="timeline-svg"
        role="img"
        aria-label={`traffic histogram, ${buckets.length} buckets of ${bucketSeconds}s — drag or use Select timeline range`}
        onMouseDown={onMouseDown}
        onMouseMove={onMouseMoveSvg}
        onMouseUp={endDrag}
        onMouseLeave={() => {
          endDrag();
          setHover(null);
        }}
      >
        {buckets.map((b, i) => {
          const success = Math.max(0, b.entries - b.errors - b.warnings);
          const successH = success * scale;
          const warnH = b.warnings * scale;
          const errH = b.errors * scale;
          const x = i * barW;
          const w = Math.max(0, barW - BAR_GAP);
          return (
            <g
              key={b.start}
              onMouseEnter={(e) => showTooltip(e, b)}
              onMouseMove={(e) => showTooltip(e, b)}
            >
              {/* Invisible full-height hit target so hovering the gap above short bars still shows the tooltip. */}
              <rect x={x} y={0} width={w} height={VB_H} fill="transparent" />
              <rect x={x} y={VB_H - successH - warnH - errH} width={w} height={successH} fill="var(--ok)" />
              <rect x={x} y={VB_H - warnH - errH} width={w} height={warnH} fill="var(--warn)" />
              <rect x={x} y={VB_H - errH} width={w} height={errH} fill="var(--err)" />
            </g>
          );
        })}
        {signals.map(({ key, offset, state }) => (
          <circle key={key} cx={offset * VB_W} cy={4} r={3}
            fill={state === "degraded" ? "var(--warn)" : "var(--text-dim)"} pointerEvents="none" />
        ))}
        {drag && (
          <rect
            x={Math.min(drag.start, drag.end) * barW}
            y={0}
            width={(Math.abs(drag.end - drag.start) + 1) * barW}
            height={VB_H}
            className="timeline-brush"
          />
        )}
      </svg>

      <div className="timeline-range" onKeyDown={(event) => {
        if (event.key === "Escape" && rangePicker) {
          event.preventDefault();
          closeRangePicker();
        }
      }}>
        <button ref={rangeTrigger} type="button" className="toggle" aria-expanded={!!rangePicker}
          aria-controls={rangePicker ? "timeline-range-picker" : undefined}
          onClick={() => setRangePicker(rangePicker ? null : { buckets, bucketSeconds })}>Select timeline range</button>
        {rangePicker && (
          <form id="timeline-range-picker" onSubmit={(event) => {
            event.preventDefault();
            const fields = new FormData(event.currentTarget);
            applyBuckets(rangePicker.buckets.find((bucket) => bucket.start === fields.get("first"))?.start,
              rangePicker.buckets.find((bucket) => bucket.start === fields.get("last"))?.start, rangePicker.bucketSeconds);
            closeRangePicker();
          }}>
            {(["first", "last"] as const).map((end) => {
              const value = rangePicker.buckets[end === "first" ? 0 : rangePicker.buckets.length - 1].start;
              return (
                <label key={end}>
                  {end === "first" ? "First bucket" : "Last bucket"}{" "}
                  <select name={end} defaultValue={value}>
                    {rangePicker.buckets.map((bucket) => (
                      <option key={bucket.start} value={bucket.start}>
                        {new Date(bucket.start).toLocaleTimeString([], { hour12: false })} · {bucket.entries} entries · {bucket.errors} errors
                      </option>
                    ))}
                  </select>
                </label>
              );
            })}
            <button type="submit" className="toggle">Apply timeline range</button>
          </form>
        )}
      </div>

      <div className="timeline-range">
        <button type="button" className="toggle" aria-expanded={showCoverage}
          onClick={() => setShowCoverage(!showCoverage)}>Capture coverage</button>
        {showCoverage && (
          <div>
            {coverageWindowTooLong && <p>Capture coverage is available for windows of up to 30 minutes.</p>}
            {!coverage && !coverageWindowTooLong && <p role="status">Loading capture coverage…</p>}
            {coverage?.kind === "unconfigured" && <p>Capture coverage requires a configured hub API token.</p>}
            {coverage?.kind === "error" && <p role="status">Capture coverage could not be loaded.</p>}
            {report && (
              <>
                <p>Cluster-wide samples over the timeline. Samples do not establish continuous coverage.</p>
                {range && report.retentionCutoff && Date.parse(range.since) < Date.parse(report.retentionCutoff) &&
                  <p>Part of this window is older than the retained capture telemetry.</p>}
                {report.series.some(({ source, latest }) => source === "worker" && latest) && (
                  <ul aria-label="Worker capture state">
                    {report.series.filter(({ source, latest }) => source === "worker" && latest).map(({ node, latest }) => (
                      <li key={node}>{node} · {latest?.state.replace(/_/g, " ")}
                        {latest?.observedAt && <> · <time dateTime={latest.observedAt}>{new Date(latest.observedAt).toLocaleTimeString()}</time></>}
                      </li>
                    ))}
                  </ul>
                )}
                {points.length === 0 && <p>No capture evidence retained in this window.</p>}
                {points.length > 0 && signals.length === 0 && <p>No loss, disconnection, pause, or inactive capture in the returned samples.</p>}
                {(report.moreSeries || report.workerSeriesCapped || report.series.some((series) => series.moreSamples)) &&
                  <p>Coverage history is limited to the retained series and samples returned by the hub.</p>}
                {signals.length > 0 && (
                  <ul aria-label="Capture coverage signals">
                    {signals.slice(-10).reverse().map(({ key, at, source, state, loss, deltaSince }) => (
                      <li key={key}>
                        <time dateTime={at}>{new Date(at).toLocaleTimeString()}</time> · {source} · {state}
                        {loss && Object.entries(loss).map(([name, count]) => ` · ${name} +${count}`)}
                        {deltaSince && ` since the ${new Date(deltaSince).toLocaleTimeString()} sample`}
                      </li>
                    ))}
                  </ul>
                )}
                {signals.length > 10 && <p>Showing 10 of {signals.length} signals.</p>}
              </>
            )}
          </div>
        )}
      </div>

      {hover && (
        <div className="timeline-tooltip" style={{ left: hover.x + 12, top: hover.y + 12 }}>
          <div className="tt-title">{new Date(hover.bucket.start).toLocaleTimeString([], { hour12: false })}</div>
          <div className="tt-row">
            <span>entries</span>
            <b>{hover.bucket.entries}</b>
          </div>
          <div className="tt-row">
            <span>errors</span>
            <b>{hover.bucket.errors}</b>
          </div>
          <div className="tt-row">
            <span>warnings</span>
            <b>{hover.bucket.warnings}</b>
          </div>
        </div>
      )}
    </div>
  );
});
