import { memo, useEffect, useId, useRef, useState } from "react";
import { DEFAULT_LIVE_MINUTES, type HistoricalRange } from "../query";
import { timestampNs } from "../timelineTime";
import { useTimeline } from "../useTimeline";
import { coverageWindowTooLong, useTimelineCoverage } from "../useTimelineCoverage";
import type { TimelineBucket } from "../types";
import { CoverageReportView } from "./CoverageReportView";
import { Notice } from "./ui/Notice";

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

function focusFirstBucket(field: HTMLSelectElement | null) {
  field?.focus();
}

// Unparsable timestamps compare as NaN (false against everything) instead of throwing.
const ns = (value: string): bigint | number => timestampNs(value) ?? NaN;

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
  const timeline = useTimeline(filter, range);
  const { status, retry } = timeline;
  const svgRef = useRef<SVGSVGElement>(null);
  const wrapRef = useRef<HTMLDivElement>(null);
  const optionsTrigger = useRef<HTMLButtonElement>(null);
  const optionsRef = useRef<HTMLDivElement>(null);
  const coverageToggle = useRef<HTMLButtonElement>(null);
  const optionsId = useId();
  const [showOptions, setShowOptions] = useState(false);
  const [rangePicker, setRangePicker] = useState<{ buckets: TimelineBucket[]; bucketSeconds: number } | null>(null);
  const [drag, setDrag] = useState<{
    buckets: TimelineBucket[];
    bucketSeconds: number;
    start: number;
    end: number;
  } | null>(null);
  const { buckets, bucketSeconds } = drag ?? timeline;
  const [hover, setHover] = useState<Tooltip | null>(null);

  const [showCoverage, setShowCoverage] = useState(false);
  const firstBucket = buckets[0]?.start;
  const tooLong = coverageWindowTooLong(range);
  const coverageSince = range?.since ?? timeline.buckets[0]?.start ?? (status === "loading" ? undefined : `${DEFAULT_LIVE_MINUTES}m`);
  const coverage = useTimelineCoverage(showCoverage && !tooLong ? coverageSince : undefined, range?.until);
  const plot = firstBucket ? {
    since: firstBucket,
    until: new Date(Date.parse(firstBucket) + buckets.length * bucketSeconds * 1000).toISOString(),
  } : undefined;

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
    setDrag({ buckets, bucketSeconds, start: i, end: i });
  };
  const onMouseMoveSvg = (e: React.MouseEvent<SVGSVGElement>) => {
    if (!drag) return;
    setDrag((d) => (d ? { ...d, end: indexAt(e.clientX) } : d));
  };
  const applyBuckets = (first: string | undefined, last: string | undefined, seconds: number) => {
    if (!first || !last || timestampNs(first) === undefined || timestampNs(last) === undefined) return;
    const [since, lastBucket] = ns(first) <= ns(last) ? [first, last] : [last, first];
    const start = range && ns(range.since) >= ns(since) ? range.since : since;
    const bucketEnd = new Date(Date.parse(lastBucket) + seconds * 1000).toISOString();
    const limit = range?.until ?? new Date(Date.now()).toISOString();
    const until = ns(limit) < ns(bucketEnd) ? limit : bucketEnd;
    if (ns(start) < ns(until)) onRangeSelect(start, until);
  };
  const endDrag = () => {
    if (!drag) return;
    applyBuckets(buckets[drag.start]?.start, buckets[drag.end]?.start, bucketSeconds);
    setDrag(null);
  };

  const closeOptions = () => {
    setShowOptions(false);
    setRangePicker(null);
    // With no buckets the trigger disables itself once closed; keep focus in the toolbar.
    (buckets.length ? optionsTrigger.current : coverageToggle.current)?.focus();
  };

  useEffect(() => {
    if (!showOptions) return;
    const closeOutside = (event: MouseEvent) => {
      if (optionsRef.current?.contains(event.target as Node)) return;
      setShowOptions(false);
      setRangePicker(null);
    };
    document.addEventListener("mousedown", closeOutside);
    return () => document.removeEventListener("mousedown", closeOutside);
  }, [showOptions]);

  const showTooltip = (e: React.MouseEvent, bucket: TimelineBucket) => {
    const rect = wrapRef.current?.getBoundingClientRect();
    if (!rect) return;
    setHover({ x: e.clientX - rect.left, y: e.clientY - rect.top, bucket });
  };

  return (
    <div className="timeline-wrap" ref={wrapRef}>
      <div className="timeline-tools">
        <button ref={coverageToggle} type="button" className="toggle" aria-expanded={showCoverage}
          onClick={() => setShowCoverage(!showCoverage)}>Capture coverage</button>
        <div className="timeline-options" ref={optionsRef} onKeyDown={(event) => {
          if (event.key === "Escape" && showOptions) {
            event.preventDefault();
            closeOptions();
          }
        }}>
          <button ref={optionsTrigger} type="button" className="toggle" aria-label="Timeline options"
            aria-expanded={showOptions} aria-controls={showOptions ? optionsId : undefined}
            disabled={buckets.length === 0 && !showOptions}
            onClick={() => showOptions ? closeOptions() : setShowOptions(true)}>⋯</button>
          {showOptions && (
            <div className="timeline-options-panel" id={optionsId}>
              {!rangePicker ? (
                <button type="button" className="toggle" disabled={buckets.length === 0}
                  onClick={() => setRangePicker({ buckets, bucketSeconds })}>Select timeline range</button>
              ) : (
                <form className="timeline-range" onSubmit={(event) => {
                  event.preventDefault();
                  const fields = new FormData(event.currentTarget);
                  applyBuckets(rangePicker.buckets.find((bucket) => bucket.start === fields.get("first"))?.start,
                    rangePicker.buckets.find((bucket) => bucket.start === fields.get("last"))?.start, rangePicker.bucketSeconds);
                  closeOptions();
                }}>
                  {(["first", "last"] as const).map((end) => {
                    const value = rangePicker.buckets[end === "first" ? 0 : rangePicker.buckets.length - 1].start;
                    return (
                      <label key={end}>
                        {end === "first" ? "First bucket" : "Last bucket"}{" "}
                        <select name={end} defaultValue={value} ref={end === "first" ? focusFirstBucket : undefined}>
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
          )}
        </div>
      </div>
      <svg
        ref={svgRef}
        viewBox={`0 0 ${VB_W} ${VB_H}`}
        preserveAspectRatio="none"
        className={buckets.length ? "timeline-svg" : "timeline-svg timeline-svg--empty"}
        role="img"
        aria-label={buckets.length
          ? `traffic histogram, ${buckets.length} buckets of ${bucketSeconds}s — drag or use Select timeline range`
          : "Empty timeline axis"}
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
        <line x1={0} x2={VB_W} y1={VB_H - 1} y2={VB_H - 1} className="timeline-axis-line" />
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
      {showCoverage && <CoverageReportView coverage={coverage} range={range} tooLong={tooLong} plot={plot} />}
      {status === "error" && (
        <Notice tone={buckets.length ? "warn" : "err"} role={buckets.length ? "status" : "alert"}>
          <div className="analysis-notice-content">
            <span>{buckets.length ? "Stale timeline · refresh failed." : "Traffic timeline could not be loaded."}</span>
            <button type="button" className="toggle" onClick={retry}>Retry timeline</button>
          </div>
        </Notice>
      )}
      {status !== "error" && !buckets.some((bucket) => bucket.entries > 0) && (
        <div className="timeline-empty" role="status">
          {status === "loading" ? "Loading traffic timeline…" : "No traffic observed in this timeline window."}
        </div>
      )}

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
