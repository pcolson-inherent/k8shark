import { useState } from "react";
import { DEFAULT_LIVE_MINUTES, type HistoricalRange } from "../query";
import { coverageWindowTooLong, useTimelineCoverage } from "../useTimelineCoverage";
import { CoverageReportView } from "./CoverageReportView";

export function CaptureCoverageSummary({ range, label }: { range?: HistoricalRange | null; label: string }) {
  const [expanded, setExpanded] = useState(false);
  const tooLong = coverageWindowTooLong(range);
  const coverage = useTimelineCoverage(expanded && !tooLong ? range?.since ?? `${DEFAULT_LIVE_MINUTES}m` : undefined, range?.until);
  return (
    <details className="capture-coverage-summary" onToggle={(event) => setExpanded(event.currentTarget.open)}>
      <summary>{label}</summary>
      {expanded && <CoverageReportView coverage={coverage} range={range} tooLong={tooLong} />}
    </details>
  );
}
