import { useEffect, useState } from "react";
import type { HistoricalRange } from "./query";
import { NS_PER_MINUTE, timestampNs } from "./timelineTime";

interface CoverageSample {
  at: string;
  state: string;
  deltaSince?: string;
  loss?: Record<string, number>;
}

interface CoverageSeries {
  source: string;
  node?: string;
  samples: CoverageSample[];
  moreSamples?: boolean;
  latest?: { state: string; observedAt?: string };
}

interface CoverageReport {
  series: CoverageSeries[];
  window?: HistoricalRange;
  retentionCutoff?: string;
  moreSeries?: boolean;
  workerSeriesCapped?: boolean;
}

export type CoverageResult =
  | { kind: "loaded"; report: CoverageReport }
  | { kind: "unconfigured" | "error" };

export function coverageWindowTooLong(range?: HistoricalRange | null) {
  const since = range ? timestampNs(range.since) : undefined;
  const until = range ? timestampNs(range.until) : undefined;
  return since !== undefined && until !== undefined && until - since > 30n * NS_PER_MINUTE;
}

export function useTimelineCoverage(since: string | undefined, until?: string) {
  const [snapshot, setSnapshot] = useState<{ since: string; until?: string; result: CoverageResult } | null>(null);

  useEffect(() => {
    if (!since) return;
    const controller = new AbortController();
    let pending = false;

    const load = async () => {
      if (pending) return;
      pending = true;
      let result: CoverageResult;
      try {
        const query = new URLSearchParams({ since });
        if (until) query.set("until", until);
        const response = await fetch(`/api/coverage?${query}`, { signal: controller.signal });
        if (response.ok) result = { kind: "loaded", report: await response.json() };
        else result = { kind: response.status === 503 ? "unconfigured" : "error" };
      } catch {
        result = { kind: "error" };
      } finally {
        pending = false;
      }
      if (!controller.signal.aborted) setSnapshot({ since, until, result });
    };

    void load();
    const id = setInterval(load, 10_000);
    return () => {
      clearInterval(id);
      controller.abort();
    };
  }, [since, until]);

  if (!since || !snapshot) return null;
  if (snapshot.since === since && snapshot.until === until) return snapshot.result;
  // A live window's start follows the newest bucket and moves every minute:
  // keep the previous rolling snapshot on screen while the moved one loads
  // rather than flashing a loading state. Fixed windows never reuse results.
  return !until && !snapshot.until ? snapshot.result : null;
}
