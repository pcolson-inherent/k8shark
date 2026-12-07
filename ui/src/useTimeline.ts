import type { HistoricalRange } from "./query";
import type { TimelineBucket } from "./types";
import { usePollingJson } from "./usePollingJson";

interface TimelineResponse {
  bucketSeconds: number;
  buckets: TimelineBucket[];
}

const EMPTY_BUCKETS: TimelineBucket[] = [];

// Live requests use the hub's rolling default. Incident requests use fixed bounds.
export function useTimeline(filter: string, range?: HistoricalRange | null) {
  const query = new URLSearchParams();
  if (filter) query.set("filter", filter);
  if (range) {
    query.set("since", range.since);
    query.set("until", range.until);
    query.set("endExclusive", "true");
  }
  const qs = query.toString();
  const { result, retry } = usePollingJson<TimelineResponse>(`/api/timeline${qs ? `?${qs}` : ""}`, 10_000);

  return {
    buckets: result?.data?.buckets ?? EMPTY_BUCKETS,
    bucketSeconds: result?.data?.bucketSeconds ?? 60,
    status: !result ? "loading" : result.error ? "error" : "ready",
    retry,
  };
}
