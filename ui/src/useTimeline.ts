import { useEffect, useState } from "react";
import type { HistoricalRange } from "./query";
import type { TimelineBucket } from "./types";

const POLL_MS = 10_000;

interface TimelineResponse {
  bucketSeconds: number;
  buckets: TimelineBucket[];
}

// Live requests use the hub's rolling default. Incident requests use fixed bounds.
export function useTimeline(filter: string, range?: HistoricalRange | null): { buckets: TimelineBucket[]; bucketSeconds: number } {
  const [buckets, setBuckets] = useState<TimelineBucket[]>([]);
  const [bucketSeconds, setBucketSeconds] = useState(60);

  const since = range?.since;
  const until = range?.until;
  useEffect(() => {
    let cancelled = false;

    const load = () => {
      const q = new URLSearchParams();
      if (filter) q.set("filter", filter);
      if (since) q.set("since", since);
      if (until) {
        q.set("until", until);
        q.set("endExclusive", "true");
      }
      const qs = q.toString();
      fetch(`/api/timeline${qs ? `?${qs}` : ""}`)
        .then((r) => (r.ok ? r.json() : null))
        .then((data: TimelineResponse | null) => {
          if (cancelled || !data) return;
          setBuckets(data.buckets ?? []);
          setBucketSeconds(data.bucketSeconds ?? 60);
        })
        .catch(() => {
          // fail-soft: keep the last-known buckets on a transient error
        });
    };

    load();
    const id = setInterval(load, POLL_MS);
    return () => {
      cancelled = true;
      clearInterval(id);
    };
  }, [filter, since, until]);

  return { buckets, bucketSeconds };
}
