import { useEffect, useState } from "react";
import { trafficParams, type HistoricalRange } from "./query";

export type GraphRank = "volume" | "errors" | "p95";

export interface GraphEdge {
  src: string;
  dst: string;
  count: number;
  errors: number;
  warnings: number;
  latencySamples?: number;
  p50Ms: number;
  p95Ms: number;
  maxMs: number;
}

interface GraphResponse {
  edges: GraphEdge[];
  totalEdges: number;
  truncated: boolean;
}

export function useGraph(focus: string, filter: string, range: HistoricalRange | null, rank: GraphRank) {
  const url = focus ? `/api/graph?${trafficParams(filter, range, { focus, rank, exactFocus: "true" })}` : "";
  const live = range === null;
  const [result, setResult] = useState<{ url: string; data?: GraphResponse; error?: boolean }>();
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    if (!url) return;
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout>;
    const load = async () => {
      try {
        const response = await fetch(url, { signal: controller.signal });
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        const data: GraphResponse = await response.json();
        if (!controller.signal.aborted) setResult({ url, data });
      } catch {
        if (!controller.signal.aborted) {
          setResult((previous) => ({ url, data: previous?.url === url ? previous.data : undefined, error: true }));
        }
      } finally {
        if (live && !controller.signal.aborted) timer = setTimeout(load, 5_000);
      }
    };
    void load();
    return () => {
      controller.abort();
      clearTimeout(timer);
    };
  }, [url, live, attempt]);

  return { result: result?.url === url ? result : undefined, retry: () => setAttempt((previous) => previous + 1) };
}
