import { useCallback, useEffect, useState } from "react";

const POLL_MS = 5_000;

interface PollResult<T> {
  request: string | (() => string);
  data: T | null;
  updatedAt: number | null;
  error: boolean;
}

// A stable request factory can resolve moving window bounds at poll time.
export function usePollingJson<T>(request: string | (() => string), intervalMs = POLL_MS) {
  const [result, setResult] = useState<PollResult<T> | null>(null);
  const [attempt, setAttempt] = useState(0);
  const retry = useCallback(() => setAttempt((previous) => previous + 1), []);

  useEffect(() => {
    const controller = new AbortController();
    let pending = false;
    const load = async () => {
      if (pending) return;
      pending = true;
      try {
        const response = await fetch(typeof request === "string" ? request : request(), { signal: controller.signal });
        if (!response.ok) throw new Error(`Hub returned HTTP ${response.status}.`);
        const data: T = await response.json();
        if (!controller.signal.aborted) setResult({ request, data, updatedAt: Date.now(), error: false });
      } catch {
        if (controller.signal.aborted) return;
        setResult((previous) => previous?.request === request
          ? { ...previous, error: true }
          : { request, data: null, updatedAt: null, error: true });
      } finally {
        pending = false;
      }
    };
    const loadIfVisible = () => {
      if (document.visibilityState !== "hidden") void load();
    };
    loadIfVisible();
    const id = setInterval(loadIfVisible, intervalMs);
    document.addEventListener("visibilitychange", loadIfVisible);
    return () => {
      controller.abort();
      clearInterval(id);
      document.removeEventListener("visibilitychange", loadIfVisible);
    };
  }, [request, attempt, intervalMs]);

  return { result: result?.request === request ? result : null, retry };
}
