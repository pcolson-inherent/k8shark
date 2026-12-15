import { useCallback, useEffect, useState } from "react";

const POLL_MS = 5_000;
const ATTEMPT_TIMEOUT_MS = 30_000;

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
    let active = true;
    let cancelAttempt: (() => void) | null = null;
    const load = async () => {
      if (cancelAttempt) return;
      const controller = new AbortController();
      let timeoutId: ReturnType<typeof setTimeout>;
      const timeout = new Promise<never>((_, reject) => {
        timeoutId = setTimeout(() => {
          controller.abort();
          reject(new Error("Polling request timed out."));
        }, ATTEMPT_TIMEOUT_MS);
      });
      cancelAttempt = () => {
        clearTimeout(timeoutId);
        controller.abort();
      };
      try {
        const data = await Promise.race([timeout, (async () => {
          const response = await fetch(typeof request === "string" ? request : request(), { signal: controller.signal });
          if (!response.ok) throw new Error(`Hub returned HTTP ${response.status}.`);
          return await response.json() as T;
        })()]);
        if (active) setResult({ request, data, updatedAt: Date.now(), error: false });
      } catch {
        if (!active) return;
        setResult((previous) => previous?.request === request
          ? { ...previous, error: true }
          : { request, data: null, updatedAt: null, error: true });
      } finally {
        clearTimeout(timeoutId!);
        cancelAttempt = null;
      }
    };
    const loadIfVisible = () => {
      if (document.visibilityState !== "hidden") void load();
    };
    loadIfVisible();
    const id = setInterval(loadIfVisible, intervalMs);
    document.addEventListener("visibilitychange", loadIfVisible);
    return () => {
      active = false;
      cancelAttempt?.();
      clearInterval(id);
      document.removeEventListener("visibilitychange", loadIfVisible);
    };
  }, [request, attempt, intervalMs]);

  return { result: result?.request === request ? result : null, retry };
}
