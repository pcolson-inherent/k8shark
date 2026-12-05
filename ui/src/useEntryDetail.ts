import { useEffect, useState } from "react";
import { cachedDetail, fetchDetail, watchDetail } from "./entryDetail";
import type { Entry } from "./types";

export type DetailState = "full" | "loading" | "missing" | "failed";

interface Result {
  id: string;
  detail?: Entry;
  state: DetailState;
}

// useEntryDetail resolves a possibly compact entry to its full form. Until then
// (and if the hub no longer has it) entry is the row itself and state says why.
// A correction refetches while the previous detail stays on screen.
export function useEntryDetail(entry: Entry): { entry: Entry; state: DetailState; retry: () => void } {
  const [result, setResult] = useState<Result | null>(null);
  const [attempt, setAttempt] = useState(0);
  const { id, compact } = entry;

  useEffect(() => {
    if (!compact) return;
    let latest = 0;
    let alive = true;
    const load = () => {
      const turn = ++latest;
      const settle = (detail: Entry | null | undefined) => {
        if (!alive || turn !== latest) return; // superseded by a correction
        setResult((prev) => {
          if (detail) return { id, detail, state: "full" };
          const kept = prev?.id === id ? prev.detail : undefined;
          return { id, detail: kept, state: detail === null ? "missing" : "failed" };
        });
      };
      fetchDetail(id).then(settle, () => settle(undefined));
    };
    const unwatch = watchDetail(id, load);
    load();
    return () => {
      alive = false;
      unwatch();
    };
  }, [id, compact, attempt]);

  const retry = () => {
    setResult((prev) => prev?.id === id ? { ...prev, state: "loading" } : null);
    setAttempt((n) => n + 1);
  };
  if (!compact) return { entry, state: "full", retry };
  const mine = result?.id === id ? result : null;
  const detail = mine?.detail ?? cachedDetail(id);
  return { entry: detail ?? entry, state: mine?.state ?? (detail ? "full" : "loading"), retry };
}
