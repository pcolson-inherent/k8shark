// Detail on demand. The live stream carries compact rows (`entry.compact`);
// headers, bodies, raw samples, L4 and protocol sub-objects come from
// GET /api/entry/{id} when something needs them.

import type { Entry } from "./types";

// Both bounds are small on purpose: the cache only has to cover reopening and
// comparing recent entries, and the paused-frame scan walks its ids. The TTL
// backstops corrections this tab never hears about (filtered out hub-side, or
// dropped on a slow connection).
export const DETAIL_CACHE_MAX = 50;
export const DETAIL_TTL_MS = 30_000;

// Mirrors the hub's /api/entries page size used by hydrateEntries.
const HYDRATE_PAGE = 500;

const cache = new Map<string, { entry: Entry; at: number }>(); // insertion order = age
const inFlight = new Map<string, Promise<Entry | null>>();
const watchers = new Map<string, Set<() => void>>();

export function cachedDetail(id: string): Entry | undefined {
  const hit = cache.get(id);
  if (!hit) return undefined;
  if (Date.now() - hit.at < DETAIL_TTL_MS) return hit.entry;
  cache.delete(id);
  return undefined;
}

// fetchDetail resolves to the full entry, or null once the hub no longer
// retains it. Concurrent callers share one request.
export function fetchDetail(id: string): Promise<Entry | null> {
  const hit = cachedDetail(id);
  if (hit) return Promise.resolve(hit);
  const pending = inFlight.get(id);
  if (pending) return pending;
  const request: Promise<Entry | null> = fetch(`/api/entry/${encodeURIComponent(id)}`, { cache: "no-store" })
    .then(async (response) => {
      if (response.status === 404) return null;
      if (!response.ok) throw new Error(`Hub returned HTTP ${response.status}.`);
      const entry: Entry | null = await response.json();
      if (entry?.id !== id || entry.compact) throw new Error("Hub did not return the full entry.");
      return entry;
    })
    .then(
      (entry) => {
        // A pin or open panel must not adopt a response superseded in flight.
        if (inFlight.get(id) !== request) return fetchDetail(id);
        if (entry) {
          cache.set(id, { entry, at: Date.now() });
          const oldest = cache.keys().next().value;
          if (cache.size > DETAIL_CACHE_MAX && oldest !== undefined) cache.delete(oldest);
        }
        return entry;
      },
      (error: unknown) => {
        if (inFlight.get(id) !== request) return fetchDetail(id);
        throw error;
      }
    )
    .finally(() => {
      if (inFlight.get(id) === request) inFlight.delete(id);
    });
  inFlight.set(id, request);
  return request;
}

// invalidateDetail drops what is known about id and tells open views to
// refetch. Cheap enough to call for every live entry.
export function invalidateDetail(id: string): void {
  cache.delete(id);
  inFlight.delete(id);
  watchers.get(id)?.forEach((notify) => notify());
}

export function watchDetail(id: string, notify: () => void): () => void {
  const set = watchers.get(id) ?? new Set();
  set.add(notify);
  watchers.set(id, set);
  return () => {
    set.delete(notify);
    if (set.size === 0 && watchers.get(id) === set) watchers.delete(id);
  };
}

// Compact batches lead with their row count and optional fresh-capture count.
const COUNTED_BATCH = /^\{"type":"entryBatch","count":(\d+)(?:,"captures":(\d+))?,/;
const REMOVED_SUFFIX = '],"removedIds":';

// skipPausedFrame counts fresh captures and invalidates corrected details
// without parsing rows, or returns null to use the normal frame parser.
export function skipPausedFrame(data: string): { count: number; replaySeqs?: number[]; maxCaptureSeq?: number } | null {
  const match = COUNTED_BATCH.exec(data);
  if (!match) return null;
  const count = Number(match[2] ?? match[1]);
  const metadata = /^\{"type":"entryBatch","count":\d+(?:,"captures":\d+)?,(?:"replaySeqs":(null|\[[\d,]*\])|"maxCaptureSeq":(\d+)),/.exec(data);
  const result = { count, replaySeqs: metadata?.[1] ? (JSON.parse(metadata[1]) ?? []) as number[] : undefined, maxCaptureSeq: metadata?.[2] ? Number(metadata[2]) : undefined };
  if (!cache.size && !inFlight.size && !watchers.size) return result;
  const known = new Set([...cache.keys(), ...inFlight.keys(), ...watchers.keys()]);
  const removed = data.lastIndexOf(REMOVED_SUFFIX);
  if (removed !== -1) {
    // Only decode the small ID list, never the paused entries themselves.
    try {
      const end = data.indexOf('],"retracted":[', removed + REMOVED_SUFFIX.length);
      const ids: unknown = JSON.parse(data.slice(removed + REMOVED_SUFFIX.length, end === -1 ? -1 : end + 1));
      if (!Array.isArray(ids)) return null;
      for (const id of ids) {
        if (typeof id === "string" && known.delete(id)) invalidateDetail(id);
      }
    } catch {
      return null; // let the normal frame parser handle malformed input
    }
  }
  for (const id of known) {
    // A row starts with its ID, encoded using Go's HTML-safe JSON escaping.
    const wireID = JSON.stringify(id).replace(/[<>&\u2028\u2029]/g, (c) =>
      `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`);
    if (data.includes(`{"id":${wireID},`)) invalidateDetail(id);
  }
  return result;
}

// hydrateEntries swaps every compact row for its full entry, paging
// /api/entries backwards under the same scope instead of one request per row.
// Rows the hub no longer returns are kept as they are and counted in missing.
export async function hydrateEntries(
  entries: Entry[],
  scope: URLSearchParams
): Promise<{ entries: Entry[]; missing: number }> {
  const wanted = new Map(entries.filter((e) => e.compact).map((e) => [e.id, e.seq ?? 0]));
  if (wanted.size === 0) return { entries, missing: 0 };
  const oldest = [...wanted.values()].reduce((a, b) => Math.min(a, b));
  let before = [...wanted.values()].reduce((a, b) => Math.max(a, b)) + 1;
  const found = new Map<string, Entry>();
  while (found.size < wanted.size && before > oldest) {
    const query = new URLSearchParams(scope);
    query.set("before_seq", String(before));
    query.set("limit", String(HYDRATE_PAGE));
    const response = await fetch(`/api/entries?${query}`);
    if (!response.ok) throw new Error(`Hub returned HTTP ${response.status}.`);
    const page: Entry[] = (await response.json()) ?? [];
    if (page.length === 0) break;
    for (const e of page) if (wanted.has(e.id)) found.set(e.id, e);
    const next = page.reduce((min, e) => Math.min(min, e.seq ?? 0), before);
    if (next >= before) break;
    before = next;
  }
  return {
    entries: entries.map((e) => (e.compact ? found.get(e.id) ?? e : e)),
    missing: wanted.size - found.size,
  };
}

export function resetDetails(): void {
  cache.clear();
  inFlight.clear();
  watchers.clear();
}

export interface ErrorExplanation {
  id: string;
  statusCode: number;
  timestamp: string;
  backendReset?: string;
  currentReadiness?: { observedAt: string; readyBackends: number };
}

export async function fetchErrorExplanation(id: string, signal: AbortSignal): Promise<ErrorExplanation | null> {
  const response = await fetch(`/api/entry/${encodeURIComponent(id)}/explanation`, { cache: "no-store", signal });
  if (response.status === 404) return null;
  if (!response.ok) throw new Error(`Hub returned HTTP ${response.status}.`);
  const result: ErrorExplanation = await response.json();
  if (result?.id !== id) throw new Error("Hub returned a different entry.");
  return result;
}
