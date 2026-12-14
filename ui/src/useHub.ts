import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { invalidateDetail, skipPausedFrame } from "./entryDetail";
import { trafficParams, type HistoricalRange } from "./query";
import type { Entry, EntryRef, Envelope, Stats, StatsPoint } from "./types";

export const MAX_ENTRIES = 2000;

// Mirrors the hub's statsHistoryCap (server.go) so the client-side rolling
// history the front appends to (on top of the hydrated server history) stays
// bounded the same way.
const STATS_HISTORY_CAP = 300;

// Reconnect backoff: exponential with jitter, capped, reset on a healthy open.
const BACKOFF_BASE = 1000;
const BACKOFF_FACTOR = 2;
const BACKOFF_MAX = 15000;

// Flush cadence used in place of requestAnimationFrame while the document is
// hidden. Browsers throttle background setTimeout (typically to ~1/s) but,
// unlike rAF, never fully suspend it — see the comment on scheduleFlush.
const HIDDEN_FLUSH_INTERVAL_MS = 250;

// wsURL builds the hub WebSocket URL from the current origin. Works behind
// nginx (in-cluster) and behind the vite dev proxy (local).
// view=compact asks for table rows instead of full entries; a hub that predates
// it ignores the parameter and keeps sending full entries.
function wsURL(filter: string): string {
  const proto = location.protocol === "https:" ? "wss:" : "ws:";
  const q = filter ? `&filter=${encodeURIComponent(filter)}` : "";
  return `${proto}//${location.host}/ws?view=compact${q}`;
}

export interface HubState {
  entries: Entry[];
  stats: Stats | null;
  hubRestarted: boolean;
  connected: boolean;
  paused: boolean;
  pausedCount: number;
  setPaused: (p: boolean) => void;
  clear: () => void;
  filterError: string | null;
  truncated: boolean;
  loadOlder: () => void;
  loadingOlder: boolean;
  noMoreHistory: boolean;
  statsHistory: StatsPoint[];
  loadingRange: boolean;
  refreshSnapshot: () => void;
  requestError: string | null;
  olderError: string | null;
}

async function fetchEntries(query: URLSearchParams, signal: AbortSignal): Promise<Entry[]> {
  const response = await fetch(`/api/entries?${query}`, { signal });
  if (!response.ok) {
    const message = response.status === 400 ? (await response.text()).trim() : "";
    throw new Error(message || `Hub returned HTTP ${response.status}.`);
  }
  return (await response.json()) ?? [];
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : "Unable to load entries.";
}

// --- merging corrections ---------------------------------------------------
// The hub republishes corrections as a higher rev of the same (id, seq).
// A row that stops matching is named in the batch's retractions.

// Mirrors the hub's replayHistory limit: a list at least this long may have
// older matches that were never sent.
const HISTORY_REPLAY = 500;

const entryKey = (e: EntryRef) => `${e.seq ?? 0}:${e.id}`;

// Legacy hubs mark HTTP and AppSec corrections without a revision number.
const legacyCorrectionRank = (entry: Entry) =>
  (entry.httpStreamRevision ? 2 : 0) + (entry.appsec ? 1 : 0);

const supersedes = (a: Entry, b: Entry) =>
  ((a.rev ?? 0) - (b.rev ?? 0) || legacyCorrectionRank(a) - legacyCorrectionRank(b)) >= 0;

// mergeEntries is an ordered upsert of a newest-first batch into the
// newest-first list, keyed by (id, seq). Pure: inputs are left untouched.
export function mergeEntries(prev: Entry[], batch: Entry[]): Entry[] {
  const incoming = new Map<string, Entry>();
  for (const e of batch) {
    const seen = incoming.get(entryKey(e));
    if (!seen || !supersedes(seen, e)) incoming.set(entryKey(e), e);
  }
  // A row already on screen keeps its place.
  const kept = prev.map((row) => {
    const key = entryKey(row);
    const e = incoming.get(key);
    if (!e) return row;
    incoming.delete(key);
    return supersedes(e, row) ? e : row;
  });
  // New captures go on top in arrival order; a corrected entry that is not on
  // screen yet goes where its seq belongs.
  const fresh: Entry[] = [];
  const late: Entry[] = [];
  for (const e of incoming.values()) (e.rev ? late : fresh).push(e);
  const next = fresh.concat(kept);
  for (const e of late) {
    const at = next.findIndex((row) => (row.seq ?? 0) < (e.seq ?? 0));
    if (at >= 0) next.splice(at, 0, e);
    // Below the oldest row of a long list it would leave a hole that "load
    // older" pages past; that request returns it, corrected.
    else if (prev.length < HISTORY_REPLAY) next.push(e);
  }
  return next;
}

// Keep newer revisions even if a retraction for an earlier revision arrives.
export function retractEntries(rows: Entry[], retracted: EntryRef[]): Entry[] {
  const gone = new Map<string, number>();
  for (const ref of retracted) {
    const key = entryKey(ref);
    gone.set(key, Math.max(gone.get(key) ?? 0, ref.rev ?? 0));
  }
  return rows.filter((e) => {
    const rev = gone.get(entryKey(e));
    return rev === undefined || (e.rev ?? 0) > rev;
  });
}

// flushUpdater builds the setEntries updater one flush uses: merge this frame's
// batch (already newest-first) and trim to the cap. Factored out of flush() —
// and exported — purely so it can be invoked repeatedly in a test: React treats
// an updater as a pure function of `prev` and may call it more than once for a
// single update, so it must not mutate the captured batch. (This used to end up
// doing `batch.reverse().concat(prev)`, which silently re-ordered the batch
// oldest-first on the second call.)
export function flushUpdater(batch: Entry[], cap: number, removed = new Set<string>()): (prev: Entry[]) => Entry[] {
  return (prev) => {
    const next = removed.size
      ? mergeEntries(prev.filter((e) => !removed.has(e.id)), batch.filter((e) => !removed.has(e.id)))
      : mergeEntries(prev, batch);
    if (next.length > cap) next.length = cap;
    return next;
  };
}

// useHub owns the live connection: it streams entries, keeps a bounded rolling
// buffer, tracks stats, and loads fixed-range and ranked snapshots from REST.
export function useHub(filter: string, range: HistoricalRange | null = null, ranked = false): HubState {
  const useSnapshot = !!range || ranked;
  // Snapshot views still need live header stats. A match-none subscription
  // keeps the WebSocket open without streaming entries into the REST results.
  const liveFilter = useSnapshot ? "protocol == http and protocol != http" : filter;
  const [entryState, setEntryState] = useState<{ entries: Entry[]; truncated: boolean }>({ entries: [], truncated: false });
  const { entries, truncated } = entryState;
  const setEntries = useCallback((update: Entry[] | ((prev: Entry[]) => Entry[])) => {
    setEntryState((prev) => ({ ...prev, entries: typeof update === "function" ? update(prev.entries) : update }));
  }, []);
  const setTruncated = useCallback((value: boolean) => {
    setEntryState((prev) => ({ ...prev, truncated: value }));
  }, []);
  const [stats, setStats] = useState<Stats | null>(null);
  const [restartAt, setRestartAt] = useState<string | null>(null);
  const [connected, setConnected] = useState(false);
  const [paused, setPaused] = useState(false);
  // Entries that arrived while paused, dropped rather than buffered — surfaced
  // as a count so pausing doesn't silently hide how much traffic went by.
  const [pausedCount, setPausedCount] = useState(0);
  const [filterError, setFilterError] = useState<string | null>(null);
  // True once the client-side buffer has evicted an entry for exceeding
  // MAX_ENTRIES, so the UI can say "showing latest N" instead of implying a
  // complete result set.
  const [loadingOlder, setLoadingOlder] = useState(false);
  const [noMoreHistory, setNoMoreHistory] = useState(false);
  const [statsHistory, setStatsHistory] = useState<StatsPoint[]>([]);
  const [loadingRange, setLoadingRange] = useState(useSnapshot);
  const [snapshotRequest, setSnapshotRequest] = useState(0);
  const [requestError, setRequestError] = useState<string | null>(null);
  const [olderError, setOlderError] = useState<string | null>(null);
  const refreshSnapshot = useCallback(() => setSnapshotRequest((count) => count + 1), []);
  // The effective cap live flushes trim to. Starts at MAX_ENTRIES but is
  // raised by loadOlder() so a deliberate "load more history" click doesn't
  // get silently trimmed back away by the next live-traffic flush.
  const capRef = useRef(MAX_ENTRIES);

  // Counter baseline captured on clear(): the header then shows counts "since
  // clear" (server totals minus this) instead of "since hub start". statsRef
  // mirrors stats so clear() can snapshot without re-creating on every update.
  const [baseline, setBaseline] = useState<StatsBaseline | null>(null);
  const statsRef = useRef<Stats | null>(null);

  // Newest seq received, and the one at the last clear(): a later correction
  // of a cleared row must not bring it back.
  const maxSeqRef = useRef(0);
  const clearedSeqRef = useRef(0);

  const wsRef = useRef<WebSocket | null>(null);
  const pausedRef = useRef(paused);
  const restRef = useRef<AbortController | null>(null);
  const historyRef = useRef<AbortController | null>(null);
  const pendingRetractionsRef = useRef<{ revisions: Map<string, number>; overflow: boolean } | null>(null);
  const backoffRef = useRef(BACKOFF_BASE);

  // Coalesce arriving entries: buffer them and flush to state once per animation
  // frame so a burst of messages triggers a single re-render, not one per entry.
  //
  // Chromium-family browsers fully suspend requestAnimationFrame callbacks for a
  // hidden document (backgrounded tab/window) rather than merely throttling them.
  // If a flush were scheduled via rAF right as the tab goes hidden, it would never
  // fire: frameRef.current stays non-null, scheduleFlush's guard keeps early-
  // returning, and entries pile up in bufRef unflushed for as long as the tab
  // stays hidden. setTimeout is throttled but not suspended in the background
  // (browsers cap it to ~1/s), so we fall back to it whenever the document isn't
  // visible and switch back to rAF once it is.
  const bufRef = useRef(new Map<string, Entry>());
  const correctionsRef = useRef(new Map<string, Entry>());
  const bufTruncatedRef = useRef(false);
  const bufferedCapturesRef = useRef(0);
  const bufferedCaptureKeysRef = useRef(new Set<string>());
  const frameRef = useRef<number | null>(null);
  const flushGenerationRef = useRef(0);
  const frameKindRef = useRef<"raf" | "timeout">("raf");

  useLayoutEffect(() => {
    pausedRef.current = paused;
  }, [paused]);

  const cancelScheduledFlush = useCallback(() => {
    flushGenerationRef.current++;
    if (frameRef.current === null) return;
    if (frameKindRef.current === "raf") cancelAnimationFrame(frameRef.current);
    else clearTimeout(frameRef.current);
    frameRef.current = null;
  }, []);

  const resetBuffers = useCallback(() => {
    cancelScheduledFlush();
    bufRef.current.clear();
    correctionsRef.current.clear();
    bufTruncatedRef.current = false;
    bufferedCapturesRef.current = 0;
    bufferedCaptureKeysRef.current.clear();
    capRef.current = MAX_ENTRIES;
  }, [cancelScheduledFlush]);

  const resetEntryState = useCallback(() => {
    setEntries([]);
    setTruncated(false);
    setFilterError(null);
    setNoMoreHistory(false);
    setLoadingOlder(false);
    setRequestError(null);
    setOlderError(null);
  }, [setEntries, setTruncated]);

  const resetEntries = useCallback(() => {
    resetBuffers();
    resetEntryState();
  }, [resetBuffers, resetEntryState]);

  const [previousQuery, setPreviousQuery] = useState({ filter, range, ranked, snapshotRequest });
  if (filter !== previousQuery.filter || range !== previousQuery.range || ranked !== previousQuery.ranked ||
      snapshotRequest !== previousQuery.snapshotRequest) {
    setPreviousQuery({ filter, range, ranked, snapshotRequest });
    resetEntryState();
    setLoadingRange(useSnapshot);
  }

  const scheduleFlush = useCallback(() => {
    if (frameRef.current !== null) return;
    const generation = flushGenerationRef.current;
    const flush = () => {
      if (generation !== flushGenerationRef.current) return;
      frameRef.current = null;
      if (pausedRef.current) return;
      bufferedCapturesRef.current = 0;
      bufferedCaptureKeysRef.current.clear();
      const buf = [...bufRef.current.values(), ...correctionsRef.current.values()].reverse();
      const overflow = bufTruncatedRef.current;
      bufRef.current.clear();
      correctionsRef.current.clear();
      bufTruncatedRef.current = false;
      if (buf.length || overflow) {
        const cap = capRef.current;
        setEntryState((prev) => {
          const next = mergeEntries(prev.entries, buf);
          const truncated = prev.truncated || overflow || next.length > cap;
          if (next.length > cap) next.length = cap;
          return { entries: next, truncated };
        });
      }
    };
    if (document.visibilityState === "hidden") {
      frameKindRef.current = "timeout";
      frameRef.current = setTimeout(flush, HIDDEN_FLUSH_INTERVAL_MS) as unknown as number;
    } else {
      frameKindRef.current = "raf";
      frameRef.current = requestAnimationFrame(flush);
    }
  }, []);

  // Feeds one frame's entries (oldest first) into the flush buffer.
  const receive = useCallback((batch: Entry[], replay = false) => {
    if (pausedRef.current) {
      // A correction is not traffic that went by.
      const captured = batch.filter((e) => !e.rev && !e.httpStreamRevision).length;
      setPausedCount((c) => c + captured);
      return;
    }
    const replayBaseline = maxSeqRef.current;
    for (const e of batch) {
      const seq = e.seq ?? 0;
      if (seq > 0 && seq <= clearedSeqRef.current) continue;
      const key = entryKey(e);
      const correction = Boolean(e.rev || e.httpStreamRevision);
      if (!correction && (!replay || seq === 0 || seq > replayBaseline) && !bufferedCaptureKeysRef.current.has(key)) {
        bufferedCapturesRef.current++;
        bufferedCaptureKeysRef.current.add(key);
        if (bufferedCaptureKeysRef.current.size > MAX_ENTRIES) {
          const oldest = bufferedCaptureKeysRef.current.values().next();
          if (!oldest.done) bufferedCaptureKeysRef.current.delete(oldest.value);
        }
      }
      maxSeqRef.current = Math.max(maxSeqRef.current, seq);
      const buf = correction && !bufRef.current.has(key) ? correctionsRef.current : bufRef.current;
      const previous = buf.get(key);
      if (previous && !supersedes(e, previous)) continue;
      buf.set(key, e);
      if (buf.size > MAX_ENTRIES) {
        const oldest = buf.keys().next();
        if (!oldest.done) buf.delete(oldest.value);
        bufTruncatedRef.current = true;
      }
    }
    scheduleFlush();
  }, [scheduleFlush]);

  const retract = useCallback((retracted: EntryRef[]) => {
    for (const ref of retracted) {
      const pending = pendingRetractionsRef.current;
      if (pending) {
        const key = entryKey(ref);
        if (pending.revisions.size >= MAX_ENTRIES && !pending.revisions.has(key)) pending.overflow = true;
        else pending.revisions.set(key, Math.max(pending.revisions.get(key) ?? 0, ref.rev ?? 0));
      }
    }
    if (pausedRef.current) return;
    for (const ref of retracted) {
      const key = entryKey(ref);
      for (const buf of [bufRef.current, correctionsRef.current]) {
        const entry = buf.get(key);
        if (entry && (entry.rev ?? 0) <= (ref.rev ?? 0)) buf.delete(key);
      }
    }
    setEntries((prev) => retractEntries(prev, retracted));
  }, [setEntries]);

  const connect = useCallback(function connectSocket(filter: string) {
    wsRef.current?.close();
    setConnected(false);
    const ws = new WebSocket(wsURL(filter));
    wsRef.current = ws;
    ws.onopen = () => {
      setConnected(true);
      backoffRef.current = BACKOFF_BASE; // healthy connection resets the backoff
      // Older hubs don't send an instance boundary before replay.
      if (!statsRef.current?.hubStartedAt) maxSeqRef.current = clearedSeqRef.current = 0;
    };
    ws.onerror = (ev) => {
      console.error("hub websocket error", ev);
    };
    ws.onclose = () => {
      if (wsRef.current !== ws) return;
      setConnected(false);
      // exponential backoff + jitter, capped, unless this socket was replaced
      const delay = backoffRef.current + Math.random() * BACKOFF_BASE;
      backoffRef.current = Math.min(backoffRef.current * BACKOFF_FACTOR, BACKOFF_MAX);
      setTimeout(() => {
        if (wsRef.current === ws) connectSocket(filter);
      }, delay);
    };
    ws.onmessage = (ev) => {
      if (wsRef.current !== ws) return;
      if (pausedRef.current) {
        const skipped = skipPausedFrame(ev.data);
        if (skipped !== null) {
          if (pendingRetractionsRef.current) {
            const marker = ',"retracted":';
            const start = ev.data.lastIndexOf(marker);
            if (start !== -1) {
              try { retract(JSON.parse(ev.data.slice(start + marker.length, -1)) as EntryRef[]); } catch { /* malformed frame */ }
            }
          }
          let count = skipped.count;
          if (skipped.replaySeqs) {
            count = skipped.replaySeqs.filter((seq) => seq > maxSeqRef.current).length;
            for (const seq of skipped.replaySeqs) maxSeqRef.current = Math.max(maxSeqRef.current, seq);
          } else if (skipped.maxCaptureSeq !== undefined) {
            maxSeqRef.current = Math.max(maxSeqRef.current, skipped.maxCaptureSeq);
          }
          setPausedCount((c) => c + count);
          return;
        }
      }
      let msg: Envelope;
      try {
        msg = JSON.parse(ev.data);
      } catch {
        return; // ignore a malformed frame rather than throwing in onmessage
      }
      if (msg.type === "stats" && msg.stats) {
        const startedAt = msg.stats.hubStartedAt;
        const previousStart = statsRef.current?.hubStartedAt;
        const restarted = !!startedAt && !!previousStart && startedAt !== previousStart;
        if (restarted) {
          setRestartAt(startedAt);
          setBaseline(null);
          setPausedCount(0);
          maxSeqRef.current = clearedSeqRef.current = 0;
          historyRef.current?.abort();
          restRef.current?.abort();
          if (useSnapshot) {
            refreshSnapshot();
          } else {
            restRef.current = new AbortController();
            resetEntries();
          }
        } else if (!startedAt && previousStart) {
          // A legacy hub cannot confirm this is still the same instance.
          maxSeqRef.current = clearedSeqRef.current = 0;
        }
        statsRef.current = msg.stats;
        setStats(msg.stats);
        const point: StatsPoint = {
          timestamp: new Date().toISOString(),
          entriesPerSec: msg.stats.entriesPerSec,
          totalEntries: msg.stats.totalEntries,
        };
        setStatsHistory((prev) => {
          const next = restarted ? [point] : prev.concat(point);
          if (next.length > STATS_HISTORY_CAP) next.shift();
          return next;
        });
      } else if (msg.type === "entry" && msg.entry) {
        invalidateDetail(msg.entry.id);
        receive([msg.entry]);
      } else if (msg.type === "entryBatch") {
        const invalidated = new Set((msg.entries ?? []).map((e) => e.id));
        for (const id of msg.removedIds ?? []) invalidated.add(id);
        for (const ref of msg.retracted ?? []) invalidated.add(ref.id);
        for (const id of invalidated) invalidateDetail(id);
        if (msg.entries?.length) receive(msg.entries, msg.replaySeqs != null);
        if (msg.retracted?.length) {
          retract(msg.retracted);
        } else if (!pausedRef.current && msg.removedIds?.length) {
          const ids = new Set(msg.removedIds);
          for (const buf of [bufRef.current, correctionsRef.current]) {
            for (const [key, entry] of buf) {
              if (ids.has(entry.id)) buf.delete(key);
            }
          }
          setEntries((previous) => previous.filter((entry) => !ids.has(entry.id)));
        }
      } else if (msg.type === "filterError") {
        setFilterError(msg.error ?? "invalid filter");
      }
    };
  }, [receive, refreshSnapshot, resetEntries, retract, setEntries, useSnapshot]);

  // Hydrate history once from the hub's rolling buffer so a fresh page load
  // shows a trend immediately instead of an empty sparkline that only fills
  // in as live "stats" ticks arrive over the next several minutes.
  useEffect(() => {
    const controller = new AbortController();
    historyRef.current = controller;
    fetch("/api/stats/history", { signal: controller.signal })
      .then((r) => (r.ok ? r.json() : []))
      .then((points: StatsPoint[]) => {
        if (!controller.signal.aborted) setStatsHistory(points);
      })
      .catch(() => {});
    return () => controller.abort();
  }, []);

  useLayoutEffect(() => {
    // An intentional subscription change can replay rows from before Clear.
    // Transport reconnects bypass this effect and retain the sequence cutoff.
    maxSeqRef.current = clearedSeqRef.current = 0;
    connect(liveFilter);
    return () => {
      const ws = wsRef.current;
      wsRef.current = null;
      ws?.close();
      cancelScheduledFlush();
    };
  }, [connect, cancelScheduledFlush, liveFilter]);

  // Keep the scheduled flush mechanism matched to the current visibility
  // state, in both directions: a timeout fallback still pending after the tab
  // comes back to the foreground shouldn't make the user wait out the rest of
  // its (throttled, up to ~1s) interval, and — symmetrically — a rAF still
  // pending right as the tab goes to the background must be migrated to the
  // timeout fallback, since that rAF may never fire once hidden (the whole
  // reason scheduleFlush avoids rAF while hidden in the first place). Either
  // way, cancel and reschedule immediately rather than leaving a stale/stuck
  // timer in place.
  useEffect(() => {
    const onVisibilityChange = () => {
      if (frameRef.current === null) return;
      const wantKind = document.visibilityState === "hidden" ? "timeout" : "raf";
      if (frameKindRef.current === wantKind) return;
      cancelScheduledFlush();
      scheduleFlush();
    };
    document.addEventListener("visibilitychange", onVisibilityChange);
    return () => document.removeEventListener("visibilitychange", onVisibilityChange);
  }, [cancelScheduledFlush, scheduleFlush]);

  // Wraps setPaused so resuming clears the "arrived while paused" count —
  // otherwise it would keep climbing from the previous pause window.
  const togglePause = useCallback((p: boolean) => {
    pausedRef.current = p;
    if (p) {
      cancelScheduledFlush();
      const skipped = bufferedCapturesRef.current;
      bufRef.current.clear();
      correctionsRef.current.clear();
      bufTruncatedRef.current = false;
      bufferedCapturesRef.current = 0;
      bufferedCaptureKeysRef.current.clear();
      if (skipped) setPausedCount((count) => count + skipped);
    } else {
      setPausedCount(0);
    }
    setPaused(p);
  }, [cancelScheduledFlush]);

  // The range and filter identify one REST snapshot. Abort both its first
  // page and any in-flight pagination when the query changes.
  useLayoutEffect(() => {
    const controller = new AbortController();
    restRef.current = controller;
    resetBuffers();

    if (useSnapshot) {
      const q = trafficParams(filter, range, ranked
        ? { limit: "1000", sort: "elapsedMs", order: "desc" }
        : { limit: "1000" });
      fetchEntries(q, controller.signal)
        .then((snapshot) => {
          if (!controller.signal.aborted) setEntries(snapshot);
        })
        .catch((error: unknown) => {
          if (!controller.signal.aborted) setRequestError(errorMessage(error));
        })
        .finally(() => {
          if (!controller.signal.aborted) setLoadingRange(false);
        });
    }

    return () => restRef.current?.abort();
  }, [filter, range, ranked, snapshotRequest, useSnapshot, resetBuffers, setEntries]);

  const clear = useCallback(() => {
    restRef.current?.abort();
    restRef.current = new AbortController();
    setLoadingOlder(false);
    setLoadingRange(false);
    setRequestError(null);
    setOlderError(null);
    bufRef.current.clear();
    correctionsRef.current.clear();
    bufTruncatedRef.current = false;
    bufferedCapturesRef.current = 0;
    bufferedCaptureKeysRef.current.clear();
    cancelScheduledFlush();
    clearedSeqRef.current = maxSeqRef.current;
    setEntries([]);
    setTruncated(false);
    setNoMoreHistory(false);
    capRef.current = MAX_ENTRIES;
    // Reset the header counters too: snapshot the current totals as the new
    // baseline (workers/rate are live and stay untouched).
    const s = statsRef.current;
    setBaseline(s ? { total: s.totalEntries, byProto: { ...s.byProtocol } } : null);
  }, [cancelScheduledFlush, setEntries, setTruncated]);

  // Pages further back than the WS replay/live buffer via the REST history
  // endpoint, anchored on the oldest entry currently shown. Appended results
  // don't get MAX_ENTRIES-trimmed away by the next live flush (capRef is
  // raised to cover them) since the user explicitly asked to see more.
  //
  // Anchors on the entry's Seq (before_seq) when present rather than its id
  // (before): Seq is a plain numeric comparison the hub can apply even once
  // the anchoring entry itself has aged out of the ring buffer, whereas an
  // id-based anchor that's no longer present can't be located at all. Falls
  // back to id for an entry from a hub that predates Seq (seq === 0/absent).
  const loadOlder = useCallback(() => {
    const oldest = entries[entries.length - 1];
    const controller = restRef.current;
    if (ranked || !oldest || loadingOlder || !controller) return;
    setLoadingOlder(true);
    setOlderError(null);
    const retractions = { revisions: new Map<string, number>(), overflow: false };
    pendingRetractionsRef.current = retractions;
    const q = trafficParams(filter, range,
      oldest.seq ? { before_seq: String(oldest.seq), limit: "200" } : { before: oldest.id, limit: "200" }
    );
    fetchEntries(q, controller.signal)
      .then((older) => {
        if (controller.signal.aborted) return;
        if (retractions.overflow) {
          setOlderError("History changed while loading. Please try again.");
          return;
        }
        if (!older.length) {
          setNoMoreHistory(true);
          return;
        }
        capRef.current += older.length;
        // A correction may have delivered one of these already.
        setEntries((cur) => {
          const shown = new Set(cur.map(entryKey));
          return cur.concat(older.filter((e) => !shown.has(entryKey(e)) &&
            (retractions.revisions.get(entryKey(e)) === undefined || (e.rev ?? 0) > retractions.revisions.get(entryKey(e))!)));
        });
      })
      .catch((error: unknown) => {
        if (!controller.signal.aborted) setOlderError(errorMessage(error));
      })
      .finally(() => {
        if (pendingRetractionsRef.current === retractions) pendingRetractionsRef.current = null;
        if (!controller.signal.aborted) setLoadingOlder(false);
      });
  }, [entries, filter, loadingOlder, range, ranked, setEntries]);

  const displayStats = useMemo(() => applyBaseline(stats, baseline), [stats, baseline]);

  return {
    entries,
    stats: displayStats,
    hubRestarted: restartAt !== null && restartAt === stats?.hubStartedAt,
    connected,
    paused,
    pausedCount,
    setPaused: togglePause,
    clear,
    filterError,
    truncated,
    loadOlder,
    loadingOlder,
    noMoreHistory,
    statsHistory,
    loadingRange,
    refreshSnapshot,
    requestError,
    olderError,
  };
}

interface StatsBaseline {
  total: number;
  byProto: Record<string, number>;
}

// applyBaseline subtracts the counts captured at the last clear() so the header
// reads "since clear". Protocols with no traffic since clear drop out; rate and
// workers are live values and pass through unchanged.
function applyBaseline(s: Stats | null, base: StatsBaseline | null): Stats | null {
  if (!s || !base) return s;
  const byProtocol: Record<string, number> = {};
  for (const [p, n] of Object.entries(s.byProtocol)) {
    const d = n - (base.byProto[p] ?? 0);
    if (d > 0) byProtocol[p] = d;
  }
  return { ...s, totalEntries: Math.max(0, s.totalEntries - base.total), byProtocol };
}
