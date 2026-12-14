// @vitest-environment jsdom
//
// Regression coverage for the hidden-tab flush freeze: scheduleFlush() in
// useHub.ts used to coalesce incoming entries purely via requestAnimationFrame.
// Chromium-family browsers fully suspend rAF callbacks for a hidden document
// (not merely throttle them), so once a flush was scheduled while the tab was
// hidden it would never fire — entries piled up in the internal buffer and the
// traffic table froze until (sometimes never, in practice) the tab regained
// visibility. See useHub.ts's scheduleFlush comment for the fix: fall back to
// setTimeout while hidden, and catch up immediately via a visibilitychange
// listener once the tab is visible again.
//
// This test drives useHub with a fully-controlled fake WebSocket and a fake
// requestAnimationFrame that only ever *captures* its callback (it is never
// auto-invoked), which deterministically reproduces "the browser suspended
// rAF because the document is hidden" without relying on real browser timing.
import { act } from "react-dom/test-utils";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { flushUpdater, MAX_ENTRIES, mergeEntries, retractEntries, useHub, type HubState } from "./useHub";
import type { Entry, Envelope, Stats } from "./types";

class FakeWebSocket {
  static OPEN = 1;
  static CLOSED = 3;
  static instances: FakeWebSocket[] = [];

  readyState = FakeWebSocket.OPEN;
  onopen: (() => void) | null = null;
  onclose: (() => void) | null = null;
  onerror: ((ev: unknown) => void) | null = null;
  onmessage: ((ev: { data: string }) => void) | null = null;

  constructor(public url: string) {
    FakeWebSocket.instances.push(this);
  }

  send() {}
  close() {
    this.readyState = FakeWebSocket.CLOSED;
  }

  emit(msg: Envelope) {
    this.onmessage?.({ data: JSON.stringify(msg) });
  }
}

function fakeEntry(id: string): Entry {
  return {
    id,
    protocol: "http",
    timestamp: new Date().toISOString(),
    elapsedMs: 1,
    node: "n1",
    src: { ip: "10.0.0.1", port: 1234 },
    dst: { ip: "10.0.0.2", port: 80 },
    request: {},
    response: {},
    status: "success",
    statusCode: 200,
  };
}

function setVisibility(state: "visible" | "hidden") {
  Object.defineProperty(document, "visibilityState", {
    value: state,
    configurable: true,
  });
}

describe("useHub", () => {
  let container: HTMLDivElement;
  let root: Root;
  let latest: HubState | null;
  let rafCallbacks: FrameRequestCallback[];
  let rafStub: ReturnType<typeof vi.fn>;
  let cafStub: ReturnType<typeof vi.fn>;

  function Harness({ filter = "" }: { filter?: string }) {
    latest = useHub(filter);
    return null;
  }

  beforeEach(() => {
    vi.useFakeTimers();
    setVisibility("visible");
    FakeWebSocket.instances = [];
    vi.stubGlobal("WebSocket", FakeWebSocket);

    rafCallbacks = [];
    rafStub = vi.fn((cb: FrameRequestCallback) => {
      rafCallbacks.push(cb);
      return rafCallbacks.length;
    });
    cafStub = vi.fn();
    vi.stubGlobal("requestAnimationFrame", rafStub);
    vi.stubGlobal("cancelAnimationFrame", cafStub);

    container = document.createElement("div");
    document.body.appendChild(container);
    root = createRoot(container);
    latest = null;

    act(() => {
      root.render(<Harness />);
    });
  });

  afterEach(() => {
    act(() => {
      root.unmount();
    });
    container.remove();
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  it("flushes buffered entries via setTimeout while the document is hidden, never touching rAF", () => {
    setVisibility("hidden");
    const ws = FakeWebSocket.instances[0];

    act(() => {
      ws.emit({ type: "entry", entry: fakeEntry("e1") });
      ws.emit({ type: "entry", entry: fakeEntry("e2") });
      ws.emit({ type: "entry", entry: fakeEntry("e3") });
    });

    // Buffered but not yet flushed into React state.
    expect(latest?.entries).toHaveLength(0);
    // Old buggy behavior would have scheduled via requestAnimationFrame here;
    // the fix must not, since a hidden document may suspend it indefinitely.
    expect(rafStub).not.toHaveBeenCalled();

    act(() => {
      vi.advanceTimersByTime(1000);
    });

    expect(latest?.entries.map((e) => e.id)).toEqual(["e3", "e2", "e1"]);
  });

  it("still coalesces via requestAnimationFrame while the document is visible", () => {
    const ws = FakeWebSocket.instances[0];

    act(() => {
      ws.emit({ type: "entry", entry: fakeEntry("e1") });
    });

    expect(rafStub).toHaveBeenCalledTimes(1);
    expect(latest?.entries).toHaveLength(0);

    act(() => {
      rafCallbacks[0](0);
    });

    expect(latest?.entries.map((e) => e.id)).toEqual(["e1"]);
  });

  it.each(["visible", "hidden"] as const)("drops pending %s batches at pause and accepts later arrivals", (visibility) => {
    const ws = FakeWebSocket.instances[0];
    act(() => ws.emit({ type: "entry", entry: fakeEntry("stable") }));
    act(() => rafCallbacks[0](0));
    setVisibility(visibility);
    act(() => ws.emit({ type: "entryBatch", entries: [fakeEntry("pending"), { ...fakeEntry("stable"), rev: 1 }] }));
    const pendingFrame = rafCallbacks[1];
    act(() => latest?.setPaused(true));
    act(() => {
      if (pendingFrame) pendingFrame(0);
      vi.advanceTimersByTime(1000);
    });
    expect(latest?.entries.map((e) => e.id)).toEqual(["stable"]);
    expect(latest?.pausedCount).toBe(1);
    act(() => latest?.setPaused(false));
    setVisibility("visible");
    act(() => ws.emit({ type: "entry", entry: fakeEntry("new") }));
    act(() => rafCallbacks[rafCallbacks.length - 1](0));
    expect(latest?.entries.map((e) => e.id)).toEqual(["new", "stable"]);
  });

  it.each(["visible", "hidden"] as const)("counts only new buffered captures after clear and reconnect in %s mode", (visibility) => {
    const stats: Stats = { hubStartedAt: "2026-01-01T10:00:00Z", totalEntries: 3, entriesPerSec: 0,
      workers: 1, byProtocol: {}, byStatus: {}, broadcastDropped: 0 };
    const row = (seq: number, rev = 0) => ({ ...fakeEntry(`row-${seq}`), seq, rev });
    const first = FakeWebSocket.instances[0];
    act(() => { first.onopen?.(); first.emit({ type: "stats", stats }); first.emit({ type: "entryBatch", entries: [row(1), row(2)] }); });
    act(() => rafCallbacks[0](0));
    act(() => latest?.clear());
    act(() => first.emit({ type: "entry", entry: row(3) }));
    act(() => rafCallbacks[1](0));
    act(() => first.onclose?.());
    act(() => vi.advanceTimersByTime(2_000));
    const reconnect = FakeWebSocket.instances[1];
    setVisibility(visibility);
    act(() => {
      reconnect.onopen?.();
      reconnect.emit({ type: "stats", stats });
      reconnect.emit({ type: "entryBatch", replaySeqs: [1, 3, 4], entries: [row(1), row(2, 1), row(3), row(3, 1), row(4), row(4)] });
    });
    act(() => latest?.setPaused(true));
    act(() => { vi.advanceTimersByTime(1000); rafCallbacks[rafCallbacks.length - 1]?.(0); });
    expect(latest?.entries.map((entry) => entry.seq)).toEqual([3]);
    expect(latest?.pausedCount).toBe(1);
  });

  it.each(["visible", "hidden"] as const)("counts out-of-order live captures once before pause in %s mode", (visibility) => {
    const ws = FakeWebSocket.instances[0];
    const row = (seq: number, rev = 0) => ({ ...fakeEntry(`row-${seq}`), seq, rev });
    setVisibility(visibility);
    act(() => ws.emit({ type: "entryBatch", entries: [row(3), row(2), row(2), row(2, 1)] }));
    act(() => latest?.setPaused(true));
    expect(latest?.pausedCount).toBe(2);
    expect(latest?.entries).toEqual([]);
  });

  it("marks truncation only when a merged row or staging buffer is dropped", () => {
    const ws = FakeWebSocket.instances[0];
    const rows = Array.from({ length: MAX_ENTRIES }, (_, i) => ({ ...fakeEntry(`row-${i}`), seq: i + 1 }));
    const flush = () => act(() => rafCallbacks[rafCallbacks.length - 1](0));
    act(() => ws.emit({ type: "entryBatch", entries: rows }));
    flush();
    expect(latest?.truncated).toBe(false);
    act(() => ws.emit({ type: "entryBatch", entries: [rows[0], { ...rows[1], rev: 1 }] }));
    flush();
    expect(latest?.truncated).toBe(false);
    act(() => ws.emit({ type: "entry", entry: { ...fakeEntry("new"), seq: MAX_ENTRIES + 1 } }));
    flush();
    expect(latest?.truncated).toBe(true);
  });

  it("uses the preceding queued flush when deciding whether rows were truncated", () => {
    const ws = FakeWebSocket.instances[0];
    const rows = Array.from({ length: MAX_ENTRIES }, (_, i) => ({ ...fakeEntry(`queued-${i}`), seq: i + 1 }));
    act(() => {
      ws.emit({ type: "entryBatch", entries: rows });
      rafCallbacks[rafCallbacks.length - 1](0);
      ws.emit({ type: "entry", entry: { ...fakeEntry("overflow"), seq: MAX_ENTRIES + 1 } });
      rafCallbacks[rafCallbacks.length - 1](0);
    });
    expect(latest?.entries).toHaveLength(MAX_ENTRIES);
    expect(latest?.truncated).toBe(true);
  });

  it("does not replay a pending batch after clear or a filter change", () => {
    const ws = FakeWebSocket.instances[0];
    act(() => ws.emit({ type: "entry", entry: fakeEntry("cleared") }));
    const stale = rafCallbacks[0];
    act(() => latest?.clear());
    act(() => stale(0));
    expect(latest?.entries).toEqual([]);
    act(() => ws.emit({ type: "entry", entry: fakeEntry("old-filter") }));
    const oldFilter = rafCallbacks[1];
    act(() => root.render(<Harness filter="protocol == dns" />));
    act(() => oldFilter(0));
    expect(latest?.entries).toEqual([]);
  });

  it("preserves live state on a browser reconnect and replaces it on a confirmed hub restart", () => {
    const firstStart = "2026-01-01T10:00:00Z";
    const stats = (hubStartedAt: string, totalEntries: number): Stats => ({
      hubStartedAt, totalEntries, entriesPerSec: 0, workers: 1, byProtocol: {}, byStatus: {}, broadcastDropped: 0,
    });
    const ws = FakeWebSocket.instances[0];
    act(() => {
      ws.onopen?.();
      ws.emit({ type: "stats", stats: stats(firstStart, 30) });
    });
    act(() => latest?.clear());
    act(() => ws.emit({ type: "entry", entry: { ...fakeEntry("old"), seq: 31 } }));
    act(() => rafCallbacks[0](0));

    act(() => ws.onclose?.());
    expect(latest?.hubRestarted).toBe(false);
    act(() => vi.advanceTimersByTime(2_000));
    const reconnect = FakeWebSocket.instances[1];
    act(() => {
      reconnect.onopen?.();
      reconnect.emit({ type: "stats", stats: stats(firstStart, 31) });
    });
    expect(latest?.hubRestarted).toBe(false);
    expect(latest?.stats?.totalEntries).toBe(1);
    expect(latest?.entries.map((e) => e.id)).toEqual(["old"]);

    act(() => reconnect.emit({ type: "entry", entry: { ...fakeEntry("old-buffered"), seq: 32 } }));
    act(() => reconnect.onclose?.());
    act(() => vi.advanceTimersByTime(2_000));
    const restarted = FakeWebSocket.instances[2];
    act(() => {
      restarted.onopen?.();
      restarted.emit({ type: "stats", stats: stats("2026-01-01T10:02:00Z", 1) });
      restarted.emit({ type: "entry", entry: { ...fakeEntry("new-replay"), seq: 1 } });
    });
    expect(cafStub).toHaveBeenCalledWith(2);
    act(() => rafCallbacks[2](0));
    expect(latest?.hubRestarted).toBe(true);
    expect(latest?.stats?.totalEntries).toBe(1);
    expect(latest?.statsHistory.map((point) => point.totalEntries)).toEqual([1]);
    expect(latest?.entries.map((e) => e.id)).toEqual(["new-replay"]);
  });

  it("treats an entryBatch frame as its entries in order, through the same buffer path", () => {
    const ws = FakeWebSocket.instances[0];

    act(() => {
      ws.emit({
        type: "entryBatch",
        entries: [fakeEntry("b1"), fakeEntry("b2"), fakeEntry("b3")],
      });
    });

    // Buffered like individual frames, not yet flushed into React state.
    expect(latest?.entries).toHaveLength(0);

    act(() => {
      rafCallbacks[0](0);
    });

    // Newest first after flush, so the batch's oldest ends up last.
    expect(latest?.entries.map((e) => e.id)).toEqual(["b3", "b2", "b1"]);
  });

  it("applies the Clear cutoff to reconnects but not a new subscription", () => {
    const stats: Stats = {
      hubStartedAt: "2026-01-01T10:00:00Z", totalEntries: 1, entriesPerSec: 0,
      workers: 1, byProtocol: {}, byStatus: {}, broadcastDropped: 0,
    };
    const original = { ...fakeEntry("row"), seq: 1 };
    const corrected = { ...original, rev: 1 };
    const flush = () => act(() => rafCallbacks[rafCallbacks.length - 1](0));
    const connect = (socket: FakeWebSocket) => {
      socket.onopen?.();
      socket.emit({ type: "stats", stats });
    };
    const first = FakeWebSocket.instances[0];
    act(() => {
      connect(first);
      first.emit({ type: "entry", entry: original });
    });
    flush();
    act(() => latest?.clear());
    act(() => first.onclose?.());
    act(() => vi.advanceTimersByTime(2_000));
    const reconnect = FakeWebSocket.instances[1];
    act(() => {
      connect(reconnect);
      reconnect.emit({ type: "entry", entry: corrected });
    });
    flush();
    expect(latest?.entries).toEqual([]);

    act(() => root.render(<Harness filter="protocol == http" />));
    const newQuery = FakeWebSocket.instances[2];
    act(() => {
      connect(newQuery);
      newQuery.emit({ type: "entry", entry: corrected });
    });
    flush();
    expect(latest?.entries).toEqual([corrected]);
  });

  it("keeps ordinary replay behind Clear while accepting new and legacy rows", () => {
    const ws = FakeWebSocket.instances[0];
    const row = (id: string, seq?: number, rev?: number) => ({ ...fakeEntry(id), seq, rev });
    act(() => ws.emit({ type: "entryBatch", entries: [row("old", 1), row("corrected", 2)] }));
    act(() => rafCallbacks[rafCallbacks.length - 1](0));
    act(() => latest?.clear());
    act(() => ws.emit({ type: "entryBatch", entries: [row("old", 1), row("corrected", 2, 1), row("new", 3), row("legacy")] }));
    act(() => rafCallbacks[rafCallbacks.length - 1](0));
    expect(latest?.entries.map((e) => e.id)).toEqual(["legacy", "new"]);
  });

  it("counts overlapping compact replays only once while paused", () => {
    const ws = FakeWebSocket.instances[0];
    act(() => ws.emit({ type: "entry", entry: { ...fakeEntry("seen"), seq: 10 } }));
    act(() => rafCallbacks[rafCallbacks.length - 1](0));
    act(() => latest?.setPaused(true));
    const frame = (seqs: number[]) => ws.onmessage?.({ data: `{"type":"entryBatch","count":${seqs.length},"replaySeqs":[${seqs}],"entries":[]}` });
    act(() => { frame([9, 10, 11]); frame([9, 10, 11, 12]); });
    expect(latest?.pausedCount).toBe(2);
    act(() => ws.onmessage?.({ data: '{"type":"entryBatch","count":1,"captures":0,"replaySeqs":[],"entries":[]}' }));
    expect(latest?.pausedCount).toBe(2);
    act(() => ws.onmessage?.({ data: '{"type":"entryBatch","count":1,"maxCaptureSeq":13,"entries":[]}' }));
    act(() => frame([10, 11, 12, 13]));
    expect(latest?.pausedCount).toBe(3);
  });

  it("does not append a stale history row after a retraction", async () => {
    let resolvePage!: (value: { ok: boolean; json: () => Promise<Entry[]> }) => void;
    vi.stubGlobal("fetch", vi.fn(() => new Promise((resolve) => { resolvePage = resolve; })));
    const ws = FakeWebSocket.instances[0];
    const row = (id: string, seq: number, rev = 0) => ({ ...fakeEntry(id), seq, rev });
    act(() => ws.emit({ type: "entry", entry: row("anchor", 10) }));
    act(() => rafCallbacks[rafCallbacks.length - 1](0));
    act(() => latest?.loadOlder());
    act(() => ws.emit({ type: "entryBatch", retracted: [{ id: "old", seq: 1, rev: 2 }] }));
    await act(async () => { resolvePage({ ok: true, json: async () => [row("old", 1, 1), row("old", 1, 3), row("other", 2)] }); });
    expect(latest?.entries.map((e) => e.id)).toEqual(["anchor", "old", "other"]);
  });

  it("records paused retractions for history including IDs with brackets", async () => {
    let resolvePage!: (value: { ok: boolean; json: () => Promise<Entry[]> }) => void;
    vi.stubGlobal("fetch", vi.fn(() => new Promise((resolve) => { resolvePage = resolve; })));
    const ws = FakeWebSocket.instances[0];
    const row = (id: string, seq: number, rev = 0) => ({ ...fakeEntry(id), seq, rev });
    act(() => ws.emit({ type: "entry", entry: row("anchor", 10) }));
    act(() => rafCallbacks[rafCallbacks.length - 1](0));
    act(() => latest?.loadOlder());
    act(() => latest?.setPaused(true));
    act(() => ws.onmessage?.({ data: JSON.stringify({ type: "entryBatch", count: 0, maxCaptureSeq: 0, entries: [], removedIds: ["old]id"], retracted: [{ id: "old]id", seq: 1, rev: 2 }] }) }));
    await act(async () => { resolvePage({ ok: true, json: async () => [row("old]id", 1, 1), row("other", 2)] }); });
    expect(latest?.entries.map((e) => e.id)).toEqual(["anchor", "other"]);
  });

  it("discards history when its scope changes before the response", async () => {
    let resolvePage!: (value: { ok: boolean; json: () => Promise<Entry[]> }) => void;
    vi.stubGlobal("fetch", vi.fn(() => new Promise((resolve) => { resolvePage = resolve; })));
    const ws = FakeWebSocket.instances[0];
    act(() => ws.emit({ type: "entry", entry: { ...fakeEntry("anchor"), seq: 10 } }));
    act(() => rafCallbacks[rafCallbacks.length - 1](0));
    act(() => latest?.loadOlder());
    act(() => root.render(<Harness filter="protocol == http" />));
    await act(async () => { resolvePage({ ok: true, json: async () => [{ ...fakeEntry("stale"), seq: 1 }] }); });
    expect(latest?.entries.some((entry) => entry.id === "stale")).toBe(false);
  });

  it("reconnects with the current filter when the subscription changes during backoff", () => {
    const first = FakeWebSocket.instances[0];
    act(() => first.onclose?.());

    const filter = "protocol == http";
    act(() => root.render(<Harness filter={filter} />));
    const filtered = FakeWebSocket.instances[1];
    expect(new URL(filtered.url).searchParams.get("filter")).toBe(filter);

    act(() => vi.advanceTimersByTime(2_000));
    expect(FakeWebSocket.instances).toHaveLength(2);

    act(() => filtered.onclose?.());
    act(() => vi.advanceTimersByTime(3_000));
    expect(FakeWebSocket.instances).toHaveLength(3);
    expect(FakeWebSocket.instances[2].url).toBe(filtered.url);
  });

  it("upserts a correction in place, retracts rows, and keeps cleared rows cleared", () => {
    const ws = FakeWebSocket.instances[0];
    const at = (id: string, seq: number, rev?: number): Entry => ({ ...fakeEntry(id), seq, rev });
    const flush = () => act(() => rafCallbacks[rafCallbacks.length - 1](0));
    const rows = () => latest?.entries.map((e) => `${e.id}/${e.rev ?? 0}`);

    act(() => ws.emit({ type: "entryBatch", entries: [at("a", 1), at("b", 2), at("c", 3)] }));
    flush();
    act(() => ws.emit({ type: "entryBatch", entries: [at("b", 2, 1)] }));
    flush();
    expect(rows()).toEqual(["c/0", "b/1", "a/0"]);

    act(() => ws.emit({ type: "entryBatch", retracted: [{ id: "b", seq: 2, rev: 2 }], removedIds: ["b"] }));
    expect(rows()).toEqual(["c/0", "a/0"]);

    // Retraction also reaches an entry still waiting for its flush.
    act(() => ws.emit({
      type: "entryBatch",
      entries: [at("d", 4), at("c", 3, 2)],
      retracted: [{ id: "d", seq: 4, rev: 1 }, { id: "c", seq: 3, rev: 1 }],
      removedIds: ["d", "c"],
    }));
    flush();
    expect(rows()).toEqual(["c/2", "a/0"]);

    act(() => ws.emit({ type: "entryBatch", removedIds: ["c"] }));
    flush();
    expect(rows()).toEqual(["a/0"]);

    act(() => latest?.clear());
    act(() => ws.emit({ type: "entryBatch", entries: [at("a", 1, 1), at("e", 5)] }));
    flush();
    expect(rows()).toEqual(["e/0"]);
  });

  it("does not count corrections as entries that arrived while paused", () => {
    const ws = FakeWebSocket.instances[0];
    act(() => latest?.setPaused(true));
    act(() => ws.emit({ type: "entryBatch", entries: [fakeEntry("a"), { ...fakeEntry("b"), rev: 1 }] }));
    expect(latest?.pausedCount).toBe(1);
  });

  it("trims a burst before flush while retaining the latest revision", () => {
    const ws = FakeWebSocket.instances[0];
    const entries = Array.from({ length: MAX_ENTRIES + 2 }, (_, index) => ({
      ...fakeEntry(`burst-${index}`), seq: index + 1,
    }));
    const last = entries[entries.length - 1];
    act(() => {
      ws.emit({ type: "entryBatch", entries });
      ws.emit({ type: "entryBatch", entries: [{ ...last, rev: 2 }, { ...last, rev: 1 }] });
      ws.emit({ type: "entryBatch", entries: [{ ...entries[0], rev: 1 }] });
      ws.emit({ type: "entryBatch", retracted: [{ id: last.id, seq: last.seq, rev: 1 }] });
    });
    expect(rafStub).toHaveBeenCalledTimes(1);
    act(() => rafCallbacks[0](0));
    expect(latest?.entries).toHaveLength(MAX_ENTRIES);
    expect(latest?.entries[0]).toMatchObject({ id: last.id, rev: 2 });
    expect(latest?.entries[MAX_ENTRIES - 1]?.id).toBe("burst-2");
    expect(latest?.truncated).toBe(true);
  });

  it("migrates a rAF flush already pending when the tab goes hidden to the timeout fallback, instead of leaving it stuck", () => {
    const ws = FakeWebSocket.instances[0];

    // Entry arrives while visible -> schedules via rAF, exactly as continuous
    // live traffic would (there's essentially always a flush in flight).
    act(() => {
      ws.emit({ type: "entry", entry: fakeEntry("e1") });
    });
    expect(rafStub).toHaveBeenCalledTimes(1);

    // Tab is backgrounded before that rAF ever fires — the scenario the whole
    // fix exists for. Without migrating the pending rAF, it would simply never
    // run once the document is hidden (rAF is suspended, not just throttled),
    // and entries would pile up in bufRef forever.
    setVisibility("hidden");
    act(() => {
      document.dispatchEvent(new Event("visibilitychange"));
    });

    // The stale rAF was cancelled and replaced by a timeout fallback.
    expect(cafStub).toHaveBeenCalledTimes(1);
    expect(rafStub).toHaveBeenCalledTimes(1); // no second rAF scheduled

    act(() => {
      vi.advanceTimersByTime(1000);
    });

    expect(latest?.entries.map((e) => e.id)).toEqual(["e1"]);
  });

  it("catches up immediately on visibilitychange instead of waiting out the background timer", () => {
    setVisibility("hidden");
    const ws = FakeWebSocket.instances[0];

    act(() => {
      ws.emit({ type: "entry", entry: fakeEntry("e1") });
    });
    expect(latest?.entries).toHaveLength(0);
    expect(rafStub).not.toHaveBeenCalled();

    // Tab is foregrounded again before the hidden-mode timeout has fired.
    setVisibility("visible");
    act(() => {
      document.dispatchEvent(new Event("visibilitychange"));
    });

    // The pending background timeout was cancelled and replaced by rAF.
    expect(rafStub).toHaveBeenCalledTimes(1);

    act(() => {
      rafCallbacks[0](0);
    });
    expect(latest?.entries.map((e) => e.id)).toEqual(["e1"]);
  });
});

// Regression coverage for the flush updater's purity. The buffered batch used
// to be reversed *inside* the setEntries updater (`buf.reverse().concat(prev)`),
// which mutates buf in place. React treats an updater as a pure function of
// `prev` and is free to invoke it more than once for a single update — which is
// exactly what <StrictMode> (main.tsx wraps the whole app in it) does in
// development — so the second invocation un-reversed the batch and committed a
// whole frame's worth of entries oldest-first.
//
// Driven against flushUpdater directly rather than through <StrictMode>: which
// updates React chooses to replay is a version- and scheduling-dependent
// implementation detail, so a StrictMode render is not a test that reliably
// fails when the mutation comes back. Calling the updater twice is.
describe("useHub flush updater", () => {
  it("yields the same newest-first order however many times it is invoked", () => {
    // flush() hands the updater a batch that is already newest-first.
    const batch = [fakeEntry("s3"), fakeEntry("s2"), fakeEntry("s1")];
    const update = flushUpdater(batch, 100);

    const first = update([]);
    const second = update([]);

    expect(first.map((e) => e.id)).toEqual(["s3", "s2", "s1"]);
    expect(second.map((e) => e.id)).toEqual(["s3", "s2", "s1"]);
    // ...and the batch itself is untouched, so a third caller sees it intact.
    expect(batch.map((e) => e.id)).toEqual(["s3", "s2", "s1"]);
  });

  it("prepends to the existing buffer and trims to the cap, newest kept", () => {
    const update = flushUpdater([fakeEntry("new2"), fakeEntry("new1")], 3);
    const next = update([fakeEntry("old1"), fakeEntry("old2"), fakeEntry("old3")]);
    expect(next.map((e) => e.id)).toEqual(["new2", "new1", "old1"]);
  });

  it("replaces a row in place and keeps a verdict if the original arrives late", () => {
    const original = fakeEntry("original");
    const corrected: Entry = {
      ...original,
      appsec: { action: "ban", httpStatus: 403, checkedAt: original.timestamp },
    };
    const first = fakeEntry("first");
    expect(flushUpdater([corrected], 2)([first, original])).toEqual([first, corrected]);
    expect(flushUpdater([original], 2)([first, corrected])).toEqual([first, corrected]);
    expect(flushUpdater([corrected, original], 2)([])).toEqual([corrected]);
  });

  it("replaces a completed HTTP stream in place or removes it from an open-only view", () => {
    const open = fakeEntry("stream");
    const final = { ...open, httpStreamRevision: true, elapsedMs: 1200 };
    const another = fakeEntry("another");
    expect(flushUpdater([final, open], 5)([another, open])).toEqual([another, final]);
    expect(flushUpdater([open], 5)([another, final])).toEqual([another, final]);
    expect(flushUpdater([open], 5, new Set([open.id]))([another, open])).toEqual([another]);
  });
});

describe("useHub correction merge", () => {
  const at = (seq: number, rev?: number, name?: string): Entry => ({
    ...fakeEntry(`e${seq}`),
    seq,
    rev,
    src: { ip: "10.0.0.1", port: 1, name },
  });
  const ids = (rows: Entry[]) => rows.map((e) => `${e.seq}/${e.rev ?? 0}`);

  it("applies any corrected field, and never regresses to an older revision", () => {
    const corrected = at(2, 1, "cart");
    const rows = mergeEntries([at(3), at(2), at(1)], [corrected]);
    expect(ids(rows)).toEqual(["3/0", "2/1", "1/0"]);
    expect(rows[1].src.name).toBe("cart");
    expect(mergeEntries(rows, [at(2)])[1]).toBe(corrected);
    // Both in one batch, either order.
    expect(ids(mergeEntries([], [corrected, at(2)]))).toEqual(["2/1"]);
    expect(ids(mergeEntries([], [at(2), corrected]))).toEqual(["2/1"]);
  });

  it("inserts a newly matching correction by seq", () => {
    expect(ids(mergeEntries([at(5), at(3)], [at(4, 1)]))).toEqual(["5/0", "4/1", "3/0"]);
    expect(ids(mergeEntries([at(5), at(3)], [at(6), at(2, 1)]))).toEqual(["6/0", "5/0", "3/0", "2/1"]);
  });

  it("leaves a correction older than a long list to history paging", () => {
    const long = Array.from({ length: 500 }, (_, i) => at(1000 - i));
    expect(mergeEntries(long, [at(2, 1)])).toHaveLength(500);
  });

  it("keeps an entry of the same id and another seq apart", () => {
    const newer: Entry = { ...at(9), id: "e2" };
    expect(ids(mergeEntries([newer, at(2)], [at(2, 1)]))).toEqual(["9/0", "2/1"]);
  });

  it("retracts only revisions up to the one named", () => {
    const rows = [at(3, 2), at(2, 1), at(1)];
    expect(ids(retractEntries(rows, [{ id: "e3", seq: 3, rev: 1 }, { id: "e2", seq: 2, rev: 2 }]))).toEqual([
      "3/2",
      "1/0",
    ]);
  });
});
