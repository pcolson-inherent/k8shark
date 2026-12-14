import { act, renderHook } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { useWorkers } from "./useWorkers";
import type { WorkerInfo } from "./types";

function worker(overrides: Partial<WorkerInfo> = {}): WorkerInfo {
  return {
    node: "node-1",
    connected: true,
    connectedAt: "2026-01-01T00:00:00Z",
    lastSeen: "2026-01-01T00:00:00Z",
    entries: 100,
    dropped: 0,
    captureLive: true,
    captureTls: false,
    capturePaused: false,
    ringPackets: 0,
    ringDrops: 0,
    flowsEvicted: 0,
    ...overrides,
  };
}

let mockWorkers: WorkerInfo[] = [];

function mockFetch() {
  return vi.fn((url: string, init?: RequestInit) => {
    if (url === "/api/workers") {
      return Promise.resolve({ ok: true, json: () => Promise.resolve(mockWorkers) } as Response);
    }
    if (url === "/api/workers/capture") {
      expect(init?.method).toBe("POST");
      const sent = mockWorkers.filter((worker) => worker.connected).length;
      return Promise.resolve(new Response(JSON.stringify({ sent })));
    }
    return Promise.reject(new Error(`unexpected fetch ${url}`));
  });
}

// Flushes pending microtasks (fetch().then() chains) without relying on
// testing-library's waitFor, which polls via real setTimeout internally and
// so never resolves once fake timers are installed.
async function flush() {
  await act(async () => {
    await Promise.resolve();
    await Promise.resolve();
  });
}

beforeEach(() => {
  vi.useFakeTimers();
});

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

describe("useWorkers pause/resume", () => {
  it("keeps the reported state while workers are catching up", async () => {
    mockWorkers = [worker({ node: "a" }), worker({ node: "b" })];
    vi.stubGlobal("fetch", mockFetch());

    const { result } = renderHook(() => useWorkers());
    await flush();
    act(() => result.current.setCapturePaused(true));
    expect(result.current.command?.status).toBe("sending");
    await flush();

    expect(result.current.command?.status).toBe("pending");
    expect(result.current.workers.map((worker) => worker.capturePaused)).toEqual([false, false]);
  });

  it("resumes trusting polls once the workers actually confirm the change", async () => {
    mockWorkers = [worker({ node: "a" })];
    vi.stubGlobal("fetch", mockFetch());

    const { result } = renderHook(() => useWorkers());
    await flush();
    expect(result.current.workers).toHaveLength(1);

    act(() => result.current.setCapturePaused(true));

    // This time the worker's heartbeat *has* caught up by the next poll.
    mockWorkers = [worker({ node: "a", capturePaused: true })];
    act(() => vi.advanceTimersByTime(5000));
    await flush();
    expect(result.current.workers[0].capturePaused).toBe(true);
    expect(result.current.command?.status).toBe("confirmed");

    // Pending intent should be cleared now — a poll reporting the worker
    // resumed on its own (e.g. another client toggled it) must be trusted,
    // not overridden back to "paused".
    mockWorkers = [worker({ node: "a", capturePaused: false })];
    act(() => vi.advanceTimersByTime(5000));
    await flush();
    expect(result.current.workers[0].capturePaused).toBe(false);
  });

  it("does not treat a disconnected worker as blocking confirmation", async () => {
    mockWorkers = [worker({ node: "a" }), worker({ node: "b", connected: false, capturePaused: false })];
    vi.stubGlobal("fetch", mockFetch());

    const { result } = renderHook(() => useWorkers());
    await flush();
    expect(result.current.workers).toHaveLength(2);

    act(() => result.current.setCapturePaused(true));

    // "a" (the only connected worker) confirms; "b" is disconnected and
    // never will, but must not hold the toggle hostage.
    mockWorkers = [
      worker({ node: "a", capturePaused: true }),
      worker({ node: "b", connected: false, capturePaused: false }),
    ];
    act(() => vi.advanceTimersByTime(5000));
    await flush();

    expect(result.current.command?.status).toBe("confirmed");

    // Now simulate another client resuming "a" — since the pending intent
    // should already be cleared (confirmed on the previous poll), this must
    // be trusted immediately rather than held at the stale "paused" value.
    mockWorkers = [
      worker({ node: "a", capturePaused: false }),
      worker({ node: "b", connected: false, capturePaused: false }),
    ];
    act(() => vi.advanceTimersByTime(5000));
    await flush();
    expect(result.current.workers.find((w) => w.node === "a")?.capturePaused).toBe(false);
  });
});
