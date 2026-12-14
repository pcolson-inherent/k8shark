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

function stallCaptureRequests() {
  const requests: Array<{ signal: AbortSignal | null | undefined; reply: (response: Response) => void }> = [];
  const fetchWorkers = mockFetch();
  vi.stubGlobal("fetch", (url: string, init?: RequestInit) => {
    if (url !== "/api/workers/capture") return fetchWorkers(url, init);
    return new Promise<Response>((reply) => {
      requests.push({ signal: init?.signal, reply });
    });
  });
  return { requests, fetchWorkers };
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
    act(() => { result.current.setCapturePaused(true); });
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

    act(() => { result.current.setCapturePaused(true); });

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

    act(() => { result.current.setCapturePaused(true); });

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

  it("reconciles a timed-out request with fresh worker observations", async () => {
    mockWorkers = [worker()];
    const { requests } = stallCaptureRequests();
    const { result } = renderHook(() => useWorkers());
    await flush();
    act(() => { result.current.setCapturePaused(true); });

    await act(async () => { vi.advanceTimersByTime(19_999); });
    expect(result.current.command?.status).toBe("sending");
    await act(async () => { vi.advanceTimersByTime(1); });
    expect(requests[0].signal?.aborted).toBe(true);
    expect(result.current.command?.status).toBe("unknown");
    expect(result.current.workers[0].capturePaused).toBe(false);

    mockWorkers = [worker({ capturePaused: true })];
    await act(async () => { vi.advanceTimersByTime(5_000); });
    expect(result.current.command).toEqual({ status: "confirmed", paused: true });
  });

  it("ignores a late response from a timed-out request after a retry", async () => {
    mockWorkers = [worker()];
    const { requests } = stallCaptureRequests();
    const { result } = renderHook(() => useWorkers());
    await flush();
    act(() => { result.current.setCapturePaused(true); });
    await act(async () => { vi.advanceTimersByTime(20_000); });

    act(() => { result.current.setCapturePaused(true); });
    expect(requests).toHaveLength(2);
    await act(async () => { requests[0].reply(new Response(null, { status: 403 })); });
    expect(result.current.command?.status).toBe("sending");
    await act(async () => { requests[1].reply(new Response(JSON.stringify({ sent: 1 }))); });
    expect(result.current.command?.status).toBe("pending");
  });

  it("cancels the send and clears its deadline on unmount", async () => {
    mockWorkers = [worker()];
    const { requests, fetchWorkers } = stallCaptureRequests();
    const { result, unmount } = renderHook(() => useWorkers());
    await flush();
    act(() => { result.current.setCapturePaused(true); });

    const timersBeforeUnmount = vi.getTimerCount();
    unmount();
    expect(requests[0].signal?.aborted).toBe(true);
    expect(vi.getTimerCount()).toBe(timersBeforeUnmount - 2);
    await act(async () => {
      requests[0].reply(new Response(JSON.stringify({ sent: 1 })));
      vi.advanceTimersByTime(20_000);
    });
    expect(fetchWorkers).toHaveBeenCalledTimes(1);
  });
});
