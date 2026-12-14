import { act, renderHook } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { useTimelineCoverage } from "./useTimelineCoverage";

const since = "2026-01-01T12:00:00Z";
const until = "2026-01-01T12:15:00Z";
const report = { series: [] };

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

it("lets a slow coverage request finish and keeps polling through failures", async () => {
  vi.useFakeTimers();
  const request = vi.fn()
    .mockImplementationOnce(() => new Promise<Response>((resolve) => {
      setTimeout(() => resolve(Response.json(report)), 11_000);
    }))
    .mockRejectedValueOnce(new Error("network error"))
    .mockImplementation(async () => Response.json(report));
  vi.stubGlobal("fetch", request);
  const { result } = renderHook(() => useTimelineCoverage(since, until));

  await act(() => vi.advanceTimersByTimeAsync(10_000));
  expect(request).toHaveBeenCalledTimes(1);
  expect(result.current).toBeNull();
  await act(() => vi.advanceTimersByTimeAsync(1_000));
  expect(result.current).toEqual({ kind: "loaded", report });

  await act(() => vi.advanceTimersByTimeAsync(9_000));
  expect(result.current).toEqual({ kind: "error" });
  await act(() => vi.advanceTimersByTimeAsync(10_000));
  expect(request).toHaveBeenCalledTimes(3);
  expect(result.current).toEqual({ kind: "loaded", report });
});

it("aborts pending coverage on scope change, close and unmount", async () => {
  vi.useFakeTimers();
  const requests: { signal: AbortSignal; resolve: (response: Response) => void }[] = [];
  vi.stubGlobal("fetch", vi.fn((_url: string, { signal }: { signal: AbortSignal }) =>
    new Promise<Response>((resolve) => requests.push({ signal, resolve }))));
  const { result, rerender, unmount } = renderHook(
    ({ start, end }: { start: string | undefined; end: string }) => useTimelineCoverage(start, end),
    { initialProps: { start: since as string | undefined, end: until } },
  );
  const newEnd = "2026-01-01T12:20:00Z";
  rerender({ start: since, end: newEnd });
  expect(requests[0].signal.aborted).toBe(true);
  await act(async () => requests[0].resolve(Response.json(report)));
  expect(result.current).toBeNull();

  rerender({ start: undefined, end: newEnd });
  expect(requests[1].signal.aborted).toBe(true);
  await act(() => vi.advanceTimersByTimeAsync(10_000));
  expect(requests).toHaveLength(2);

  rerender({ start: since, end: newEnd });
  unmount();
  expect(requests[2].signal.aborted).toBe(true);
  await act(() => vi.advanceTimersByTimeAsync(10_000));
  expect(requests).toHaveLength(3);
});

it.each(["headers", "body"])("times out stalled coverage %s, recovers and ignores late results", async (stage) => {
  vi.useFakeTimers();
  let finish!: (value: Response) => void;
  let finishBody!: (value: unknown) => void;
  const stalled = stage === "headers"
    ? new Promise<Response>((resolve) => { finish = resolve; })
    : Promise.resolve({ ok: true, json: () => new Promise((resolve) => { finishBody = resolve; }) } as Response);
  const request = vi.fn()
    .mockResolvedValueOnce(Response.json(report))
    .mockReturnValueOnce(stalled)
    .mockResolvedValueOnce(new Response(null, { status: 503 }))
    .mockResolvedValue(Response.json(report));
  vi.stubGlobal("fetch", request);
  const { result } = renderHook(() => useTimelineCoverage(since, until));
  await act(async () => {});
  await act(() => vi.advanceTimersByTimeAsync(10_000));
  const signal = request.mock.calls[1][1].signal as AbortSignal;
  await act(() => vi.advanceTimersByTimeAsync(31_000));
  expect(signal.aborted).toBe(true);
  expect(result.current).toEqual({ kind: "error" });
  await act(() => vi.advanceTimersByTimeAsync(10_000));
  expect(result.current).toEqual({ kind: "unconfigured" });
  await act(() => vi.advanceTimersByTimeAsync(10_000));
  expect(result.current).toEqual({ kind: "loaded", report });
  await act(async () => {
    if (stage === "headers") finish(Response.json({ series: [{ source: "obsolete" }] }));
    else finishBody({ series: [{ source: "obsolete" }] });
  });
  expect(result.current).toEqual({ kind: "loaded", report });
});

it("reports an initial timeout and cancels a retry on unmount", async () => {
  vi.useFakeTimers();
  const request = vi.fn((_url: string, _options: { signal: AbortSignal }) => new Promise<Response>(() => {}));
  vi.stubGlobal("fetch", request);
  const { result, unmount } = renderHook(() => useTimelineCoverage(since, until));
  await act(() => vi.advanceTimersByTimeAsync(31_000));
  expect(result.current).toEqual({ kind: "error" });
  await act(() => vi.advanceTimersByTimeAsync(10_000));
  expect(request.mock.calls.length).toBeGreaterThanOrEqual(2);
  const signal = (request.mock.calls[request.mock.calls.length - 1] as unknown as [string, { signal: AbortSignal }])[1].signal;
  unmount();
  expect(signal.aborted).toBe(true);
});
