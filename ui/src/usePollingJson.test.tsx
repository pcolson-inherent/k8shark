import { act, renderHook } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { usePollingJson } from "./usePollingJson";

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

// Keep the 30s deadline between poll ticks so observing the timeout does not depend on timer ordering.
it("times out stalled headers and recovers automatically", async () => {
  vi.useFakeTimers();
  const fetchMock = vi.fn()
    .mockImplementationOnce(() => new Promise<Response>(() => {}))
    .mockResolvedValue(Response.json({ value: 2 }));
  vi.stubGlobal("fetch", fetchMock);
  const { result } = renderHook(() => usePollingJson<{ value: number }>("/api/test", 7_000));
  await act(() => vi.advanceTimersByTimeAsync(29_999));
  expect(fetchMock).toHaveBeenCalledTimes(1);
  await act(() => vi.advanceTimersByTimeAsync(1));
  expect(result.current.result?.error).toBe(true);
  expect((fetchMock.mock.calls as unknown as [string, RequestInit][])[0][1].signal?.aborted).toBe(true);
  await act(() => vi.advanceTimersByTimeAsync(5_000));
  expect(result.current.result?.data).toEqual({ value: 2 });
  expect(result.current.result?.error).toBe(false);
});

it("retains data on a stalled body and ignores its late completion after retry", async () => {
  vi.useFakeTimers();
  let finishBody!: (value: unknown) => void;
  const fetchMock = vi.fn()
    .mockResolvedValueOnce(Response.json({ value: 1 }))
    .mockResolvedValueOnce({ ok: true, json: () => new Promise((resolve) => { finishBody = resolve; }) })
    .mockResolvedValue(Response.json({ value: 3 }));
  vi.stubGlobal("fetch", fetchMock);
  const { result } = renderHook(() => usePollingJson<{ value: number }>("/api/test", 7_000));
  await act(async () => {});
  const updatedAt = result.current.result?.updatedAt;
  await act(() => vi.advanceTimersByTimeAsync(37_000));
  expect(result.current.result).toMatchObject({ data: { value: 1 }, updatedAt, error: true });
  await act(async () => result.current.retry());
  expect(result.current.result?.data).toEqual({ value: 3 });
  await act(async () => finishBody({ value: 2 }));
  expect(result.current.result).toMatchObject({ data: { value: 3 }, error: false });
});

it("aborts on scope changes and unmount and ignores late responses", async () => {
  vi.useFakeTimers();
  const requests: { signal: AbortSignal; resolve: (response: Response) => void }[] = [];
  vi.stubGlobal("fetch", vi.fn((_url: string, { signal }: { signal: AbortSignal }) =>
    new Promise<Response>((resolve) => requests.push({ signal, resolve }))));
  const { result, rerender, unmount } = renderHook(({ url }) => usePollingJson(url), {
    initialProps: { url: "/first" },
  });
  rerender({ url: "/second" });
  expect(requests[0].signal.aborted).toBe(true);
  await act(async () => requests[0].resolve(Response.json({ old: true })));
  expect(result.current.result).toBeNull();
  unmount();
  expect(requests[1].signal.aborted).toBe(true);
  await act(() => vi.advanceTimersByTimeAsync(60_000));
  expect(requests).toHaveLength(2);
});
