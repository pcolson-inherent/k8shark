import { act, renderHook } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { useFields } from "./useFields";

function catalog(service: string) {
  return Response.json({
    fields: [{ name: "dst.name", type: "string", operators: ["=="], values: [{ value: service, count: 1 }] }],
  });
}

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

it("serializes slow catalog refreshes and retains newer values through a transient error", async () => {
  vi.useFakeTimers();
  const request = vi.fn()
    .mockImplementationOnce(() => new Promise<Response>((resolve) => {
      setTimeout(() => resolve(catalog("service-a")), 16_000);
    }))
    .mockImplementationOnce(async () => catalog("service-b"))
    .mockRejectedValueOnce(new Error("network error"));
  vi.stubGlobal("fetch", request);
  const { result } = renderHook(useFields);

  await act(() => vi.advanceTimersByTimeAsync(15_000));
  expect(request).toHaveBeenCalledTimes(1);
  await act(() => vi.advanceTimersByTimeAsync(1_000));
  expect(result.current.byName.get("dst.name")?.values).toEqual([{ value: "service-a", count: 1 }]);

  await act(() => vi.advanceTimersByTimeAsync(14_000));
  expect(result.current.byName.get("dst.name")?.values).toEqual([{ value: "service-b", count: 1 }]);
  const lastFields = result.current.fields;
  await act(() => vi.advanceTimersByTimeAsync(15_000));
  expect(request).toHaveBeenCalledTimes(3);
  expect(result.current.fields).toBe(lastFields);
});

it("aborts and ignores a pending catalog refresh on unmount", async () => {
  vi.useFakeTimers();
  const request = vi.fn<(url: string, options: { signal: AbortSignal }) => Promise<Response>>(() =>
    new Promise<Response>((resolve) => setTimeout(() => resolve(catalog("obsolete")), 1_000)));
  vi.stubGlobal("fetch", request);
  const { result, unmount } = renderHook(useFields);

  unmount();
  expect(request.mock.calls[0][1].signal.aborted).toBe(true);
  await act(() => vi.advanceTimersByTimeAsync(15_000));
  expect(result.current.fields).toEqual([]);
  expect(request).toHaveBeenCalledTimes(1);
});

it.each(["headers", "body"])("recovers from stalled catalog %s and ignores late results", async (stage) => {
  vi.useFakeTimers();
  let finish!: (value: Response) => void;
  let finishBody!: (value: unknown) => void;
  const stalled = stage === "headers"
    ? new Promise<Response>((resolve) => { finish = resolve; })
    : Promise.resolve({ ok: true, json: () => new Promise((resolve) => { finishBody = resolve; }) } as Response);
  const request = vi.fn()
    .mockResolvedValueOnce(catalog("service-a"))
    .mockReturnValueOnce(stalled)
    .mockResolvedValue(catalog("service-b"));
  vi.stubGlobal("fetch", request);
  const { result, unmount } = renderHook(useFields);
  await act(async () => {});
  await act(() => vi.advanceTimersByTimeAsync(15_000));
  const signal = request.mock.calls[1][1].signal as AbortSignal;
  await act(() => vi.advanceTimersByTimeAsync(31_000));
  expect(signal.aborted).toBe(true);
  expect(result.current.byName.get("dst.name")?.values[0].value).toBe("service-a");
  await act(() => vi.advanceTimersByTimeAsync(15_000));
  expect(result.current.byName.get("dst.name")?.values[0].value).toBe("service-b");
  await act(async () => {
    if (stage === "headers") finish(catalog("obsolete"));
    else finishBody({ fields: [{ name: "obsolete" }] });
  });
  expect(result.current.byName.has("obsolete")).toBe(false);
  expect(result.current.byName.get("dst.name")?.values[0].value).toBe("service-b");
  unmount();
});

it("retries an initially stalled catalog and cancels the replacement on unmount", async () => {
  vi.useFakeTimers();
  const request = vi.fn((_url: string, _options: { signal: AbortSignal }) => new Promise<Response>(() => {}));
  vi.stubGlobal("fetch", request);
  const { result, unmount } = renderHook(useFields);
  await act(() => vi.advanceTimersByTimeAsync(46_000));
  expect(request.mock.calls.length).toBeGreaterThanOrEqual(2);
  expect(result.current.fields).toEqual([]);
  const signal = (request.mock.calls[request.mock.calls.length - 1] as unknown as [string, { signal: AbortSignal }])[1].signal;
  unmount();
  expect(signal.aborted).toBe(true);
});
