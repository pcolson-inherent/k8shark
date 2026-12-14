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
