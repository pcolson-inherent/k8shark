import { act, renderHook, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { effectiveFilter, incidentParams, precedingRange, readIncidentQuery, readRange, setRangeParams } from "./query";
import { useHub } from "./useHub";

const range = { since: "2026-01-01T10:00:00.000Z", until: "2026-01-01T10:05:00.000Z" };

it("keeps nanosecond incident bounds and computes the exact preceding window", () => {
  const narrow = { since: "2026-01-01T10:00:00.000100Z", until: "2026-01-01T10:00:00.000900Z" };
  const scope = { base: "", chips: [], range: narrow };
  expect(readIncidentQuery(new URLSearchParams(incidentParams(scope).toString()))).toEqual(scope);
  expect(precedingRange(narrow)).toEqual({ since: "2026-01-01T09:59:59.9993Z", until: narrow.since });
  expect(precedingRange({ since: "1970-01-01T00:00:00.000000001Z", until: "1970-01-01T00:00:00.000000003Z" }))
    .toEqual({ since: "1969-12-31T23:59:59.999999999Z", until: "1970-01-01T00:00:00.000000001Z" });
  expect(readRange(new URLSearchParams({ since: narrow.since, until: narrow.since }))).toBeNull();
  expect(readRange(new URLSearchParams({ since: narrow.until, until: narrow.since }))).toBeNull();
  expect(readRange(new URLSearchParams({ since: "2026-01-01T11:00:00.000100+01:00", until: narrow.until })))
    .toEqual({ since: "2026-01-01T10:00:00.0001Z", until: narrow.until });
});

afterEach(() => vi.unstubAllGlobals());

it("round-trips an absolute range alongside existing URL parameters", () => {
  const params = setRangeParams(new URLSearchParams({ view: "top", filter: 'protocol == "dns"', entry: "demo/1" }), range);
  const decoded = new URLSearchParams(params.toString());
  expect(readRange(decoded)).toEqual(range);
  expect(decoded.get("view")).toBe("top");
  expect(decoded.get("filter")).toBe('protocol == "dns"');
  expect(decoded.get("entry")).toBe("demo/1");
  expect(readRange(new URLSearchParams("since=bogus&until=2026-01-01"))).toBeNull();
});

it("uses the same range for filter changes and pagination and discards a superseded snapshot", async () => {
  const calls: URLSearchParams[] = [];
  let resolveInitial: (value: Response) => void = () => {};
  vi.stubGlobal("fetch", vi.fn((url: string) => {
    if (!url.startsWith("/api/entries?")) return Promise.resolve(Response.json([]));
    const query = new URL(url, location.origin).searchParams;
    calls.push(query);
    if (!query.has("filter")) return new Promise<Response>((resolve) => { resolveInitial = resolve; });
    if (query.has("before_seq")) return Promise.resolve(Response.json([{ id: "older", seq: 10 }]));
    return Promise.resolve(Response.json([{ id: "matching", seq: 11 }]));
  }));
  class Socket { close() {} }
  vi.stubGlobal("WebSocket", Socket);

  const { result, rerender } = renderHook(({ filter }: { filter: string }) => useHub(filter, range), {
    initialProps: { filter: "" },
  });
  rerender({ filter: "protocol == dns" });
  await waitFor(() => expect(result.current.entries.map((entry) => entry.id)).toEqual(["matching"]));
  await act(async () => resolveInitial(Response.json([{ id: "superseded" }])));
  expect(result.current.entries[0]?.id).toBe("matching");

  act(() => result.current.loadOlder());
  await waitFor(() => expect(result.current.entries.map((entry) => entry.id)).toEqual(["matching", "older"]));
  expect(calls.map((q) => readRange(q))).toEqual([range, range, range]);
  expect(calls[2].get("filter")).toBe("protocol == dns");
  expect(calls[2].get("before_seq")).toBe("11");
});

it("round-trips drill-downs and intersects them with the whole typed disjunction", () => {
  const scope = readIncidentQuery(new URLSearchParams([
    ["filter", "A or B"],
    ["chip", 'dst.name == "backend" or src.name == "backend"'],
    ["status", "error"],
  ]));
  expect(readIncidentQuery(incidentParams(scope))).toEqual(scope);
  expect(effectiveFilter(scope.base, scope.chips)).toBe(
    '(A or B) and (dst.name == "backend" or src.name == "backend") and (status == "error")'
  );
  expect(effectiveFilter(scope.base, scope.chips.slice(1))).toBe('(A or B) and (status == "error")');
});
