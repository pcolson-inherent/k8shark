import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { App } from "../App";
import { localInput, rangeLabel, readRange } from "../query";
import type { TrafficDiffResponse } from "../types";
import { TrafficDiffView } from "./TrafficDiffView";

const current = { since: "2026-01-01T10:00:00.000Z", until: "2026-01-01T10:05:00.000Z" };
const baseline = { since: "2026-01-01T09:55:00.000Z", until: current.since };
const fixture: TrafficDiffResponse = {
  groups: [{
    key: "shop/checkout",
    baseline: { count: 8, errors: 2, errorRate: 0.25, p50: 12, p95: 25 },
    current: { count: 12, errors: 6, errorRate: 0.5, p50: 20, p95: 130 },
    delta: { count: 4, errors: 4, errorRate: 0.25, p50: 8, p95: 105 },
    novelty: "both",
  }],
  windows: { baseline, current },
  coverage: { baseline: "full", current: "partial" },
  totalGroups: 24,
  truncated: true,
};

function stubDiff(response = fixture) {
  const request = vi.fn<(url: string) => Promise<Response>>()
    .mockImplementation(() => Promise.resolve(Response.json(response)));
  vi.stubGlobal("fetch", request);
  return () => new URL(request.mock.lastCall![0], location.origin).searchParams;
}

afterEach(() => {
  history.replaceState(null, "", "/");
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

it("renders server metrics with signed deltas and sends Live lookback, grouping, rank and samples", async () => {
  const params = stubDiff();
  render(<TrafficDiffView filter="status == error" range={null} onPivot={vi.fn()} />);
  const row = (await screen.findByRole("button", { name: "shop/checkout" })).closest("tr")!;
  expect(within(row).getAllByRole("cell").map((cell) => cell.textContent)).toEqual([
    "8", "12", "+4", "25%", "50%", "+25 pp", "25 ms", "130 ms", "+105 ms", "Seen in both",
  ]);
  const coverage = screen.getByRole("group", { name: "Window coverage" });
  // Each window is reported with the hub's exact bounds and its own coverage verdict.
  expect([...coverage.children].map((child) => child.textContent)).toEqual([
    "1 of 24 groups",
    "Retained entry coverage",
    `Baseline · ${rangeLabel(baseline)} · full coverage`,
    `Current · ${rangeLabel(current)} · partial coverage`,
  ]);
  expect(Object.fromEntries(params())).toEqual({
    lookback: "15m", groupBy: "workload", rank: "errorRateDelta", minCount: "1", filter: "status == error",
  });

  fireEvent.click(screen.getByRole("button", { name: "p95 latency delta" }));
  const header = (await screen.findByRole("button", { name: "p95 latency delta" })).closest("th");
  expect(header).toHaveAttribute("aria-sort", "descending");
  expect(params().get("rank")).toBe("p95Delta");
  fireEvent.change(screen.getByLabelText("Live window (minutes)"), { target: { value: "30" } });
  fireEvent.change(screen.getByLabelText("Min samples"), { target: { value: "5" } });
  fireEvent.change(screen.getByLabelText("Group by"), { target: { value: "namespace" } });
  fireEvent.change(screen.getByLabelText("Rank by"), { target: { value: "volumeDelta" } });
  expect(Object.fromEntries(params())).toEqual({
    lookback: "30m", groupBy: "namespace", rank: "volumeDelta", minCount: "5", filter: "status == error",
  });
  await screen.findByText("Seen in both");
});

it("uses explicit equal fixed windows and supports editing the baseline", async () => {
  const params = stubDiff();
  render(<TrafficDiffView filter="" range={current} onPivot={vi.fn()} />);
  await screen.findByText("shop/checkout");
  expect(Object.fromEntries(params())).toEqual({
    groupBy: "workload", rank: "errorRateDelta", minCount: "1",
    baselineSince: baseline.since, baselineUntil: baseline.until, currentSince: current.since, currentUntil: current.until,
  });

  fireEvent.change(screen.getByLabelText("Baseline"), { target: { value: "custom" } });
  const start = "2026-01-01T07:00:00.000Z";
  const end = "2026-01-01T08:00:00.000Z";
  fireEvent.change(screen.getByLabelText("Baseline start"), { target: { value: localInput(start) } });
  fireEvent.change(screen.getByLabelText("Baseline end"), { target: { value: localInput(end) } });
  fireEvent.click(screen.getByRole("button", { name: "Apply baseline" }));
  expect(params().get("baselineSince")).toBe(start);
  expect(params().get("baselineUntil")).toBe(end);
  expect(params().get("currentSince")).toBe(current.since);
  expect(params().get("currentUntil")).toBe(current.until);
  expect(params().has("lookback")).toBe(false);
  await screen.findByText("shop/checkout");
});

it("requests an exact preceding window for a sub-millisecond incident", async () => {
  const params = stubDiff();
  const narrow = { since: "2026-01-01T10:00:00.000100Z", until: "2026-01-01T10:00:00.000900Z" };
  render(<TrafficDiffView filter="" range={narrow} onPivot={vi.fn()} />);
  await screen.findByText("shop/checkout");
  expect(params().get("baselineSince")).toBe("2026-01-01T09:59:59.9993Z");
  expect(params().get("baselineUntil")).toBe(narrow.since);
  expect(params().get("currentSince")).toBe(narrow.since);
  expect(params().get("currentUntil")).toBe(narrow.until);
});

it("advances the Live current window on each poll when the baseline is custom", async () => {
  vi.useFakeTimers();
  vi.setSystemTime(new Date(current.until));
  const params = stubDiff();
  await act(async () => { render(<TrafficDiffView filter="" range={null} onPivot={vi.fn()} />); });
  await act(async () => {
    fireEvent.change(screen.getByLabelText("Baseline"), { target: { value: "custom" } });
  });
  expect(params().has("lookback")).toBe(false);
  expect(params().get("currentSince")).toBe("2026-01-01T09:50:00.000Z");
  expect(params().get("currentUntil")).toBe(current.until);
  const customStart = params().get("baselineSince");

  await act(async () => vi.advanceTimersByTimeAsync(5000));
  expect(params().get("baselineSince")).toBe(customStart);
  expect(params().get("currentUntil")).toBe("2026-01-01T10:05:05.000Z");
});

it.each(["unknown", "appeared"] as const)("shows unknown when the baseline has no coverage (%s)", async (novelty) => {
  stubDiff({ ...fixture, groups: [{ ...fixture.groups[0], novelty }], coverage: { baseline: "none", current: "full" } });
  render(<TrafficDiffView filter="" range={null} onPivot={vi.fn()} />);
  expect(await screen.findByText("Unknown")).toBeVisible();
  expect(screen.getByText("none coverage")).toBeVisible();
  expect(screen.queryByText(/appeared/i)).not.toBeInTheDocument();
});

it("qualifies an appearance with partial coverage as retained traffic", async () => {
  stubDiff({ ...fixture, groups: [{ ...fixture.groups[0], novelty: "appeared" }] });
  render(<TrafficDiffView filter="" range={null} onPivot={vi.fn()} />);
  expect(await screen.findByText("Appeared in retained traffic")).toBeVisible();
});

it("retries a failed request and keeps successful results visible when a poll fails", async () => {
  vi.useFakeTimers();
  vi.stubGlobal("fetch", vi.fn()
    .mockResolvedValueOnce(new Response(null, { status: 503 }))
    .mockResolvedValueOnce(Response.json(fixture))
    .mockResolvedValueOnce(new Response(null, { status: 503 }))
    .mockResolvedValueOnce(Response.json({ ...fixture, groups: [], totalGroups: 0, truncated: false })));
  await act(async () => { render(<TrafficDiffView filter="" range={null} onPivot={vi.fn()} />); });
  expect(screen.getByRole("alert")).toHaveTextContent("Request failed");
  await act(async () => { fireEvent.click(screen.getByRole("button", { name: "Retry" })); });

  await act(async () => vi.advanceTimersByTimeAsync(5_000));
  expect(screen.getByText("shop/checkout")).toBeVisible();
  expect(screen.getByRole("alert")).toHaveTextContent("Stale results");
  await act(async () => { fireEvent.click(screen.getByRole("button", { name: "Retry" })); });
  expect(screen.getByText("No groups meet the current filter and sample minimum.")).toBeVisible();
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
});

it.each(["Fixed", "Live"])("pivots %s comparison routes into List and switches the range in one click", async (mode) => {
  const base = "protocol == http or protocol == dns";
  const params = new URLSearchParams({ ...(mode === "Fixed" ? current : {}), filter: base, status: "error", view: "compare" });
  history.replaceState(null, "", `?${params}`);
  const windows = mode === "Fixed" ? { baseline, current } : {
    baseline: { since: "2026-01-01T09:35:00.432123456Z", until: "2026-01-01T09:50:00.432123456Z" },
    current: { since: "2026-01-01T09:50:00.432123456Z", until: "2026-01-01T10:05:00.432123456Z" },
  };
  class Socket { close() {} }
  vi.stubGlobal("WebSocket", Socket);
  const route = "shop/checkout GET /Cart";
  const request = vi.fn((url: string) => {
    if (url.startsWith("/api/traffic/diff?")) {
      return Promise.resolve(Response.json({ ...fixture, windows, groups: [{ ...fixture.groups[0], key: route }] }));
    }
    if (url.startsWith("/api/entries?")) return Promise.resolve(Response.json([]));
    return Promise.resolve(new Response(null, { status: 404 }));
  });
  vi.stubGlobal("fetch", request);
  render(<App />);
  const view = screen.getByRole("region", { name: "Compare traffic windows" });
  fireEvent.change(within(view).getByLabelText("Group by"), { target: { value: "http_route" } });
  fireEvent.click(await screen.findByRole("button", { name: route }));

  const clause = 'http_route == "shop/checkout GET /Cart"';
  const checkList = async (window: typeof current) => {
    const list = new URLSearchParams(location.search);
    expect(list.get("filter")).toBe(base);
    expect(list.get("status")).toBe("error");
    expect(list.get("chip")).toBe(clause);
    expect(list.has("view")).toBe(false);
    expect(readRange(list)).toEqual(window);
    await waitFor(() => {
      const urls = request.mock.calls.map(([url]) => new URL(url, location.origin));
      expect(urls.some((url) => url.pathname === "/api/entries" &&
        url.searchParams.get("filter") === `(${base}) and (status == "error") and (${clause})` &&
        url.searchParams.get("since") === window.since && url.searchParams.get("until") === window.until)).toBe(true);
    });
  };

  expect(request.mock.calls.some(([url]) => url.includes("groupBy=http_route"))).toBe(true);
  await checkList(windows.current);
  fireEvent.click(screen.getByRole("button", { name: "Switch to baseline window" }));
  await checkList(windows.baseline);
  fireEvent.click(screen.getByRole("button", { name: "Switch to current window" }));
  await checkList(windows.current);
  fireEvent.click(screen.getByRole("button", { name: `Remove filter ${clause}` }));
  expect(screen.queryByRole("button", { name: "Switch to baseline window" })).not.toBeInTheDocument();
});

it("shows a measured zero and hides unavailable latency even when both windows are covered", async () => {
  const group = fixture.groups[0];
  stubDiff({
    ...fixture,
    coverage: { baseline: "full", current: "full" },
    groups: [{
      ...group,
      baseline: { ...group.baseline, p50: 0, p95: 0, latencySamples: 1 },
      current: { ...group.current, p50: 0, p95: 0, latencySamples: 0 },
      delta: { ...group.delta, p50: 0, p95: 0, latencySamples: -1 },
      latencyDeltaUnavailable: true,
    }],
  });
  render(<TrafficDiffView filter="" range={current} onPivot={vi.fn()} />);
  const row = (await screen.findByRole("rowheader", { name: group.key })).closest("tr")!;
  expect(within(row).getAllByRole("cell").map((cell) => cell.textContent)).toEqual([
    "8", "12", "+4", "25%", "50%", "+25 pp", "0 ms", "—", "—", "Seen in both",
  ]);
});
