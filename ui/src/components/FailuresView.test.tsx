import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { App } from "../App";
import { localInput } from "../query";
import type { Entry, ErrorClustersResponse } from "../types";
import { FailuresView } from "./FailuresView";

const range = { since: "2026-01-01T10:00:00.000Z", until: "2026-01-01T10:05:00.000Z" };
const fixture: ErrorClustersResponse = {
  clusters: [{
    signature: '"http"|"shop/checkout"|"error"|503|"user # missing"',
    signatureVersion: 1,
    protocol: "http",
    dstNamespace: "shop",
    dstWorkload: "checkout",
    status: "error",
    statusCode: 503,
    summary: "user # missing",
    count: 25,
    baselineCount: 0,
    baselineStatus: "unknown",
    firstSeen: "2026-01-01T10:01:00Z",
    lastSeen: "2026-01-01T10:04:00Z",
    exampleIds: ["demo/one", "demo/two"],
  }],
  totalClusters: 24,
  truncated: true,
  scannedEntries: 250,
  coverage: { oldestRetained: range.since, newestRetained: range.until },
};

function stubClusters() {
  const request = vi.fn<(url: string) => Promise<Response>>()
    .mockImplementation(() => Promise.resolve(Response.json(fixture)));
  vi.stubGlobal("fetch", request);
  return () => new URL(request.mock.lastCall![0], location.origin).searchParams;
}

afterEach(() => {
  history.replaceState(null, "", "/");
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

it("renders retained failure groups and treats an unknown baseline as unknown", async () => {
  const params = stubClusters();
  render(<FailuresView filter="status == error" range={null} onExamples={vi.fn()} />);
  const row = (await screen.findByText("user # missing")).closest("tr")!;
  expect(row).toHaveTextContent("shop/checkout");
  expect(row).toHaveTextContent("http");
  expect(row).toHaveTextContent("error · 503");
  expect(row).toHaveTextContent("25");
  expect(row.querySelectorAll("time")).toHaveLength(2);
  expect(within(row).getByText("Unknown")).toBeVisible();
  expect(within(row).queryByText(/new/i)).not.toBeInTheDocument();
  expect(screen.getByText(/1 of 24 clusters · 250 entries scanned · Retained span/)).toBeVisible();
  expect(Object.fromEntries(params())).toEqual({ rank: "count", filter: "status == error" });

  fireEvent.change(screen.getByLabelText("Baseline"), { target: { value: "previous" } });
  fireEvent.change(screen.getByLabelText("Rank by"), { target: { value: "increase" } });
  expect(Object.fromEntries(params())).toEqual({
    rank: "increase", filter: "status == error", since: "15m", baselineSince: "30m", baselineUntil: "15m",
  });
  expect(screen.getByText("Current · Last 15 minutes")).toBeVisible();
  await screen.findByText("Unknown");
  expect(screen.getByRole("columnheader", { name: "Count change" })).toHaveAttribute("aria-sort", "descending");
  expect(screen.getByText("+25")).toBeVisible();
});

it.each(["select", "column"])("keeps %s increase sorting consistent with the baseline", async (control) => {
  const params = stubClusters();
  render(<FailuresView filter="" range={range} onExamples={vi.fn()} />);
  const rank = screen.getByLabelText("Rank by");
  const increase = screen.getByRole("option", { name: "Count increase" });
  const change = () => screen.findByRole("button", { name: "Count change" });
  expect(increase).toBeDisabled();
  expect(await change()).toBeDisabled();
  expect(params().get("rank")).toBe("count");

  fireEvent.change(screen.getByLabelText("Baseline"), { target: { value: "previous" } });
  expect(increase).toBeEnabled();
  expect(await change()).toBeEnabled();
  if (control === "select") fireEvent.change(rank, { target: { value: "increase" } });
  else fireEvent.click(await change());
  expect(params().get("rank")).toBe("increase");
  expect(params().get("baselineSince")).toBe("2026-01-01T09:55:00.000Z");
  expect(await screen.findByRole("columnheader", { name: "Count change" })).toHaveAttribute("aria-sort", "descending");

  fireEvent.change(screen.getByLabelText("Baseline"), { target: { value: "none" } });
  expect(rank).toHaveValue("count");
  expect(increase).toBeDisabled();
  expect(await change()).toBeDisabled();
  expect(await screen.findByRole("columnheader", { name: "Count" })).toHaveAttribute("aria-sort", "descending");
  expect(await screen.findByRole("columnheader", { name: "Count change" })).not.toHaveAttribute("aria-sort");
  expect(Object.fromEntries(params())).toEqual({ ...range, rank: "count" });
});

it("ranks fixed ranges and applies preceding or custom baseline bounds", async () => {
  const params = stubClusters();
  render(<FailuresView filter="" range={range} onExamples={vi.fn()} />);
  fireEvent.change(screen.getByLabelText("Baseline"), { target: { value: "previous" } });
  fireEvent.click(await screen.findByRole("button", { name: "First seen" }));
  expect(Object.fromEntries(params())).toEqual({
    ...range, rank: "new", baselineSince: "2026-01-01T09:55:00.000Z", baselineUntil: range.since,
  });
  await screen.findByRole("columnheader", { name: "First seen" });
  expect(screen.getByRole("columnheader", { name: "First seen" })).toHaveAttribute("aria-sort", "descending");

  fireEvent.change(screen.getByLabelText("Baseline"), { target: { value: "custom" } });
  const start = "2026-01-01T08:00:00.000Z";
  const end = "2026-01-01T08:10:00.000Z";
  fireEvent.change(screen.getByLabelText("Baseline start"), { target: { value: localInput(start) } });
  fireEvent.change(screen.getByLabelText("Baseline end"), { target: { value: localInput(end) } });
  fireEvent.click(screen.getByRole("button", { name: "Apply baseline" }));
  expect(Object.fromEntries(params())).toEqual({ ...range, rank: "new", baselineSince: start, baselineUntil: end });
  await screen.findByText("Unknown");
});

it("retries an initial failure and keeps the result visible after a failed poll", async () => {
  vi.useFakeTimers();
  vi.stubGlobal("fetch", vi.fn()
    .mockResolvedValueOnce(new Response(null, { status: 503 }))
    .mockResolvedValueOnce(Response.json(fixture))
    .mockResolvedValueOnce(new Response(null, { status: 503 }))
    .mockResolvedValueOnce(Response.json({ ...fixture, clusters: [], totalClusters: 0, truncated: false })));
  await act(async () => { render(<FailuresView filter="" range={range} onExamples={vi.fn()} />); });
  expect(screen.getByRole("alert")).toHaveTextContent("Request failed");
  await act(async () => { fireEvent.click(screen.getByRole("button", { name: "Retry" })); });

  await act(async () => vi.advanceTimersByTimeAsync(5000));
  expect(screen.getByRole("alert")).toHaveTextContent("Stale results");
  expect(screen.getByText("Updated 5s ago")).toBeVisible();
  expect(screen.getByText("user # missing")).toBeVisible();
  await act(async () => { fireEvent.click(screen.getByRole("button", { name: "Retry" })); });
  expect(screen.getByText("No failures match this scope.")).toBeVisible();
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
});

it.each([{ button: "View examples", entryId: null }, { button: "Example 1", entryId: "demo/one" }])(
  "opens $button in List with the existing range, base and chips", async ({ button, entryId }) => {
    const base = "protocol == http or protocol == dns";
    const params = new URLSearchParams({ ...range, filter: base, status: "error", view: "failures" });
    history.replaceState(null, "", `?${params}`);
    const entry: Entry = {
      id: "demo/one", protocol: "http", timestamp: "2026-01-01T10:01:00Z", elapsedMs: 42, node: "demo",
      src: { ip: "10.0.0.1", port: 9000 }, dst: { ip: "10.0.0.2", port: 80 },
      request: { summary: "GET /cart" }, response: {}, status: "error", statusCode: 503,
    };
    class Socket { close() {} }
    vi.stubGlobal("WebSocket", Socket);
    const request = vi.fn((url: string) => {
      if (url.startsWith("/api/error-clusters?")) return Promise.resolve(Response.json(fixture));
      if (url === "/api/entry/demo%2Fone") return Promise.resolve(Response.json(entry));
      if (url.startsWith("/api/entries?")) return Promise.resolve(Response.json([entry]));
      return Promise.resolve(new Response(null, { status: 404 }));
    });
    vi.stubGlobal("fetch", request);
    render(<App />);
    fireEvent.click(await screen.findByRole("button", { name: button }));

    const clause = 'entry.id == "demo/one" or entry.id == "demo/two"';
    const list = new URLSearchParams(location.search);
    for (const key of ["since", "until", "filter", "status"]) expect(list.get(key)).toBe(params.get(key));
    expect(list.get("chip")).toBe(clause);
    expect(list.get("entry")).toBe(entryId);
    expect(list.has("view")).toBe(false);
    await waitFor(() => {
      const urls = request.mock.calls.map(([url]) => new URL(url, location.origin));
      expect(urls.some((url) => url.pathname === "/api/entries" &&
        url.searchParams.get("filter") === `(${base}) and (status == "error") and (${clause})`)).toBe(true);
    });
    if (entryId) expect(await screen.findByRole("tablist", { name: "entry detail sections" })).toBeVisible();
  },
);
