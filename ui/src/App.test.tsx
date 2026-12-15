import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import userEvent from "@testing-library/user-event";
import { App } from "./App";
import type { Entry, Stats } from "./types";

// The per-view error boundary test (L9) needs a view that throws on render.
// No other test in this file visits the policies view, so the file-wide mock
// is contained.
// It throws while `policiesView.crash` is set, so the test can let "Reload
// view" actually recover (React retries a failed render once on its own, so a
// throw-once counter would never reach the boundary).
const policiesView = vi.hoisted(() => ({ crash: true }));
vi.mock("./components/PoliciesView", () => ({
  PoliciesView: () => {
    if (policiesView.crash) throw new Error("policy inventory exploded");
    return <div>policies recovered</div>;
  },
}));

const entry: Entry = {
  id: "demo/1",
  protocol: "http",
  timestamp: "2026-01-01T10:01:00.000Z",
  elapsedMs: 42,
  node: "demo",
  src: { ip: "10.0.0.1", port: 9000 },
  dst: { ip: "10.0.0.2", port: 80, name: "backend", namespace: "shop" },
  request: { summary: "GET /cart" },
  response: {},
  status: "success",
  statusCode: 200,

  traceId: "trace-a",
};

const range = { since: "2026-01-01T10:00:00.000Z", until: "2026-01-01T10:05:00.000Z" };

class Socket {
  static instances: Socket[] = [];
  onopen?: () => void;
  onclose?: () => void;
  onmessage?: (event: { data: string }) => void;

  constructor() { Socket.instances.push(this); }
  close() {}

  stats(hubStartedAt?: string) {
    const stats: Stats = {
      hubStartedAt, totalEntries: 0, entriesPerSec: 0, workers: 0, byProtocol: {}, byStatus: {}, broadcastDropped: 0,
    };
    act(() => this.onmessage?.({ data: JSON.stringify({ type: "stats", stats }) }));
  }
}

// The timeline may raise its own first-load alert alongside the view's.
function findAlert(text: string) {
  return waitFor(() => {
    const alert = screen.getAllByRole("alert").find((element) => element.textContent?.includes(text));
    if (!alert) throw new Error(`no alert containing ${text}`);
    return alert;
  });
}

function currentSocket() {
  return Socket.instances[Socket.instances.length - 1];
}

function reconnectSocket() {
  const previous = currentSocket();
  vi.useFakeTimers();
  try {
    act(() => previous.onclose?.());
    act(() => vi.advanceTimersByTime(2_000));
    expect(currentSocket()).not.toBe(previous);
  } finally {
    vi.useRealTimers();
  }
  act(() => currentSocket().onopen?.());
}

beforeEach(() => {
  Socket.instances = [];
  vi.stubGlobal("WebSocket", Socket);
  vi.stubGlobal("fetch", vi.fn((url: string) => {
    if (url === "/api/entry/demo%2F1") return Promise.resolve(Response.json(entry));
    if (url.startsWith("/api/entries?")) return Promise.resolve(Response.json([entry]));
    if (url === "/api/stats/history") return Promise.resolve(Response.json([]));
    return Promise.resolve(new Response(null, { status: 404 }));
  }));
});

afterEach(() => {
  history.replaceState(null, "", "/");
  vi.unstubAllGlobals();
});

it("opens a sub-millisecond incident link as a fixed range", async () => {
  const narrow = { since: "2026-01-01T10:00:00.000100Z", until: "2026-01-01T10:00:00.000900Z" };
  history.replaceState(null, "", `?${new URLSearchParams(narrow)}`);
  render(<App />);
  await waitFor(() => {
    const calls = vi.mocked(fetch).mock.calls.map(([url]) => new URL(String(url), location.origin));
    expect(calls.some((url) => url.pathname === "/api/entries" &&
      url.searchParams.get("since") === narrow.since && url.searchParams.get("until") === narrow.until)).toBe(true);
  });
  expect(new URLSearchParams(location.search).get("since")).toBe(narrow.since);
  expect(new URLSearchParams(location.search).get("until")).toBe(narrow.until);
});

it("narrows a permalink query with a removable destination chip while keeping its range", async () => {
  const base = "protocol == http or protocol == dns";
  history.replaceState(null, "", `?${new URLSearchParams({ ...range, filter: base, entry: entry.id })}`);
  render(<App />);
  fireEvent.click(await screen.findByRole("button", { name: "Filter to destination" }));

  const chip = 'dst.name == "backend" and dst.namespace == "shop"';
  const remove = screen.getByRole("button", { name: `Remove filter ${chip}` });
  expect(screen.getByRole("combobox", { name: "IFL filter expression" })).toHaveValue(base);
  const params = new URLSearchParams(location.search);
  expect(params.get("chip")).toBe(chip);
  expect(params.get("since")).toBe(range.since);
  expect(params.get("until")).toBe(range.until);
  await waitFor(() => {
    const calls = vi.mocked(fetch).mock.calls.map(([url]) => new URL(String(url), location.origin));
    expect(calls.some((url) => url.pathname === "/api/entries" &&
      url.searchParams.get("filter") === `(${base}) and (${chip})`)).toBe(true);
  });

  fireEvent.click(remove);
  expect(new URLSearchParams(location.search).has("chip")).toBe(false);
  expect(screen.getByRole("combobox", { name: "IFL filter expression" })).toHaveFocus();
});

it("opens a trace across the retained history and restores the previous scope", async () => {
  const params = new URLSearchParams({ ...range, filter: "A or B", status: "error", entry: entry.id });
  history.replaceState(null, "", `?${params}`);
  render(<App />);
  fireEvent.click(await screen.findByRole("button", { name: "Open whole trace" }));

  const trace = new URLSearchParams(location.search);
  expect(trace.get("filter")).toBe('trace.id == "trace-a"');
  expect(trace.has("since")).toBe(false);
  expect(trace.has("status")).toBe(false);
  fireEvent.click(screen.getByRole("button", { name: "Restore previous scope" }));

  const restored = new URLSearchParams(location.search);
  for (const key of ["since", "until", "filter", "status"]) expect(restored.get(key)).toBe(params.get(key));
});

it("opens the slowest requests in List with the same window and filter", async () => {
  const params = new URLSearchParams({ ...range, filter: "protocol == http", view: "top" });
  history.replaceState(null, "", `?${params}`);
  render(<App />);
  fireEvent.click(screen.getByRole("button", { name: "Slowest requests" }));

  await screen.findByRole("button", { name: "Return to recent entries" });
  const calls = vi.mocked(fetch).mock.calls.map(([url]) => new URL(String(url), location.origin));
  const sorted = calls.find((url) => url.pathname === "/api/entries" && url.searchParams.get("sort") === "elapsedMs");
  expect(sorted?.searchParams.get("order")).toBe("desc");
  for (const key of ["since", "until", "filter"]) expect(sorted?.searchParams.get(key)).toBe(params.get(key));
  expect(screen.queryByRole("button", { name: "load older" })).not.toBeInTheDocument();
});

it("pivots a namespace edge to List without losing the shared range or existing filter", async () => {
  const request = vi.mocked(fetch);
  const fallback = request.getMockImplementation()!;
  request.mockImplementation((input, init) => String(input).startsWith("/api/namespaces/flows?") ? Promise.resolve(Response.json({
    edges: [{
      src: "shop", dst: "payments", via: "ingress", expected: false, signals: ["http-host"],
      count: 1, lastSeen: entry.timestamp, ciliumVerdicts: { forwarded: 0, dropped: 0, audit: 0 },
    }],
    namespaces: ["payments", "shop"], inventory: { ready: true, hosts: 1, errors: [] },
    coverage: {
      enabled: true, captureActive: true, capturedEntries: 1, hubbleEntries: 0, hubble: { enabled: false },
      totalEdges: 1, unexpectedForwarded: 0, unexpectedAudit: 0, ingressObservations: 1,
      retainedSince: entry.timestamp, retainedUntil: entry.timestamp,
    },
  })) : fallback(input, init));
  const base = "protocol == http or protocol == dns";
  history.replaceState(null, "", `?${new URLSearchParams({ ...range, filter: base, view: "namespaces" })}`);
  render(<App />);
  fireEvent.click(await screen.findByRole("button", { name: "Show Via ingress entries from shop to payments" }));

  const clause = 'crossing.src == "shop" and crossing.dst == "payments" and crossing.via == ingress and crossing.expected == false';
  await waitFor(() => {
    const calls = request.mock.calls.map(([url]) => new URL(String(url), location.origin));
    const flows = calls.find((url) => url.pathname === "/api/namespaces/flows");
    const entries = calls.find((url) => url.pathname === "/api/entries" && url.searchParams.get("filter") === `(${base}) and (${clause})`);
    for (const call of [flows, entries]) {
      expect(call?.searchParams.get("since")).toBe(range.since);
      expect(call?.searchParams.get("until")).toBe(range.until);
    }
  });
  expect(new URLSearchParams(location.search).has("view")).toBe(false);
  expect(screen.getByRole("button", { name: `Remove filter ${clause}` })).toBeVisible();
});

const captureSession = {
  enabled: true,
  defaultDuration: "15m",
  maxDuration: "1h",
  desiredWorkers: 0,
  readyWorkers: 0,
};

it("shows capture off in an empty live List and starts the managed session", async () => {
  const request = vi.mocked(fetch);
  request.mockImplementation((url) => {
    if (url === "/api/capture/session") return Promise.resolve(Response.json({ ...captureSession, state: "stopped" }));
    if (url === "/api/capture/session/start") return Promise.resolve(Response.json({ ...captureSession, state: "starting" }));
    return Promise.resolve(new Response(null, { status: 404 }));
  });
  const { container } = render(<App />);
  const table = within(container.querySelector(".table-wrap-outer")!);
  expect(await table.findByText("Capture off")).toBeInTheDocument();
  fireEvent.click(table.getByRole("button", { name: "Start capture" }));
  expect(request).toHaveBeenCalledWith("/api/capture/session/start", expect.objectContaining({
    method: "POST",
    body: JSON.stringify({ duration: "15m" }),
  }));
});

it("shows workers starting while a capture session waits for them", async () => {
  vi.mocked(fetch).mockImplementation((url) => url === "/api/capture/session"
    ? Promise.resolve(Response.json({ ...captureSession, state: "starting", desiredWorkers: 3 }))
    : Promise.resolve(new Response(null, { status: 404 })));
  render(<App />);
  expect(await screen.findByText("Workers starting")).toBeInTheDocument();
});

it("offers to clear a filter with no matches while preserving the incident range", async () => {
  history.replaceState(null, "", `?${new URLSearchParams({ ...range, filter: "no-such-request" })}`);
  vi.mocked(fetch).mockImplementation((url) => {
    if (url === "/api/capture/session") return Promise.resolve(Response.json({ ...captureSession, state: "stopped" }));
    if (String(url).startsWith("/api/entries?")) return Promise.resolve(Response.json([]));
    return Promise.resolve(new Response(null, { status: 404 }));
  });
  const { container } = render(<App />);
  const table = within(container.querySelector(".table-wrap-outer")!);
  expect(await table.findByText("No matches for this filter")).toBeInTheDocument();
  fireEvent.click(table.getByRole("button", { name: "Clear filter" }));
  expect(await table.findByText("No retained traffic in this time range")).toBeInTheDocument();
  const params = new URLSearchParams(location.search);
  expect(params.has("filter")).toBe(false);
  expect(params.get("until")).toBe(range.until);
});

it.each([
  { hubStartedAt: "2026-01-01T10:02:00Z", gap: true },
  { hubStartedAt: "2026-01-01T10:06:00Z", gap: true },
  { hubStartedAt: range.since, gap: false },
  { hubStartedAt: undefined, gap: false },
])("assesses a reloaded fixed range against stats start $hubStartedAt", async ({ hubStartedAt, gap }) => {
  history.replaceState(null, "", `?${new URLSearchParams(range)}`);
  const { container } = render(<App />);
  currentSocket().stats(hubStartedAt);
  expect(await screen.findByText("GET /cart")).toBeVisible();
  const notice = container.querySelector(".history-notice");
  if (gap) {
    expect(notice).toHaveTextContent("The selected range includes time before this hub instance started.");
    expect(notice).toHaveTextContent("Missing history does not mean there was no traffic.");
  } else {
    expect(notice).toBeNull();
  }
  expect(screen.queryByText("Hub restarted.")).not.toBeInTheDocument();
});

it("warns about lost history in Live only when the hub instance changes", () => {
  render(<App />);
  const start = "2026-01-01T10:00:00Z";
  currentSocket().stats(start);
  reconnectSocket();
  currentSocket().stats(start);
  expect(screen.queryByText("Hub restarted.")).not.toBeInTheDocument();

  reconnectSocket();
  currentSocket().stats("2026-01-01T10:02:00Z");
  expect(screen.getByText("Hub restarted.")).toBeVisible();
  expect(screen.getByText(/Pre-restart observation history is no longer available/)).toBeVisible();
});

it("refreshes a held investigation range when a new hub replaces the old one", async () => {
  history.replaceState(null, "", `?${new URLSearchParams(range)}`);
  const request = vi.mocked(fetch);
  const fallback = request.getMockImplementation()!;
  let afterRestart = false;
  request.mockImplementation((url, init) => afterRestart && String(url).startsWith("/api/entries?")
    ? Promise.resolve(Response.json([])) : fallback(url, init));
  render(<App />);
  currentSocket().stats("2026-01-01T09:00:00Z");
  expect(await screen.findByText("GET /cart")).toBeVisible();

  afterRestart = true;
  reconnectSocket();
  currentSocket().stats("2026-01-01T10:02:00Z");
  expect(screen.getByText(/Observation history unavailable/)).toBeVisible();
  expect(await screen.findByText("No retained traffic in this time range")).toBeVisible();
  expect(screen.queryByText("GET /cart")).not.toBeInTheDocument();
  expect(request.mock.calls.some(([url]) => String(url).startsWith("/api/coverage"))).toBe(false);
});

it("replaces a fixed dependency map snapshot after a hub restart", async () => {
  history.replaceState(null, "", `?${new URLSearchParams({ ...range, view: "map", focus: "shop/backend" })}`);
  const request = vi.mocked(fetch);
  const fallback = request.getMockImplementation()!;
  const dependency = { src: "store/web", dst: "shop/backend", count: 40, errors: 2, warnings: 0, p50Ms: 16, p95Ms: 75, maxMs: 100 };
  let graphReads = 0;
  request.mockImplementation((url, init) => String(url).startsWith("/api/graph?")
    ? Promise.resolve(Response.json({ edges: [graphReads++ === 0 ? dependency : { ...dependency, count: 12 }], totalEdges: 1 }))
    : fallback(url, init));
  render(<App />);
  const start = "2026-01-01T09:00:00Z";
  currentSocket().stats(start);
  const inbound = await screen.findByRole("table", { name: "Inbound" });
  expect(within(inbound).getByRole("cell", { name: "40" })).toBeVisible();
  reconnectSocket();
  currentSocket().stats(start);
  expect(graphReads).toBe(1);

  reconnectSocket();
  currentSocket().stats("2026-01-01T10:02:00Z");
  expect(screen.queryByRole("cell", { name: "40" })).not.toBeInTheDocument();
  expect(await screen.findByRole("cell", { name: "12" })).toBeVisible();
});

it("shows range and pagination failures as retryable states", async () => {
  history.replaceState(null, "", `?${new URLSearchParams(range)}`);
  let snapshots = 0;
  let olderPages = 0;
  vi.mocked(fetch).mockImplementation((url) => {
    if (!String(url).startsWith("/api/entries?")) return Promise.resolve(new Response(null, { status: 404 }));
    const query = new URL(String(url), location.origin).searchParams;
    if (query.has("before")) {
      olderPages++;
      return Promise.resolve(olderPages === 1 ? new Response(null, { status: 503 }) : Response.json([]));
    }
    snapshots++;
    return Promise.resolve(snapshots === 1 ? new Response(null, { status: 503 }) : Response.json([entry]));
  });
  render(<App />);
  expect(await findAlert("Request failed")).toBeVisible();
  fireEvent.click(screen.getByRole("button", { name: "Retry" }));
  expect(await screen.findByText("GET /cart")).toBeInTheDocument();

  fireEvent.click(screen.getByRole("button", { name: "load older" }));
  expect(await findAlert("Request failed")).toBeVisible();
  fireEvent.click(screen.getByRole("button", { name: "Retry loading older" }));
  expect(await screen.findByText("no more history")).toBeInTheDocument();
});

it("renders hub dependencies and opens the exact directed error pair within the incident range", async () => {
  const request = vi.mocked(fetch);
  const fallback = request.getMockImplementation()!;
  const graph = {
    totalEdges: 54, truncated: true,
    edges: [
      { src: "store/web", dst: "shop/backend", count: 40, errors: 2, warnings: 1, p50Ms: 16, p95Ms: 75, maxMs: 100 },
      { src: "shop/backend", dst: "10.0.0.8", count: 15, errors: 0, warnings: 0, p50Ms: 6, p95Ms: 20, maxMs: 20 },
    ],
  };
  request.mockImplementation((url, init) => String(url).startsWith("/api/graph?")
    ? Promise.resolve(Response.json(graph)) : fallback(url, init));
  const base = 'protocol == "http"';
  history.replaceState(null, "", `?${new URLSearchParams({ ...range, filter: base, focus: "shop/backend" })}`);
  render(<App />);

  const inbound = await screen.findByRole("table", { name: "Inbound" });
  expect(within(inbound).getByRole("rowheader")).toHaveTextContent("store/web → shop/backend");
  for (const value of ["40", "2", "5.0%", "16", "75"]) expect(within(inbound).getByRole("cell", { name: value })).toBeVisible();
  expect(within(screen.getByRole("table", { name: "Outbound" })).getByRole("rowheader")).toHaveTextContent("shop/backend → 10.0.0.8");
  expect(screen.getByText("Showing 2 of 54 edges (truncated).")).toBeVisible();

  fireEvent.change(screen.getByLabelText("Rank by"), { target: { value: "errors" } });
  const errors = await screen.findByRole("button", { name: "View errors for store/web → shop/backend" });
  fireEvent.click(errors);
  const chip = 'src.node == "store/web" and dst.node == "shop/backend" and status == "error"';
  expect(screen.getByRole("button", { name: `Remove filter ${chip}` })).toBeVisible();
  const params = new URLSearchParams(location.search);
  expect(params.get("view")).toBe("list");
  expect(params.get("focus")).toBe("shop/backend");
  expect(params.get("chip")).toBe(chip);
  expect(screen.getByRole("region", { name: "Traffic list" })).toHaveFocus();
  await waitFor(() => {
    const calls = request.mock.calls.map(([url]) => new URL(String(url), location.origin));
    const graph = calls.find((url) => url.pathname === "/api/graph" && url.searchParams.get("rank") === "errors");
    const list = calls.find((url) => url.pathname === "/api/entries" && url.searchParams.get("filter") === `(${base}) and (${chip})`);
    expect(graph?.searchParams.get("focus")).toBe("shop/backend");
    expect(graph?.searchParams.get("filter")).toBe(base);
    for (const url of [graph, list]) {
      expect(url?.searchParams.get("since")).toBe(range.since);
      expect(url?.searchParams.get("until")).toBe(range.until);
    }
  });
});

it("saves, reloads, renames, applies and deletes a fixed focused view", async () => {
  localStorage.removeItem("k8shark.savedViews");
  const user = userEvent.setup();
  const saved = new URLSearchParams({ ...range, filter: "http", status: "error", chip: 'src.namespace == "store"', view: "map", focus: "shop/backend" });
  history.replaceState(null, "", `?${saved}`);
  const first = render(<App />);
  await user.click(screen.getByText("Saved views"));
  await user.click(screen.getByRole("button", { name: "Save view" }));
  await user.type(screen.getByRole("textbox", { name: "View name" }), "Incident");
  await user.click(screen.getByRole("button", { name: "Save" }));
  first.unmount();

  history.replaceState(null, "", "/");
  render(<App />);
  await user.click(screen.getByText("Saved views"));
  await user.selectOptions(screen.getByLabelText("Saved view"), "Incident");
  await user.click(screen.getByRole("button", { name: "Rename view" }));
  const name = screen.getByRole("textbox", { name: "View name" });
  await user.clear(name);
  await user.type(name, "Backend errors");
  await user.click(screen.getByRole("button", { name: "Rename" }));
  await user.click(screen.getByRole("button", { name: "Apply view" }));
  const applied = new URLSearchParams(location.search);
  for (const [key, value] of saved) expect(applied.get(key)).toBe(value);

  await user.click(screen.getByText("Saved views"));
  await user.click(screen.getByRole("button", { name: "Delete view" }));
  expect(screen.queryByRole("option", { name: "Backend errors" })).not.toBeInTheDocument();
});

it("applies a saved live view when storage reads and writes throw", async () => {
  const user = userEvent.setup();
  const original = localStorage;
  vi.stubGlobal("localStorage", {
    ...original,
    getItem: () => { throw new Error("blocked"); },
    setItem: () => { throw new Error("blocked"); },
  });
  render(<App />);
  await user.click(screen.getByText("Saved views"));
  await user.click(screen.getByRole("button", { name: "Save view" }));
  await user.type(screen.getByRole("textbox", { name: "View name" }), "Live incident");
  await user.click(screen.getByRole("button", { name: "Save" }));
  expect(screen.getByText("Saved views are available until this page is reloaded.")).toBeVisible();

  await user.click(screen.getByRole("button", { name: "5m" }));
  expect(new URLSearchParams(location.search).has("since")).toBe(true);
  await user.click(screen.getByRole("button", { name: "Apply view" }));
  expect(screen.getByRole("button", { name: "Live" })).toHaveAttribute("aria-pressed", "true");
  expect(new URLSearchParams(location.search).has("since")).toBe(false);
});

it.each(["list", "map"])("shows the linked entry and copies its exact %s scope", async (view) => {
  const expected = new URLSearchParams({ ...range, filter: "http", protocol: "http", chip: "elapsedMs > 0", focus: "shop/backend", view, entry: entry.id });
  history.replaceState(null, "", `?${expected}`);
  const user = userEvent.setup();
  const writeText = vi.spyOn(navigator.clipboard, "writeText").mockResolvedValue();
  try {
    render(<App />);
    await screen.findByRole("button", { name: "Copy finding" });
    await user.click(screen.getByRole("button", { name: "Copy link" }));
    expect(writeText).toHaveBeenCalledOnce();
    const [url] = writeText.mock.calls[0];
    const actual = new URL(url).searchParams;
    expect(Object.fromEntries(actual)).toEqual(Object.fromEntries(expected));
    expect(new URL(url).href).toBe(location.href);
  } finally {
    writeText.mockRestore();
  }
});

it("keeps a missing entry permalink and its scope open after a 404", async () => {
  const params = new URLSearchParams({ ...range, filter: "http", entry: "aged/out" });
  history.replaceState(null, "", `?${params}`);
  render(<App />);
  expect(await screen.findByText("Entry no longer retained.")).toBeVisible();
  expect(screen.getByText("GET /cart")).toBeVisible();
  expect(Object.fromEntries(new URLSearchParams(location.search))).toEqual(Object.fromEntries(params));
  fireEvent.click(screen.getByRole("button", { name: "Dismiss" }));
  expect(screen.queryByText("Entry no longer retained.")).not.toBeInTheDocument();
  expect(new URLSearchParams(location.search).get("since")).toBe(range.since);
});

it("keeps arrow navigation in List and lets Enter move focus to the selected evidence", async () => {
  const user = userEvent.setup();
  const rows = [entry, { ...entry, id: "demo/2", request: { summary: "GET /checkout" } }];
  history.replaceState(null, "", `?${new URLSearchParams(range)}`);
  vi.mocked(fetch).mockImplementation((url) => Promise.resolve(String(url).startsWith("/api/entries?")
    ? Response.json(rows) : new Response(null, { status: 404 })));
  render(<App />);
  await screen.findByText("GET /checkout");
  const list = screen.getByRole("region", { name: "Traffic list" });
  list.focus();
  await user.keyboard("{ArrowDown}{ArrowDown}");
  expect(list).toHaveFocus();
  expect(new URLSearchParams(location.search).get("entry")).toBe("demo/2");
  await user.keyboard("{Enter}");
  expect(screen.getByRole("button", { name: "close" })).toHaveFocus();
});

it("consumes Escape in suggestions and the compare dialog before closing details", async () => {
  const user = userEvent.setup();
  const rows = [entry, { ...entry, id: "demo/2", request: { summary: "GET /checkout" } }];
  history.replaceState(null, "", `?${new URLSearchParams(range)}`);
  vi.mocked(fetch).mockImplementation((url) => {
    if (url === "/api/fields") return Promise.resolve(Response.json({ fields: [{ name: "protocol", type: "string", operators: ["=="] }] }));
    if (String(url).startsWith("/api/entries?")) return Promise.resolve(Response.json(rows));
    return Promise.resolve(new Response(null, { status: 404 }));
  });

  render(<App />);
  const list = within(screen.getByRole("region", { name: "Traffic list" }));
  await user.click(await list.findByRole("button", { name: /GET \/cart/ }));
  const detail = screen.getByRole("button", { name: "Copy finding" });
  const filter = screen.getByRole("combobox", { name: "IFL filter expression" });
  await user.click(filter);
  await screen.findByRole("listbox");
  await user.keyboard("{Escape}");
  expect(screen.queryByRole("listbox")).not.toBeInTheDocument();
  expect(detail).toBeVisible();

  for (const pin of list.getAllByRole("checkbox")) await user.click(pin);
  const trigger = screen.getByRole("button", { name: "compare pinned (2)" });
  await user.click(trigger);
  const dialog = within(screen.getByRole("dialog", { name: "Compare entries" }));
  const close = dialog.getByRole("button", { name: "close compare" });
  const content = dialog.getByRole("region", { name: "Entry comparison" });
  expect(close).toHaveFocus();
  await user.tab({ shift: true });
  expect(content).toHaveFocus();
  await user.tab();
  expect(close).toHaveFocus();
  await user.keyboard("{Escape}");
  expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  expect(trigger).toHaveFocus();
  expect(detail).toBeVisible();

  await user.keyboard("{Escape}");
  expect(detail).not.toBeInTheDocument();
});

it("restores compare focus by entry id, then falls back to List when that row scrolls away", async () => {
  const user = userEvent.setup();
  const rows = Array.from({ length: 100 }, (_, index) => ({
    ...entry, id: `demo/${index}`, seq: 100 - index, request: { summary: `GET /item/${index}` },
  }));
  history.replaceState(null, "", `?${new URLSearchParams(range)}`);
  vi.mocked(fetch).mockImplementation((url) => Promise.resolve(String(url).startsWith("/api/entries?")
    ? Response.json(rows) : new Response(null, { status: 404 })));
  render(<App />);
  const list = screen.getByRole("region", { name: "Traffic list" });
  const getRow = () => within(list).getByRole("button", { name: /GET \/item\/0\b/ });
  await user.click(await within(list).findByRole("checkbox", { name: "pin GET /item/0 to compare" }));
  await user.click(within(list).getByRole("checkbox", { name: "pin GET /item/1 to compare" }));

  getRow().focus();
  await user.keyboard("c{Escape}");
  expect(getRow()).toHaveFocus();

  const first = getRow();
  await user.keyboard("c");
  expect(screen.getByRole("dialog", { name: "Compare entries" })).toBeVisible();
  list.scrollTop = 2200;
  fireEvent.scroll(list);
  await waitFor(() => expect(first).not.toBeInTheDocument());
  await user.keyboard("{Escape}");
  expect(list).toHaveFocus();
});

it("switches views from the nav landmark and keeps every tab's pressed state in sync", () => {
  history.replaceState(null, "", `?${new URLSearchParams(range)}`);
  render(<App />);
  const nav = screen.getByRole("navigation", { name: "Views" });
  const tabs = within(nav).getAllByRole("button");
  expect(tabs).toHaveLength(8);
  expect(tabs.every((t) => t.hasAttribute("aria-pressed"))).toBe(true);

  fireEvent.click(within(nav).getByRole("button", { name: "Top" }));
  expect(within(nav).getByRole("button", { name: "Top" })).toHaveAttribute("aria-pressed", "true");
  expect(within(nav).getByRole("button", { name: "List" })).toHaveAttribute("aria-pressed", "false");
  expect(new URLSearchParams(location.search).get("view")).toBe("top");

  fireEvent.click(within(nav).getByRole("button", { name: "List" }));
  expect(within(nav).getByRole("button", { name: "List" })).toHaveAttribute("aria-pressed", "true");
  expect(new URLSearchParams(location.search).has("view")).toBe(false);
});

it("contains a crashing view behind the per-view error boundary", async () => {
  // React logs the caught exception (and the boundary logs it again); keep
  // the test output clean.
  const errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
  try {
    render(<App />);
    fireEvent.click(within(screen.getByRole("navigation", { name: "Views" })).getByRole("button", { name: "Policies" }));

    const alert = await findAlert("The policies view failed to render.");
    expect(alert).toHaveTextContent("policy inventory exploded");
    // The rest of the page survives the crash (L9): header, filter bar and
    // view nav are all still there.
    expect(screen.getByRole("combobox", { name: "IFL filter expression" })).toBeVisible();
    expect(screen.getByRole("navigation", { name: "Views" })).toBeVisible();

    // Reloading while the view still throws keeps the notice instead of
    // blanking the page…
    fireEvent.click(screen.getByRole("button", { name: "Reload view" }));
    expect(await findAlert("The policies view failed to render.")).toBeVisible();

    // …and once the fault clears, Reload view brings the view back.
    policiesView.crash = false;
    fireEvent.click(screen.getByRole("button", { name: "Reload view" }));
    expect(await screen.findByText("policies recovered")).toBeVisible();
    expect(screen.queryByText("The policies view failed to render.")).toBeNull();
  } finally {
    policiesView.crash = true;
    errorSpy.mockRestore();
  }
});
