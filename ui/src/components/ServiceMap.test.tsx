import { afterEach, describe, expect, it, vi, beforeEach } from "vitest";
import { act, fireEvent, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { ServiceMap } from "./ServiceMap";
import type { Entry } from "../types";

function entry(overrides: Partial<Entry> & { id: string }): Entry {
  return {
    protocol: "http",
    timestamp: "2026-01-01T00:00:00.000Z",
    elapsedMs: 10,
    node: "node-1",
    src: { ip: "10.0.0.1", port: 1234, name: "frontend", namespace: "shop" },
    dst: { ip: "10.0.0.2", port: 80, name: "backend", namespace: "shop" },
    request: { summary: "GET /" },
    response: {},
    status: "success",
    statusCode: 200,
    ...overrides,
  };
}

beforeEach(() => {
  vi.clearAllMocks();
});
afterEach(() => vi.unstubAllGlobals());

describe("ServiceMap", () => {
  it("shows a placeholder when there's no traffic yet", () => {
    render(<ServiceMap entries={[]} />);
    expect(screen.getByText(/no traffic yet/i)).toBeInTheDocument();
  });

  it("can retry a failed focused graph for a fixed range", async () => {
    const fetcher = vi.fn()
      .mockResolvedValueOnce(new Response(null, { status: 503 }))
      .mockResolvedValueOnce(Response.json({ edges: [], totalEdges: 0, truncated: false }));
    vi.stubGlobal("fetch", fetcher);
    render(<ServiceMap entries={[]} focus="shop/backend"
      range={{ since: "2026-01-01T00:00:00Z", until: "2026-01-01T00:05:00Z" }} />);
    expect(await screen.findByRole("alert")).toHaveTextContent("Could not load dependencies.");
    await userEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByText("Showing 0 of 0 edges.")).toBeVisible();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(fetcher.mock.calls[0][0]).toBe(fetcher.mock.calls[1][0]);
  });

  it("renders a node per distinct service and a legend entry per namespace", () => {
    render(<ServiceMap entries={[entry({ id: "a" })]} />);
    expect(screen.getByText("frontend.shop")).toBeInTheDocument();
    expect(screen.getByText("backend.shop")).toBeInTheDocument();
    expect(screen.getByText("shop")).toBeInTheDocument(); // legend
  });

  it("focuses the namespace-qualified workload on click", async () => {
    const user = userEvent.setup();
    const onFocus = vi.fn();
    render(<ServiceMap entries={[entry({ id: "a", src: { ip: "10.0.0.1", port: 1, name: "frontend-123", workload: "frontend", namespace: "shop" } })]} onFocus={onFocus} />);

    await user.click(screen.getByRole("button", { name: /frontend\.shop/i }));
    expect(onFocus).toHaveBeenCalledWith("shop/frontend");
  });

  it("falls back to a namespaced IP when the node has no resolved name", async () => {
    const user = userEvent.setup();
    const onFocus = vi.fn();
    const noName = entry({ id: "a", src: { ip: "10.0.9.9", port: 1, namespace: "shop" } });
    render(<ServiceMap entries={[noName]} onFocus={onFocus} />);

    await user.click(screen.getByRole("button", { name: /10\.0\.9\.9/i }));
    expect(onFocus).toHaveBeenCalledWith("shop/10.0.9.9");
  });

  it("activates a node with the keyboard (Enter), same as a click", async () => {
    const user = userEvent.setup();
    const onFocus = vi.fn();
    render(<ServiceMap entries={[entry({ id: "a" })]} onFocus={onFocus} />);

    screen.getByRole("button", { name: /frontend\.shop/i }).focus();
    await user.keyboard("{Enter}");
    expect(onFocus).toHaveBeenCalledWith("shop/frontend");
  });

  it("renders a self-loop count instead of dropping a service's calls to itself", () => {
    const selfCall = entry({
      id: "a",
      src: { ip: "10.0.0.1", port: 1, name: "cache", namespace: "shop" },
      dst: { ip: "10.0.0.1", port: 1, name: "cache", namespace: "shop" },
    });
    render(<ServiceMap entries={[selfCall]} />);
    expect(screen.getByText("×1")).toBeInTheDocument();
  });

  // The graph is deliberately no longer keyed on the `entries` array identity
  // (useHub hands down a brand-new array every animation frame); it rebuilds
  // from a ref on a slow tick instead. That's invisible in normal use but very
  // visible if it breaks — the map would silently freeze on its first frame —
  // so pin both halves: no rebuild on identity alone, a rebuild on the tick.
  it("re-aggregates newly arrived entries on the rebuild tick", () => {
    vi.useFakeTimers();
    try {
      const first = [entry({ id: "a" })];
      const { rerender } = render(<ServiceMap entries={first} />);
      expect(screen.getByText("frontend.shop")).toBeInTheDocument();
      expect(screen.queryByText("cache.shop")).not.toBeInTheDocument();

      const withCache = [
        entry({ id: "b", src: { ip: "10.0.0.9", port: 5, name: "cache", namespace: "shop" } }),
        ...first,
      ];
      rerender(<ServiceMap entries={withCache} />);
      expect(screen.queryByText("cache.shop")).not.toBeInTheDocument();

      act(() => {
        vi.advanceTimersByTime(600);
      });
      expect(screen.getByText("cache.shop")).toBeInTheDocument();
    } finally {
      vi.useRealTimers();
    }
  });

  // Edge aggregation moved from a single map keyed on a `${from}→${to}` string
  // to a nested from→to→edge map. Same grouping, no string keys — these pin the
  // grouping so a mis-nested lookup can't silently split or merge edges.
  it("aggregates repeated calls between the same pair into a single edge", () => {
    render(<ServiceMap entries={[entry({ id: "a" }), entry({ id: "b" }), entry({ id: "c" })]} />);
    expect(screen.getByText(/2 services · 1 links/)).toBeInTheDocument();
  });

  it("keeps each direction between a pair as its own edge", () => {
    const forward = entry({ id: "a" });
    const back = entry({ id: "b", src: forward.dst, dst: forward.src });
    render(<ServiceMap entries={[forward, back]} />);
    expect(screen.getByText(/2 services · 2 links/)).toBeInTheDocument();
  });

  it("counts every call of a self-loop into one edge", () => {
    const self = { ip: "10.0.0.1", port: 1, name: "cache", namespace: "shop" };
    const selfCall = (id: string) => entry({ id, src: self, dst: self });
    render(<ServiceMap entries={[selfCall("a"), selfCall("b"), selfCall("c")]} />);
    expect(screen.getByText("×3")).toBeInTheDocument();
  });

  it("averages only measured latency while retaining calls and errors", () => {
    const { container, rerender } = render(<ServiceMap entries={[
      entry({ id: "timed", elapsedMs: 100 }),
      entry({ id: "open", elapsedMs: 0, response: { http: { bodyState: "open" } }, status: "error" }),
      entry({ id: "unpaired", pairing: "unpaired-request" }),
      entry({ id: "unknown", latencyUnknown: true }),
    ]} />);
    const hoverEdge = () => fireEvent.mouseEnter(container.querySelector('line[stroke="transparent"]')!);
    hoverEdge();
    expect(container.querySelector(".map-tooltip")).toHaveTextContent("calls4");
    expect(container.querySelector(".map-tooltip")).toHaveTextContent("avg latency100 ms");
    expect(container.querySelector(".map-tooltip")).toHaveTextContent("errors1");
    rerender(<ServiceMap filter="zero" entries={[entry({ id: "zero", elapsedMs: 0 }), entry({ id: "hundred", elapsedMs: 100 })]} />);
    hoverEdge();
    expect(container.querySelector(".map-tooltip")).toHaveTextContent("avg latency50 ms");
    rerender(<ServiceMap filter="none" entries={[entry({ id: "missing", latencyUnknown: true })]} />);
    hoverEdge();
    expect(container.querySelector(".map-tooltip")).toHaveTextContent("avg latency—");
  });

  it("shows server p95 for focused edges", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(Response.json({
      edges: [{ src: "shop/frontend", dst: "shop/backend", count: 2, errors: 0, p95Ms: 125 }],
      totalEdges: 1, truncated: false,
    })));
    const { container } = render(<ServiceMap entries={[]} focus="shop/frontend" />);
    await screen.findByText("Showing 1 of 1 edges.");
    fireEvent.mouseEnter(container.querySelector('line[stroke="transparent"]')!);
    expect(container.querySelector(".map-tooltip")).toHaveTextContent("p95 latency125 ms");
  });

  it("removes stale nodes immediately on filter change and clear", () => {
    vi.useFakeTimers();
    try {
      const onFocus = vi.fn();
      const first = [entry({ id: "a" })];
      const replacement = [entry({ id: "b", src: { ip: "10.0.0.9", port: 5, name: "cache", namespace: "shop" } })];
      const { rerender } = render(<ServiceMap entries={first} filter="a" onFocus={onFocus} />);
      rerender(<ServiceMap entries={replacement} filter="b" onFocus={onFocus} />);
      expect(screen.queryByRole("button", { name: /frontend\.shop/i })).not.toBeInTheDocument();
      expect(screen.getByRole("button", { name: /cache\.shop/i })).toBeInTheDocument();
      rerender(<ServiceMap entries={[]} filter="b" onFocus={onFocus} />);
      expect(screen.queryByRole("button", { name: /cache\.shop/i })).not.toBeInTheDocument();
      expect(onFocus).not.toHaveBeenCalled();
    } finally {
      vi.useRealTimers();
    }
  });

  it("switches the entry window via the toolbar buttons", async () => {
    const user = userEvent.setup();
    render(<ServiceMap entries={[entry({ id: "a" })]} />);
    const btn800 = screen.getByRole("button", { name: "800" });
    expect(btn800).toHaveClass("active");
    await user.click(screen.getByRole("button", { name: "200" }));
    expect(screen.getByRole("button", { name: "200" })).toHaveClass("active");
    expect(btn800).not.toHaveClass("active");
  });
});
