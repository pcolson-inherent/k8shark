import { describe, expect, it, vi, afterEach } from "vitest";
import { act, render, waitFor, fireEvent, screen } from "@testing-library/react";
import { TopView } from "./TopView";
import type { GroupSummary } from "../types";

function group(key: string, count: number, errors = 0, p50 = 10, p95 = 20): GroupSummary {
  return {
    key,
    count,
    errors,
    warnings: 0,
    latencySamples: count,
    p50Ms: p50,
    p95Ms: p95,
    maxMs: p95,
    firstSeen: "2026-01-01T00:00:00Z",
    lastSeen: "2026-01-01T00:01:00Z",
  };
}

function stubSummary(groups: GroupSummary[]) {
  vi.stubGlobal(
    "fetch",
    vi.fn(() =>
      Promise.resolve({ ok: true, json: () => Promise.resolve({ groupBy: "workload", total: 42, groups }) })
    )
  );
}

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

describe("TopView", () => {
  it("renders no header-only table while loading or when no group qualifies", async () => {
    let answer!: (groups: GroupSummary[]) => void;
    vi.stubGlobal("fetch", vi.fn((url: string) => url.startsWith("/api/summary")
      ? new Promise((resolve) => {
        answer = (groups) => resolve({ ok: true, json: () => Promise.resolve({ groupBy: "workload", total: 0, groups }) });
      })
      : new Promise(() => {})));
    render(<TopView filter="" onApply={vi.fn()} />);
    expect(screen.getByText("Loading groups…")).toBeVisible();
    expect(screen.queryByRole("table")).not.toBeInTheDocument();

    await act(async () => answer([]));
    expect(screen.getByText("No ranked groups")).toBeVisible();
    expect(screen.queryByRole("table")).not.toBeInTheDocument();
  });

  it("renders one row per group from /api/summary", async () => {
    stubSummary([group("shop/checkout", 30), group("shop/frontend", 12)]);
    const { container } = render(<TopView filter="" onApply={vi.fn()} />);
    await waitFor(() => expect(container.querySelectorAll(".top-row")).toHaveLength(2));
    expect(container.textContent).toContain("shop/checkout");
    expect(container.textContent).toContain("shop/frontend");
  });

  it("fetches with the active filter and group-by", async () => {
    stubSummary([group("shop/checkout", 5)]);
    render(<TopView filter='protocol == "http"' onApply={vi.fn()} />);
    await waitFor(() => expect(fetch).toHaveBeenCalled());
    const url = (fetch as unknown as ReturnType<typeof vi.fn>).mock.calls[0][0] as string;
    expect(url).toContain("groupBy=workload");
    expect(url).toContain("filter=protocol");
  });

  it("uses a namespace-qualified workload pivot with the same fallback fields as the hub", async () => {
    const onApply = vi.fn();
    stubSummary([group("shop/checkout", 30)]);
    render(<TopView filter="" onApply={onApply} />);
    fireEvent.click(await screen.findByRole("button", { name: "shop/checkout" }));
    expect(onApply).toHaveBeenCalledWith(
      '(src.namespace == "shop" and (src.workload == "checkout" or (src.workload == "" and (src.name == "checkout" or (src.name == "" and src.ip == "checkout"))))) or ' +
      '(dst.namespace == "shop" and (dst.workload == "checkout" or (dst.workload == "" and (dst.name == "checkout" or (dst.name == "" and dst.ip == "checkout")))))'
    );
  });

  it("sorts the busiest groups locally on an older hub", async () => {
    stubSummary([group("a", 5, 0, 100), group("b", 50, 0, 5)]);
    const { container, getByText } = render(<TopView filter="" onApply={vi.fn()} />);
    // default sort: calls desc -> b (50) first
    await waitFor(() => expect(container.querySelector(".top-row .top-key")?.textContent).toBe("b"));
    expect(screen.getByText(/ranked among the busiest 2/)).toBeInTheDocument();
    // sort by p50 desc -> a (100ms) first
    fireEvent.click(getByText(/p50 ms/i));
    await waitFor(() => expect(container.querySelector(".top-row .top-key")?.textContent).toBe("a"));
  });
});

it("requests server ranking, directions, a time range and a sample minimum", async () => {
  const range = { since: "2026-01-01T10:00:00Z", until: "2026-01-01T10:05:00Z" };
  const fetchSummary = vi.fn((url: string) => {
    const q = new URL(url, location.origin).searchParams;
    const rows = q.get("sort") === "p95" && q.get("order") === "desc"
      ? [group("slow", 7, 0, 100, 200), group("busy", 50, 0, 5, 10)]
      : [group("busy", 50, 0, 5, 10), group("slow", 7, 0, 100, 200)];
    return Promise.resolve(Response.json({ total: 70, totalGroups: 12, truncated: true, groups: rows }));
  });
  vi.stubGlobal("fetch", fetchSummary);
  const onApply = vi.fn();
  const { container } = render(<TopView filter="A or B" range={range} onApply={onApply} />);

  const lastQuery = () => new URL(fetchSummary.mock.lastCall![0], location.origin).searchParams;
  await screen.findByText(/2 of 12 groups/);
  expect(lastQuery().get("sort")).toBe("count");
  expect(lastQuery().get("minCount")).toBe("1");
  expect(lastQuery().get("since")).toBe(range.since);
  expect(lastQuery().get("until")).toBe(range.until);
  expect(lastQuery().get("filter")).toBe("A or B");
  expect(screen.queryByText(/ranked among the busiest/)).not.toBeInTheDocument();

  fireEvent.click(screen.getByRole("button", { name: /p95 ms/i }));
  await waitFor(() => expect(container.querySelector(".top-key")?.textContent).toBe("slow"));
  expect(lastQuery().get("sort")).toBe("p95");
  expect(lastQuery().get("order")).toBe("desc");
  expect(lastQuery().get("minCount")).toBe("5");
  expect(screen.getAllByText("n=7")).toHaveLength(3);

  fireEvent.click(screen.getByRole("button", { name: /p95 ms/i }));
  await waitFor(() => expect(container.querySelector(".top-key")?.textContent).toBe("busy"));
  expect(lastQuery().get("order")).toBe("asc");

  fireEvent.change(screen.getByRole("spinbutton", { name: /min samples/i }), { target: { value: "30" } });
  expect(lastQuery().get("minCount")).toBe("30");
  fireEvent.change(screen.getByRole("combobox", { name: /group by/i }), { target: { value: "dst.workload" } });
  expect(lastQuery().get("groupBy")).toBe("dst.workload");
  fireEvent.click(await screen.findByRole("button", { name: "busy" }));
  expect(onApply).toHaveBeenLastCalledWith('dst.workload == "busy"');

  fireEvent.change(screen.getByRole("combobox", { name: /group by/i }), { target: { value: "src.workload" } });
  expect(lastQuery().get("groupBy")).toBe("src.workload");
  fireEvent.click(await screen.findByRole("button", { name: /^Errors/ }));
  expect(lastQuery().get("sort")).toBe("errors");
});

it("keeps the previous groups visible with an age and stale indicator after a failed poll", async () => {
  vi.useFakeTimers();
  const rows = [group("checkout", 7)];
  const success = () => Response.json({ total: 7, totalGroups: 1, groups: rows });
  const summary = vi.fn()
    .mockResolvedValueOnce(success())
    .mockResolvedValueOnce(new Response(null, { status: 503 }))
    .mockResolvedValueOnce(success());
  vi.stubGlobal("fetch", summary);
  await act(async () => { render(<TopView filter="" onApply={vi.fn()} />); });
  expect(screen.getByText("Updated 0s ago")).toBeInTheDocument();

  await act(async () => vi.advanceTimersByTimeAsync(5000));
  expect(screen.getByText("checkout")).toBeInTheDocument();
  expect(screen.getByText("Updated 5s ago")).toBeInTheDocument();
  expect(screen.getByRole("alert")).toHaveTextContent("Stale results · refresh failed.");

  await act(async () => vi.advanceTimersByTimeAsync(5000));
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  expect(screen.getByText("Updated 0s ago")).toBeInTheDocument();
});

it("offers a retry if Top has never loaded", async () => {
  vi.stubGlobal("fetch", vi.fn()
    .mockResolvedValueOnce(new Response(null, { status: 503 }))
    .mockResolvedValueOnce(Response.json({ total: 7, totalGroups: 1, groups: [group("checkout", 7)] })));
  render(<TopView filter="" onApply={vi.fn()} />);
  expect(await screen.findByRole("alert")).toHaveTextContent("Request failed");
  expect(screen.queryByText("0 groups · 0 entries")).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Retry" }));
  expect(await screen.findByText("checkout")).toBeInTheDocument();
});
