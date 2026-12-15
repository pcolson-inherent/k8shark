import { describe, expect, it, vi, beforeEach } from "vitest";
import { fireEvent, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { TrafficTable } from "./TrafficTable";
import { PROTO_COLORS, UNKNOWN_PROTO_COLOR } from "../constants";
import type { Entry } from "../types";

// jsdom implements no table layout at all, so the column-sizing invariant the
// traffic table depends on can only be checked against the stylesheet text —
// read off disk, because vitest stubs CSS imports out (`test.css` defaults to
// false, so even `?raw` comes back empty). The module specifier is a variable
// and `import.meta.dirname` is cast because @types/node isn't a dependency
// here; both stay resolvable for `tsc -b`, which type-checks the tests too.
const fsModule = "node:fs";
const { readFileSync } = await import(/* @vite-ignore */ fsModule);
const styles: string = readFileSync(
  `${(import.meta as ImportMeta & { dirname: string }).dirname}/../styles.css`,
  "utf8"
);
// The dedicated sheet the table components import (bundled before styles.css,
// so its overrides rely on higher specificity — pinned there, not here).
const detailStyles: string = readFileSync(
  `${(import.meta as ImportMeta & { dirname: string }).dirname}/traffic-detail.css`,
  "utf8"
);

function entry(overrides: Partial<Entry> & { id: string }): Entry {
  return {
    protocol: "http",
    timestamp: "2026-01-01T00:00:00.000Z",
    elapsedMs: 10,
    node: "node-1",
    src: { ip: "10.0.0.1", port: 1234, name: "frontend" },
    dst: { ip: "10.0.0.2", port: 80, name: "backend" },
    request: { summary: "GET /" },
    response: {},
    status: "success",
    statusCode: 200,
    ...overrides,
  };
}

const baseProps = {
  selectedId: null,
  onSelect: vi.fn(),
  onLoadOlder: vi.fn(),
  loadingOlder: false,
  noMoreHistory: false,
  pinnedIds: new Set<string>(),
  onTogglePin: vi.fn(),
  onCompare: vi.fn(),
};

beforeEach(() => {
  localStorage.clear();
  vi.clearAllMocks();
});

describe("TrafficTable", () => {
  it("shows the empty state when there are no entries", () => {
    render(<TrafficTable {...baseProps} entries={[]} />);
    expect(screen.getByText(/waiting for traffic/i)).toBeInTheDocument();
  });

  it("shows a gRPC error beside its HTTP 200 status", () => {
    render(<TrafficTable {...baseProps} entries={[
      entry({ id: "grpc", compact: true, status: "error", http2: {
        streamId: 3, outcome: "complete", grpc: { status: 14 },
      } }),
    ]} />);
    expect(screen.getByText("200")).toBeInTheDocument();
    expect(screen.getByText("gRPC 14")).toBeInTheDocument();
    // The symbolic name lives in the tooltip only — the visible/accessible
    // text stays "gRPC 14" so the row's computed name is unchanged.
    // (toHaveAttribute doesn't take regexes; match on the raw attribute.)
    expect(screen.getByText("gRPC 14").getAttribute("title")).toMatch(/UNAVAILABLE/);
  });

  it("names gRPC status 16 UNAUTHENTICATED, not UNKNOWN (which is 2)", () => {
    render(<TrafficTable {...baseProps} entries={[
      entry({ id: "grpc", compact: true, status: "error", http2: {
        streamId: 3, outcome: "complete", grpc: { status: 16 },
      } }),
    ]} />);
    expect(screen.getByText("gRPC 16").getAttribute("title")).toMatch(/· UNAUTHENTICATED$/);
  });

  it("does not label a status-neutral Kafka exchange as ok", () => {
    render(<TrafficTable {...baseProps} entries={[
      entry({ id: "fetch", protocol: "kafka", status: "", statusCode: 0 }),
    ]} />);
    expect(screen.getByText("unknown")).toBeInTheDocument();
    expect(screen.queryByText("ok")).not.toBeInTheDocument();
  });

  it("does not label a one-way Memcached command as successful", () => {
    render(<TrafficTable {...baseProps} entries={[
      entry({
        id: "store", protocol: "memcached", status: "", statusCode: 0,
        request: { summary: "set", memcached: { command: "set", outcome: "noreply" } },
      }),
    ]} />);
    expect(screen.getByText("no reply requested")).toBeInTheDocument();
    expect(screen.queryByText("ok")).not.toBeInTheDocument();
  });

  it("badges non-allow AppSec checks without replacing the captured HTTP status", () => {
    const checkedAt = "2026-01-01T00:00:00.000Z";
    render(<TrafficTable {...baseProps} entries={[
      entry({ id: "ban", appsec: { action: "ban", httpStatus: 403, checkedAt } }),
      entry({ id: "allow", appsec: { action: "allow", httpStatus: 200, checkedAt } }),
    ]} />);
    expect(screen.getByText("AppSec: ban")).toBeInTheDocument();
    expect(screen.queryByText("AppSec: allow")).not.toBeInTheDocument();
    expect(screen.getAllByText("200")).toHaveLength(2);
  });

  it("renders a row per entry and calls onSelect on click", async () => {
    const user = userEvent.setup();
    const onSelect = vi.fn();
    const entries = [entry({ id: "a", request: { summary: "GET /a" } }), entry({ id: "b", request: { summary: "GET /b" } })];
    render(<TrafficTable {...baseProps} entries={entries} onSelect={onSelect} />);

    expect(screen.getByText("GET /a")).toBeInTheDocument();
    expect(screen.getByText("GET /b")).toBeInTheDocument();

    await user.click(screen.getByText("GET /a"));
    expect(onSelect).toHaveBeenCalledWith(entries[0]);
  });

  it("sorts by latency from the keyboard and exposes the active order", async () => {
    const user = userEvent.setup();
    const entries = [
      entry({ id: "slow", elapsedMs: 300, request: { summary: "slow" } }),
      entry({ id: "fast", elapsedMs: 10, request: { summary: "fast" } }),
      entry({ id: "mid", elapsedMs: 100, request: { summary: "mid" } }),
    ];
    render(<TrafficTable {...baseProps} entries={entries} />);

    const summaries = () => Array.from(document.querySelectorAll("td.col-summary")).map((td) => td.textContent);

    const latencyHeader = screen.getByRole("columnheader", { name: "latency" });
    screen.getByRole("button", { name: "latency" }).focus();
    await user.keyboard("{Enter}");
    expect(latencyHeader).toHaveAttribute("aria-sort", "ascending");
    expect(summaries()).toEqual(["fast", "mid", "slow"]);

    await user.keyboard(" ");
    expect(latencyHeader).toHaveAttribute("aria-sort", "descending");
    expect(summaries()).toEqual(["slow", "mid", "fast"]);

    await user.keyboard("{Enter}");
    expect(latencyHeader).not.toHaveAttribute("aria-sort");
    // Reset to arrival order (the order passed in via `entries`).
    expect(summaries()).toEqual(["slow", "fast", "mid"]);
  });

  it("toggles optional columns via the column picker and persists the choice", async () => {
    const user = userEvent.setup();
    render(<TrafficTable {...baseProps} entries={[entry({ id: "a" })]} />);

    expect(screen.queryByRole("columnheader", { name: "node" })).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /columns/i }));
    await user.click(screen.getByRole("menuitemcheckbox", { name: "node" }));
    expect(screen.getByRole("columnheader", { name: "node" })).toBeInTheDocument();

    const stored = JSON.parse(localStorage.getItem("k8shark.columns") || "[]");
    expect(stored).toContain("node");
  });

  it("drives the column picker as an accessible checkable menu", async () => {
    const user = userEvent.setup();
    render(<TrafficTable {...baseProps} entries={[entry({ id: "a" })]} />);

    const trigger = screen.getByRole("button", { name: /columns/i });
    await user.click(trigger);
    const menu = screen.getByRole("menu");
    // First optional column in ALL_COLUMNS order; focus lands on it at open.
    const summaryItem = within(menu).getByRole("menuitemcheckbox", { name: "summary" });
    expect(summaryItem).toHaveFocus();
    expect(summaryItem).toHaveAttribute("aria-checked", "true"); // visible by default

    await user.keyboard("{ArrowDown}");
    expect(within(menu).getByRole("menuitemcheckbox", { name: "source" })).toHaveFocus();

    // Enter toggles the focused item: the column disappears and the check flips.
    await user.keyboard("{Enter}");
    expect(within(menu).getByRole("menuitemcheckbox", { name: "source" })).toHaveAttribute("aria-checked", "false");
    expect(screen.queryByRole("columnheader", { name: "source" })).not.toBeInTheDocument();

    // Home/End jump to the ends of the menu.
    await user.keyboard("{End}");
    expect(within(menu).getByRole("menuitemcheckbox", { name: "packets" })).toHaveFocus();

    // Escape closes the menu and restores focus to the trigger.
    await user.keyboard("{Escape}");
    expect(screen.queryByRole("menu")).not.toBeInTheDocument();
    expect(trigger).toHaveFocus();
  });

  it("closes the column picker on Tab and keeps focus in the page's tab order", async () => {
    const user = userEvent.setup();
    render(<TrafficTable {...baseProps} entries={[entry({ id: "a" })]} />);

    const trigger = screen.getByRole("button", { name: /columns/i });
    await user.click(trigger);
    expect(within(screen.getByRole("menu")).getByRole("menuitemcheckbox", { name: "summary" })).toHaveFocus();

    await user.tab();
    expect(screen.queryByRole("menu")).not.toBeInTheDocument();
    expect(document.activeElement).not.toBe(document.body);
    expect(document.activeElement).not.toBe(trigger);
    // Tab moved forward from the picker, not back to before it.
    expect(trigger.compareDocumentPosition(document.activeElement!) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  });

  it("shows a compare trigger once two entries are pinned, and it fires onCompare", async () => {
    const user = userEvent.setup();
    const onCompare = vi.fn();
    const entries = [entry({ id: "a" }), entry({ id: "b" })];
    render(<TrafficTable {...baseProps} entries={entries} pinnedIds={new Set(["a", "b"])} onCompare={onCompare} />);

    const trigger = screen.getByRole("button", { name: /compare pinned \(2\)/i });
    expect(trigger).toBeEnabled();
    await user.click(trigger);
    expect(onCompare).toHaveBeenCalled();
  });

  it("disables the compare trigger with only one entry pinned", () => {
    const entries = [entry({ id: "a" }), entry({ id: "b" })];
    render(<TrafficTable {...baseProps} entries={entries} pinnedIds={new Set(["a"])} />);
    expect(screen.getByRole("button", { name: /pinned 1\/2/i })).toBeDisabled();
  });

  describe("ArrowUp/ArrowDown row navigation", () => {
    const entries = [
      entry({ id: "a", request: { summary: "GET /a" } }),
      entry({ id: "b", request: { summary: "GET /b" } }),
      entry({ id: "c", request: { summary: "GET /c" } }),
    ];

    it("selects the first entry on ArrowDown when nothing is selected", async () => {
      const user = userEvent.setup();
      const onSelect = vi.fn();
      render(<TrafficTable {...baseProps} entries={entries} selectedId={null} onSelect={onSelect} />);
      await user.keyboard("{ArrowDown}");
      expect(onSelect).toHaveBeenCalledWith(entries[0], true);
    });

    it("moves to the next entry on ArrowDown", async () => {
      const user = userEvent.setup();
      const onSelect = vi.fn();
      render(<TrafficTable {...baseProps} entries={entries} selectedId="b" onSelect={onSelect} />);
      await user.keyboard("{ArrowDown}");
      expect(onSelect).toHaveBeenLastCalledWith(entries[2], true);
    });

    it("moves from the focused row even when no entry is selected", async () => {
      const user = userEvent.setup();
      const onSelect = vi.fn();
      render(<TrafficTable {...baseProps} entries={entries} selectedId={null} onSelect={onSelect} />);
      screen.getByText("GET /b").closest("tr")?.focus();
      await user.keyboard("{ArrowDown}");
      expect(onSelect).toHaveBeenCalledExactlyOnceWith(entries[2], true);
    });

    it("moves to the previous entry on ArrowUp", async () => {
      const user = userEvent.setup();
      const onSelect = vi.fn();
      render(<TrafficTable {...baseProps} entries={entries} selectedId="b" onSelect={onSelect} />);
      await user.keyboard("{ArrowUp}");
      expect(onSelect).toHaveBeenLastCalledWith(entries[0], true);
    });

    it("does not call onSelect past the last entry", async () => {
      const user = userEvent.setup();
      const onSelect = vi.fn();
      render(<TrafficTable {...baseProps} entries={entries} selectedId="c" onSelect={onSelect} />);
      await user.keyboard("{ArrowDown}");
      expect(onSelect).not.toHaveBeenCalled();
    });

    it("does not call onSelect before the first entry", async () => {
      const user = userEvent.setup();
      const onSelect = vi.fn();
      render(<TrafficTable {...baseProps} entries={entries} selectedId="a" onSelect={onSelect} />);
      await user.keyboard("{ArrowUp}");
      expect(onSelect).not.toHaveBeenCalled();
    });

    const bySpeed = [
      entry({ id: "slow", elapsedMs: 300, request: { summary: "slow" } }),
      entry({ id: "fast", elapsedMs: 10, request: { summary: "fast" } }),
      entry({ id: "mid", elapsedMs: 100, request: { summary: "mid" } }),
    ];

    it("with nothing selected, ArrowDown jumps to the first entry in sorted order", async () => {
      const user = userEvent.setup();
      const onSelect = vi.fn();
      render(<TrafficTable {...baseProps} entries={bySpeed} selectedId={null} onSelect={onSelect} />);
      await user.click(screen.getByRole("button", { name: "latency" })); // sorts ascending: fast, mid, slow
      screen.getByRole("region", { name: "Traffic list" }).focus();
      await user.keyboard("{ArrowDown}");
      expect(onSelect).toHaveBeenLastCalledWith(bySpeed[1], true); // "fast" is fastest/first
    });

    it("moves according to the active sort order, not arrival order", async () => {
      // bySpeed's arrival order is [slow, fast, mid]; sorted ascending by
      // latency it's [fast, mid, slow] — "slow" is first on arrival but last
      // once sorted, so its neighbors differ between the two orderings.
      const user = userEvent.setup();
      const onSelect = vi.fn();
      render(<TrafficTable {...baseProps} entries={bySpeed} selectedId="slow" onSelect={onSelect} />);
      await user.click(screen.getByRole("button", { name: "latency" })); // sorts ascending: fast, mid, slow
      screen.getByRole("region", { name: "Traffic list" }).focus();

      await user.keyboard("{ArrowDown}"); // "slow" is last in sorted order -> clamped, no-op
      expect(onSelect).not.toHaveBeenCalled();

      await user.keyboard("{ArrowUp}"); // previous-in-sorted-order is "mid", not arrival's "fast"
      expect(onSelect).toHaveBeenLastCalledWith(bySpeed[2], true);
    });

    it("ignores arrow keys while typing in an input", async () => {
      const user = userEvent.setup();
      const onSelect = vi.fn();
      render(
        <>
          <input aria-label="some other input" />
          <button type="button">Outside the list</button>
          <TrafficTable {...baseProps} entries={entries} selectedId={null} onSelect={onSelect} />
        </>
      );
      await user.click(screen.getByLabelText("some other input"));
      await user.keyboard("{ArrowDown}");
      expect(onSelect).not.toHaveBeenCalled();

      screen.getByRole("button", { name: "Outside the list" }).focus();
      await user.keyboard("{ArrowUp}");
      expect(onSelect).not.toHaveBeenCalled();
    });
  });

  // ROW_HEIGHT isn't exported; 29 mirrors the private const in TrafficTable.tsx.
  const ROW_HEIGHT = 29;

  describe("scroll anchoring on new (prepended) entries", () => {
    it("compensates scrollTop and shows a pill when scrolled away from the top", () => {
      const initial = [entry({ id: "b" }), entry({ id: "c" }), entry({ id: "d" })];
      const { rerender } = render(<TrafficTable {...baseProps} entries={initial} />);

      const scrollEl = document.querySelector(".table-wrap") as HTMLDivElement;
      scrollEl.scrollTop = 100; // user has scrolled down, away from the live edge

      // Live flush prepends one new entry ahead of the previous top ("b").
      const withNew = [entry({ id: "a" }), ...initial];
      rerender(<TrafficTable {...baseProps} entries={withNew} />);

      expect(scrollEl.scrollTop).toBe(100 + ROW_HEIGHT);
      expect(screen.getByText("↑ 1 new entry")).toBeInTheDocument();
    });

    it("does not compensate or show a pill when already at the top (following live)", () => {
      const initial = [entry({ id: "b" }), entry({ id: "c" })];
      const { rerender } = render(<TrafficTable {...baseProps} entries={initial} />);

      const scrollEl = document.querySelector(".table-wrap") as HTMLDivElement;
      scrollEl.scrollTop = 0;

      rerender(<TrafficTable {...baseProps} entries={[entry({ id: "a" }), ...initial]} />);

      expect(scrollEl.scrollTop).toBe(0);
      expect(screen.queryByText(/new entr/)).not.toBeInTheDocument();
    });

    it("accumulates the count across multiple prepends and clicking the pill scrolls to top", async () => {
      const user = userEvent.setup();
      const initial = [entry({ id: "c" }), entry({ id: "d" })];
      const { rerender } = render(<TrafficTable {...baseProps} entries={initial} />);
      const scrollEl = document.querySelector(".table-wrap") as HTMLDivElement;
      scrollEl.scrollTop = 50;

      rerender(<TrafficTable {...baseProps} entries={[entry({ id: "b" }), ...initial]} />);
      rerender(<TrafficTable {...baseProps} entries={[entry({ id: "a" }), entry({ id: "b" }), ...initial]} />);

      expect(screen.getByText("↑ 2 new entries")).toBeInTheDocument();

      await user.click(screen.getByText("↑ 2 new entries"));
      expect(scrollEl.scrollTop).toBe(0);
      expect(screen.queryByText(/new entr/)).not.toBeInTheDocument();
    });

    it("does not show the pill while a column sort is active", () => {
      const initial = [entry({ id: "b" }), entry({ id: "c" })];
      const { rerender } = render(<TrafficTable {...baseProps} entries={initial} />);
      const scrollEl = document.querySelector(".table-wrap") as HTMLDivElement;

      // Sort by latency so displayEntries no longer just mirrors arrival order.
      const latencyHeader = screen.getByText("latency");
      latencyHeader.click();
      scrollEl.scrollTop = 100;

      rerender(<TrafficTable {...baseProps} entries={[entry({ id: "a" }), ...initial]} />);

      expect(screen.queryByText(/new entr/)).not.toBeInTheDocument();
    });

    it("counts only the actual scroll delta when clamped at the bottom, not the raw prepended count", () => {
      const initial = [entry({ id: "b" }), entry({ id: "c" }), entry({ id: "d" })];
      const { rerender } = render(<TrafficTable {...baseProps} entries={initial} />);
      const scrollEl = document.querySelector(".table-wrap") as HTMLDivElement;

      // jsdom's scrollTop is a plain unclamped number; simulate what a real
      // browser does once the buffer is at its cap and the total scroll
      // height stops growing — writing past the max silently clamps back to
      // it instead of taking the write, which is how a user pinned at the
      // live edge of a full, churning buffer actually behaves.
      const MAX = 100;
      let actual = MAX;
      Object.defineProperty(scrollEl, "scrollTop", {
        get: () => actual,
        set: (v: number) => {
          actual = Math.min(v, MAX);
        },
        configurable: true,
      });

      // One prepend while already pinned at MAX — the compensating write has
      // nowhere to go, so nothing actually moved.
      rerender(<TrafficTable {...baseProps} entries={[entry({ id: "a" }), ...initial]} />);

      expect(scrollEl.scrollTop).toBe(MAX);
      expect(screen.queryByText(/new entr/)).not.toBeInTheDocument();
    });

    it("resets the pill count when the user manually scrolls back to the top", () => {
      const initial = [entry({ id: "b" }), entry({ id: "c" })];
      const { rerender } = render(<TrafficTable {...baseProps} entries={initial} />);
      const scrollEl = document.querySelector(".table-wrap") as HTMLDivElement;
      scrollEl.scrollTop = 100;

      rerender(<TrafficTable {...baseProps} entries={[entry({ id: "a" }), ...initial]} />);
      expect(screen.getByText("↑ 1 new entry")).toBeInTheDocument();

      scrollEl.scrollTop = 0;
      fireEvent.scroll(scrollEl);
      expect(screen.queryByText(/new entr/)).not.toBeInTheDocument();
    });

    // Regression: writing scrollTop on every single live flush fights a
    // trackpad's native momentum scroll (each write can look like fresh
    // input and restart its deceleration), so the view never settles unless
    // capture is paused. A recent real scroll event should defer the
    // compensating write instead of racing it.
    it("defers compensation while a scroll is active, then catches up once it settles", () => {
      vi.useFakeTimers();
      try {
        const initial = [entry({ id: "b" }), entry({ id: "c" }), entry({ id: "d" })];
        const { rerender } = render(<TrafficTable {...baseProps} entries={initial} />);
        const scrollEl = document.querySelector(".table-wrap") as HTMLDivElement;

        scrollEl.scrollTop = 100;
        fireEvent.scroll(scrollEl); // marks a real, user-driven scroll

        // A live flush arrives mid-gesture — compensation should be banked,
        // not applied, so it doesn't collide with any in-flight native
        // scroll animation.
        rerender(<TrafficTable {...baseProps} entries={[entry({ id: "a" }), ...initial]} />);
        expect(scrollEl.scrollTop).toBe(100);
        expect(screen.queryByText(/new entr/)).not.toBeInTheDocument();

        // Once the gesture has settled, the next flush applies the full
        // banked delta in one write.
        vi.advanceTimersByTime(200);
        rerender(<TrafficTable {...baseProps} entries={[entry({ id: "z" }), entry({ id: "a" }), ...initial]} />);
        expect(scrollEl.scrollTop).toBe(100 + 2 * ROW_HEIGHT);
        expect(screen.getByText("↑ 2 new entries")).toBeInTheDocument();
      } finally {
        vi.useRealTimers();
      }
    });

    it.each(["native scroll", "jump button"])("discards deferred compensation after returning to the top via %s", (method) => {
      vi.useFakeTimers();
      try {
        const initial = [entry({ id: "b" }), entry({ id: "c" })];
        const { rerender } = render(<TrafficTable {...baseProps} entries={initial} />);
        const scrollEl = document.querySelector(".table-wrap") as HTMLDivElement;
        scrollEl.scrollTop = 100;
        // Create a visible jump button before banking another batch.
        rerender(<TrafficTable {...baseProps} entries={[entry({ id: "a" }), ...initial]} />);
        fireEvent.scroll(scrollEl);
        fireEvent.scroll(scrollEl);
        const batch = Array.from({ length: 100 }, (_, i) => entry({ id: `batch-${i}` }));
        rerender(<TrafficTable {...baseProps} entries={[...batch, entry({ id: "a" }), ...initial]} />);
        if (method === "native scroll") {
          scrollEl.scrollTop = 0;
          fireEvent.scroll(scrollEl);
        } else {
          fireEvent.click(screen.getByText("↑ 1 new entry"));
        }
        scrollEl.scrollTop = 100;
        fireEvent.scroll(scrollEl);
        vi.advanceTimersByTime(200);
        rerender(<TrafficTable {...baseProps} entries={[entry({ id: "next" }), ...batch, entry({ id: "a" }), ...initial]} />);
        expect(scrollEl.scrollTop).toBe(100 + ROW_HEIGHT);
      } finally {
        vi.useRealTimers();
      }
    });

    // Regression: Clear (or a filter change / range load) resets `entries`
    // to [] without touching scroll position. Left scrolled deep into the
    // old list, the viewport pointed at an offset the emptied/rebuilding
    // list had no content for — read by the user as old rows lingering or
    // new ones landing "in the middle" instead of at the top.
    it("resets scrollTop when entries is wiped wholesale (Clear / filter change)", () => {
      const initial = [entry({ id: "b" }), entry({ id: "c" }), entry({ id: "d" })];
      const { rerender } = render(<TrafficTable {...baseProps} entries={initial} />);
      const scrollEl = document.querySelector(".table-wrap") as HTMLDivElement;
      scrollEl.scrollTop = 5000; // scrolled well away from the top

      rerender(<TrafficTable {...baseProps} entries={[]} />);
      expect(scrollEl.scrollTop).toBe(0);

      // New traffic then streams back in from a clean baseline: no leftover
      // "new entries" pill implying there's old content above to catch up to.
      rerender(<TrafficTable {...baseProps} entries={[entry({ id: "e" })]} />);
      expect(screen.queryByText(/new entr/)).not.toBeInTheDocument();
    });
  });

  // UI-8: with a column sort active, the old code copied and re-sorted the
  // whole buffer on every rAF flush. The fix freezes the stream while sorting
  // (snapshot sorted once) so live arrivals don't re-trigger the sort — proven
  // here by asserting the displayed order stays put as new entries stream in.
  describe("sort freeze under live streaming (UI-8)", () => {
    const summaries = () => Array.from(document.querySelectorAll("td.col-summary")).map((td) => td.textContent);
    const bySpeed = () => [
      entry({ id: "slow", elapsedMs: 300, request: { summary: "slow" } }),
      entry({ id: "fast", elapsedMs: 10, request: { summary: "fast" } }),
      entry({ id: "mid", elapsedMs: 100, request: { summary: "mid" } }),
    ];

    it("leaves the frozen sort when loading history, including the final page", async () => {
      const user = userEvent.setup();
      const initial = bySpeed();
      const onLoadOlder = vi.fn();
      const { rerender } = render(<TrafficTable {...baseProps} onLoadOlder={onLoadOlder} entries={initial} />);
      await user.click(screen.getByText("latency"));
      const live = entry({ id: "live", request: { summary: "live" } });
      rerender(<TrafficTable {...baseProps} onLoadOlder={onLoadOlder} entries={[live, ...initial]} />);
      expect(summaries()).toEqual(["fast", "mid", "slow"]);

      await user.click(screen.getByRole("button", { name: "load older" }));
      expect(onLoadOlder).toHaveBeenCalledOnce();
      const older = entry({ id: "older", request: { summary: "older" } });
      rerender(<TrafficTable {...baseProps} onLoadOlder={onLoadOlder} entries={[live, ...initial, older]} noMoreHistory />);
      expect(summaries()).toEqual(["live", "slow", "fast", "mid", "older"]);
      expect(screen.getByText("no more history")).toBeInTheDocument();
      expect(screen.queryByRole("button", { name: /stream frozen/i })).not.toBeInTheDocument();
    });

    it("sorts measured latency before unavailable latency in both directions", async () => {
      const user = userEvent.setup();
      const rows = [
        entry({ id: "open", request: { summary: "open" }, response: { http: { bodyState: "open" } } }),
        entry({ id: "unpaired", request: { summary: "unpaired" }, pairing: "unpaired-request" }),
        entry({ id: "unknown", request: { summary: "unknown" }, latencyUnknown: true }),
        entry({ id: "zero", request: { summary: "zero" }, elapsedMs: 0 }),
        entry({ id: "measured", request: { summary: "measured" }, elapsedMs: 25 }),
      ];
      const { rerender } = render(<TrafficTable {...baseProps} entries={rows} />);
      await user.click(screen.getByText("latency"));
      expect(summaries()).toEqual(["zero", "measured", "open", "unpaired", "unknown"]);
      rerender(<TrafficTable {...baseProps} entries={[entry({ id: "new", request: { summary: "new" } }), ...rows]} />);
      await user.click(screen.getByText("latency"));
      expect(summaries()).toEqual(["measured", "zero", "open", "unpaired", "unknown"]);
    });

    it("shows legacy standalone latency as unavailable and keeps those rows last in both directions", async () => {
      const user = userEvent.setup();
      const rows = [
        entry({ id: "amqp", protocol: "amqp", elapsedMs: 80, request: { summary: "amqp event" } }),
        entry({ id: "zero", elapsedMs: 0, request: { summary: "measured zero" } }),
        entry({ id: "ws", protocol: "ws", elapsedMs: 5, request: { summary: "ws event" } }),
        entry({ id: "positive", elapsedMs: 25, request: { summary: "measured positive" } }),
        entry({ id: "icmp", protocol: "icmp", elapsedMs: 0, request: { summary: "icmp event" } }),
        entry({ id: "cilium", protocol: "cilium", elapsedMs: 40, request: { summary: "cilium event" } }),
      ];
      render(<TrafficTable {...baseProps} entries={rows} />);

      const latencyButton = screen.getByRole("button", { name: "latency" });
      const latencies = () => Array.from(document.querySelectorAll("td.col-lat"), (cell) => cell.textContent);
      const standalone = ["amqp event", "ws event", "icmp event", "cilium event"];

      await user.click(latencyButton);
      expect(summaries()).toEqual(["measured zero", "measured positive", ...standalone]);
      expect(latencies()).toEqual(["0ms", "25ms", "—", "—", "—", "—"]);

      await user.click(latencyButton);
      expect(summaries()).toEqual(["measured positive", "measured zero", ...standalone]);
      expect(latencies()).toEqual(["25ms", "0ms", "—", "—", "—", "—"]);
    });

    it("keeps the sorted order stable across a re-render that does not change entries", async () => {
      const user = userEvent.setup();
      const entries = bySpeed();
      const { rerender } = render(<TrafficTable {...baseProps} entries={entries} />);

      await user.click(screen.getByText("latency"));
      expect(summaries()).toEqual(["fast", "mid", "slow"]);

      // A re-render driven by an unrelated prop (same entries identity) must not
      // reorder — the sort is memoized, not recomputed on every render.
      rerender(<TrafficTable {...baseProps} entries={entries} loadingOlder={true} />);
      expect(summaries()).toEqual(["fast", "mid", "slow"]);
    });

    it("freezes the sorted view when new entries stream in, and shows a frozen banner", async () => {
      const user = userEvent.setup();
      const initial = bySpeed();
      const { rerender } = render(<TrafficTable {...baseProps} entries={initial} />);

      await user.click(screen.getByText("latency")); // asc: fast, mid, slow
      expect(summaries()).toEqual(["fast", "mid", "slow"]);

      // Live flush prepends a brand-new fastest entry. Frozen while sorting, the
      // displayed order must NOT change (no re-sort) and the banner counts it.
      const withNew = [entry({ id: "zippy", elapsedMs: 1, request: { summary: "zippy" } }), ...initial];
      rerender(<TrafficTable {...baseProps} entries={withNew} />);

      expect(summaries()).toEqual(["fast", "mid", "slow"]); // unchanged — frozen
      expect(screen.getByRole("button", { name: /stream frozen/i })).toHaveTextContent(/1 new/);
    });

    it("syncing the frozen snapshot pulls in and re-sorts the new entries", async () => {
      const user = userEvent.setup();
      const initial = bySpeed();
      const { rerender } = render(<TrafficTable {...baseProps} entries={initial} />);

      await user.click(screen.getByText("latency"));
      const withNew = [entry({ id: "zippy", elapsedMs: 1, request: { summary: "zippy" } }), ...initial];
      rerender(<TrafficTable {...baseProps} entries={withNew} />);
      expect(summaries()).toEqual(["fast", "mid", "slow"]); // still frozen

      await user.click(screen.getByRole("button", { name: /stream frozen/i }));
      expect(summaries()).toEqual(["zippy", "fast", "mid", "slow"]); // merged + re-sorted asc
    });

    it("clearing the sort resumes the live order including entries that arrived while frozen", async () => {
      const user = userEvent.setup();
      const initial = bySpeed();
      const { rerender } = render(<TrafficTable {...baseProps} entries={initial} />);

      const latencyHeader = screen.getByText("latency");
      await user.click(latencyHeader); // asc
      const withNew = [entry({ id: "zippy", elapsedMs: 1, request: { summary: "zippy" } }), ...initial];
      rerender(<TrafficTable {...baseProps} entries={withNew} />);

      await user.click(latencyHeader); // desc
      await user.click(latencyHeader); // reset — unfreeze
      // Back to arrival order of the *current* live buffer, banner gone.
      expect(summaries()).toEqual(["zippy", "slow", "fast", "mid"]);
      expect(screen.queryByRole("button", { name: /stream frozen/i })).not.toBeInTheDocument();
    });

    // Regression: Clear (or a filter change) wipes `entries` wholesale, but a
    // frozen sort's displayed rows come from frozenBase, not entries — so the
    // wipe went unnoticed and pre-Clear rows kept showing under a permanently
    // stale "stream frozen" banner. Especially visible with capture paused,
    // since nothing ever arrives afterward to reveal the staleness via a
    // rising "N new" count.
    it("drops the sort (and its frozen snapshot) when entries is wiped wholesale, instead of showing stale rows forever", async () => {
      const user = userEvent.setup();
      const initial = bySpeed();
      const { rerender } = render(<TrafficTable {...baseProps} entries={initial} />);

      await user.click(screen.getByText("latency")); // asc: fast, mid, slow
      expect(summaries()).toEqual(["fast", "mid", "slow"]);

      rerender(<TrafficTable {...baseProps} entries={[]} />);
      expect(summaries()).toEqual([]);
      expect(screen.getByText(/Waiting for traffic/)).toBeInTheDocument();
      expect(screen.queryByRole("button", { name: /stream frozen/i })).not.toBeInTheDocument();

      // Normal live behavior resumes for whatever streams in next.
      rerender(<TrafficTable {...baseProps} entries={[entry({ id: "fresh" })]} />);
      expect(summaries()).toEqual(["GET /"]);
    });
  });

  // cellContent's per-cell allocations (the protocol badge's style object, the
  // timestamp formatter) were hoisted to module scope for the live-stream hot
  // path. Both are pure rendering, so a regression there would be silent —
  // these pin the rendered output byte-for-byte.
  describe("cell rendering after hoisting the per-cell allocations", () => {
    it("formats the time column exactly as toLocaleTimeString did", () => {
      const ts = "2026-01-01T13:45:07.089Z";
      // The shared Intl.DateTimeFormat must resolve to the same options
      // toLocaleTimeString([], { hour12: false }) defaults to, in whatever
      // locale/timezone the test happens to run in.
      const expected = new Date(ts).toLocaleTimeString([], { hour12: false }) + ".089";
      render(<TrafficTable {...baseProps} entries={[entry({ id: "a", timestamp: ts })]} />);
      expect(screen.getByText(expected)).toBeInTheDocument();
    });

    it("pads sub-second precision to three digits", () => {
      const ts = "2026-01-01T13:45:07.007Z";
      const expected = new Date(ts).toLocaleTimeString([], { hour12: false }) + ".007";
      render(<TrafficTable {...baseProps} entries={[entry({ id: "a", timestamp: ts })]} />);
      expect(screen.getByText(expected)).toBeInTheDocument();
    });

    // Regression: the hoisted Intl.DateTimeFormat throws a RangeError on an
    // Invalid Date where toLocaleTimeString returned "Invalid Date". With no
    // error boundary above the table, one unparseable timestamp in the row
    // window took the entire app down.
    it("renders a row with an unparseable timestamp instead of throwing", () => {
      const entries = [
        entry({ id: "junk", timestamp: "not-a-timestamp", request: { summary: "GET /junk" } }),
        entry({ id: "ok", request: { summary: "GET /ok" } }),
      ];
      render(<TrafficTable {...baseProps} entries={entries} />);

      expect(screen.getByText("GET /junk")).toBeInTheDocument();
      expect(screen.getByText("GET /ok")).toBeInTheDocument();
      // The raw string is shown rather than a formatted time.
      expect(screen.getByText("not-a-timestamp")).toBeInTheDocument();
    });

    it("colours each protocol badge, falling back to neutral for an unknown protocol", () => {
      const entries = [
        entry({ id: "a", protocol: "redis" }),
        // A protocol a newer worker might emit but this front doesn't know a
        // colour for — the only way to reach the fallback style.
        entry({ id: "b", protocol: "quic" as Entry["protocol"] }),
      ];
      render(<TrafficTable {...baseProps} entries={entries} />);
      // The palette moved to CSS variables (theme tokens), so the contract is
      // now "the inline style references the protocol's var()"; jsdom's
      // cssstyle can't round-trip var() through toHaveStyle's shorthand
      // parsing, so compare the serialized style attribute instead.
      expect(screen.getByText("redis").getAttribute("style")).toContain(
        `background: ${PROTO_COLORS.redis}`
      );
      expect(screen.getByText("quic").getAttribute("style")).toContain(
        `background: ${UNKNOWN_PROTO_COLOR}`
      );
    });
  });

  // table.traffic uses table-layout: fixed so the virtualizer's row swaps can't
  // trigger a column re-measure mid-scroll. The cost is that a specified column
  // width becomes a FLOOR (CSS 2.1 §17.5.2.1: used table width is max(width,
  // sum of column widths)) — pin every column in px and the table stops fitting
  // narrow viewports and scrolls .table-wrap sideways instead, taking the
  // sticky thead with it. jsdom can't lay a table out, so these assert the rule
  // text.
  describe("fixed table layout column widths (stylesheet invariant)", () => {
    // Selector list + declaration body of every rule in styles.css, comments
    // stripped (they talk about widths too).
    const rules = Array.from(
      styles.replace(/\/\*[\s\S]*?\*\//g, "").matchAll(/([^{}]+)\{([^{}]*)\}/g),
      (m) => ({ selector: m[1].trim(), body: m[2] })
    );
    const declares = (body: string, prop: string) => new RegExp(`(^|;)\\s*${prop}\\s*:`).test(body);

    it("keeps table-layout: fixed on the traffic table", () => {
      const table = rules.find((r) => r.selector === "table.traffic");
      expect(table?.body).toMatch(/table-layout:\s*fixed/);
    });

    // summary/src/dst/node hold variable-length text and are what has to give
    // when the viewport (or the 440px detail panel) squeezes the table.
    it.each([".col-summary", ".col-src", ".col-dst", ".col-node"])(
      "leaves %s at width:auto so fixed layout can shrink it",
      (cls) => {
        const offenders = rules
          .filter((r) => r.selector.includes(cls))
          .filter((r) => declares(r.body, "width") || declares(r.body, "min-width"));
        expect(offenders).toEqual([]);
      }
    );

    it("keeps the default column set's floor narrow enough to fit a phone", () => {
      // class -> pinned px width, from the last rule that declares one.
      const widths = new Map<string, number>();
      for (const r of rules) {
        const px = /(?:^|;)\s*width\s*:\s*(\d+)px/.exec(r.body);
        if (!px) continue;
        for (const sel of r.selector.split(",")) {
          const cls = sel.trim();
          if (/^\.col-[a-z]+$/.test(cls)) widths.set(cls, Number(px[1]));
        }
      }
      // DEFAULT_VISIBLE plus the always-present pin column. Their px widths are
      // the table's hard minimum; everything else must come out of what's left.
      const floor = [".col-pin", ".col-proto", ".col-status", ".col-summary", ".col-src", ".col-dst", ".col-lat", ".col-time"]
        .reduce((sum, cls) => sum + (widths.get(cls) ?? 0), 0);
      expect(floor).toBeLessThan(375);
    });

    // ROW_HEIGHT isn't exported; the scroll-compensation tests above pin the
    // virtualizer side at 29. This pins the CSS side (traffic-detail.css,
    // which sets --row-h and gives .row td that height) so the two can't
    // drift: if the virtualizer's estimate and the rendered row height ever
    // disagree, scroll compensation lands a fraction of a row off.
    it("keeps the CSS row height in lockstep with the virtualizer's 29px", () => {
      expect(detailStyles).toMatch(/--row-h:\s*29px/);
      expect(detailStyles).toMatch(/\.row td\s*\{[^}]*height:\s*var\(--row-h/);
    });

    // traffic-detail.css is bundled before styles.css, so the phone overlay
    // must out-specify styles.css's `.detail` (position: relative) and its
    // ≤860px `.detail` (max-height: 50vh, border-top) — a bare `.detail`
    // selector would silently lose both.
    it("gives the ≤600px full-screen detail overlay enough specificity to win", () => {
      const phone = /@media \(max-width: 600px\)\s*\{([\s\S]*?)\n\}/.exec(detailStyles)?.[1] ?? "";
      expect(phone).toMatch(/\.main\.split > \.detail\s*\{[^}]*position:\s*fixed[^}]*max-height:\s*none[^}]*border:\s*none/);
    });
  });

  // Loosely covers the App-side selectedLive fix (UI-8): the table must stay
  // correct with a large buffer. App.tsx's O(1) Map lookup isn't reachable from
  // this component test file, but selection-by-id at scale is.
  it("selects the right row by id in a large entries buffer", () => {
    const big = Array.from({ length: 5000 }, (_, i) => entry({ id: `e${i}`, request: { summary: `sum-${i}` } }));
    render(<TrafficTable {...baseProps} entries={big} selectedId="e0" />);
    const selected = document.querySelector("tr.row.sel");
    expect(selected).not.toBeNull();
    expect(selected).toHaveTextContent("sum-0");
  });
});
