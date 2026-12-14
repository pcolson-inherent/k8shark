import { describe, expect, it, vi, beforeEach } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { FilterBar } from "./FilterBar";
import type { Entry } from "../types";

const baseProps = {
  value: "",
  onApply: vi.fn(),
  paused: false,
  pausedCount: 0,
  onTogglePause: vi.fn(),
  onClear: vi.fn(),
  view: "list" as const,
  onViewChange: vi.fn(),
  count: 0,
  truncated: false,
  filterError: null,
  entries: [] as Entry[],
  historicalRange: null,
};

beforeEach(() => {
  vi.clearAllMocks();
  localStorage.clear();
  // useFields() hits GET /api/fields on mount; stub it out so tests don't
  // depend on (or wait on) a real network call.
  vi.stubGlobal(
    "fetch",
    vi.fn(() => Promise.resolve({ ok: true, json: () => Promise.resolve({ fields: [] }) }))
  );
});

describe("FilterBar", () => {
  it("submits the trimmed draft on Apply", async () => {
    const user = userEvent.setup();
    const onApply = vi.fn();
    render(<FilterBar {...baseProps} onApply={onApply} />);

    await user.type(screen.getByRole("combobox", { name: /ifl filter/i }), '  protocol == "http"  ');
    await user.click(screen.getByRole("button", { name: /apply/i }));

    expect(onApply).toHaveBeenCalledWith('protocol == "http"');
  });

  it("submits on Enter even when the value just typed still matches a suggestion", async () => {
    // Regression test: right after typing a value's closing quote, the caret
    // is still inside the "value" token, so the autocomplete re-offers
    // tracked values matching what's already been typed — trivially
    // including the exact value itself. That leaves the dropdown open with
    // an (unnavigated) item any time the typed value happens to prefix-match
    // a known one. Enter used to always intercept that case (silently
    // picking item 0) instead of submitting, so applying a filter by typing
    // it and pressing Enter — the obvious way to do it — could silently do
    // nothing.
    vi.stubGlobal(
      "fetch",
      vi.fn(() =>
        Promise.resolve({
          ok: true,
          json: () =>
            Promise.resolve({
              fields: [{ name: "protocol", type: "enum", operators: ["==", "!="], values: [{ value: "http", count: 10 }] }],
            }),
        })
      )
    );
    const user = userEvent.setup();
    const onApply = vi.fn();
    render(<FilterBar {...baseProps} onApply={onApply} />);

    const input = screen.getByRole("combobox", { name: /ifl filter/i });
    await user.type(input, 'protocol == "http"');
    expect(screen.getByRole("listbox")).toBeInTheDocument(); // dropdown is open, unnavigated
    expect(screen.getByRole("option")).toHaveTextContent("http");

    await user.keyboard("{Enter}");

    expect(onApply).toHaveBeenCalledWith('protocol == "http"');
  });

  it("applies an example verbatim from the suggestions dropdown", async () => {
    const user = userEvent.setup();
    const onApply = vi.fn();
    render(<FilterBar {...baseProps} onApply={onApply} />);

    // Examples live in the dropdown that an empty focused input opens
    // (audit plan L4), not in a permanent chip row under the filter bar.
    await user.click(screen.getByRole("combobox", { name: /ifl filter/i }));
    await user.click(await screen.findByRole("option", { name: 'response.status >= 500' }));
    expect(onApply).toHaveBeenCalledWith("response.status >= 500");
  });

  it("applies an example from the keyboard with ArrowDown + Enter", async () => {
    const user = userEvent.setup();
    const onApply = vi.fn();
    render(<FilterBar {...baseProps} onApply={onApply} />);

    const input = screen.getByRole("combobox", { name: /ifl filter/i });
    await user.click(input);
    await user.keyboard("{ArrowDown}");
    // The first example is highlighted via aria-activedescendant; focus never
    // leaves the input.
    const first = screen.getByRole("option", { name: 'http.method == "POST"' });
    expect(input).toHaveAttribute("aria-activedescendant", first.id);
    expect(first).toHaveAttribute("aria-selected", "true");
    expect(input).toHaveFocus();

    await user.keyboard("{Enter}");
    expect(onApply).toHaveBeenCalledWith('http.method == "POST"');
  });

  it("keeps the examples out of the tab order, so Tab out of an empty input moves on normally", async () => {
    const user = userEvent.setup();
    render(<FilterBar {...baseProps} />);

    const input = screen.getByRole("combobox", { name: /ifl filter/i });
    await user.click(input);
    const options = await screen.findAllByRole("option");
    expect(options.length).toBeGreaterThan(0);
    for (const o of options) expect(o).not.toHaveAttribute("tabindex");

    await user.tab();
    expect(document.activeElement).not.toBe(document.body);
    expect(screen.getByRole("button", { name: /apply/i })).toHaveFocus();
    expect(screen.queryByRole("listbox")).toBeNull();
  });

  it("offers a previously applied filter in the recent-history dropdown, and applies it on click", async () => {
    const user = userEvent.setup();
    const onApply = vi.fn();
    render(<FilterBar {...baseProps} onApply={onApply} />);

    await user.click(screen.getByRole("combobox", { name: /ifl filter/i }));
    await user.click(await screen.findByRole("option", { name: 'dst.namespace == "shop"' }));
    onApply.mockClear();

    // value stays "" in this isolated test (nothing re-flows the applied
    // filter back down as the parent normally would), so the input is still
    // empty -- focusing it should now offer the just-used filter as history
    // (alongside the examples again).
    await user.click(screen.getByRole("combobox", { name: /ifl filter/i }));
    const recent = await screen.findByRole("group", { name: "recent filters" });
    const option = within(recent).getByRole("option", { name: 'dst.namespace == "shop"' });

    await user.click(option);
    expect(onApply).toHaveBeenCalledWith('dst.namespace == "shop"');
  });

  it("deduplicates repeated filters in the recent history instead of listing them twice", async () => {
    const user = userEvent.setup();
    render(<FilterBar {...baseProps} />);

    await user.click(screen.getByRole("combobox", { name: /ifl filter/i }));
    const example = await screen.findByRole("option", { name: 'response.status >= 500' });
    await user.click(example);
    // Second pick from the examples group (the first one now also sits in
    // the recent-history group above it).
    await user.click(
      within(screen.getByRole("group", { name: "Examples" })).getByRole("option", { name: 'response.status >= 500' })
    );

    await user.click(screen.getByRole("combobox", { name: /ifl filter/i }));
    const recent = await screen.findByRole("group", { name: "recent filters" });
    expect(within(recent).getAllByRole("option", { name: "response.status >= 500" })).toHaveLength(1);
  });

  it("renders the eight views as a nav landmark with a pressed state on every tab", () => {
    const { rerender } = render(<FilterBar {...baseProps} />);
    const nav = screen.getByRole("navigation", { name: "Views" });
    const tabs = within(nav).getAllByRole("button");
    expect(tabs).toHaveLength(8);
    expect(tabs.map((t) => t.textContent)).toEqual([
      "List", "Map", "Top", "Window diff", "Failures", "DNS", "Policies", "Namespaces",
    ]);
    // Every tab exposes its selection state, not just the styled ones (L4).
    expect(tabs.every((t) => t.hasAttribute("aria-pressed"))).toBe(true);
    expect(within(nav).getByRole("button", { name: "List" })).toHaveAttribute("aria-pressed", "true");

    rerender(<FilterBar {...baseProps} view="compare" />);
    expect(within(nav).getByRole("button", { name: "Window diff" })).toHaveAttribute("aria-pressed", "true");
    expect(within(nav).getByRole("button", { name: "List" })).toHaveAttribute("aria-pressed", "false");
  });

  it("shows Resume with the paused count once paused, and Pause otherwise", () => {
    const { rerender } = render(<FilterBar {...baseProps} paused={false} />);
    expect(screen.getByRole("button", { name: /pause/i })).toBeInTheDocument();

    rerender(<FilterBar {...baseProps} paused pausedCount={7} />);
    expect(screen.getByRole("button", { name: /resume \(7 new\)/i })).toBeInTheDocument();
  });

  it("calls onTogglePause / onClear from their buttons", async () => {
    const user = userEvent.setup();
    const onTogglePause = vi.fn();
    const onClear = vi.fn();
    render(<FilterBar {...baseProps} onTogglePause={onTogglePause} onClear={onClear} />);

    await user.click(screen.getByRole("button", { name: /pause/i }));
    expect(onTogglePause).toHaveBeenCalled();
    await user.click(screen.getByRole("button", { name: /clear/i }));
    expect(onClear).toHaveBeenCalled();
  });

  it("switches view via the List/Map toggle", async () => {
    const user = userEvent.setup();
    const onViewChange = vi.fn();
    render(<FilterBar {...baseProps} onViewChange={onViewChange} />);

    await user.click(screen.getByRole("button", { name: "Map" }));
    expect(onViewChange).toHaveBeenCalledWith("map");
  });

  it("renders the filter error banner when set, as an aria-live alert", () => {
    render(<FilterBar {...baseProps} filterError='unexpected token "("' />);
    const alert = screen.getByRole("alert");
    expect(alert).toHaveTextContent('unexpected token "("');
  });

  it("shows the truncation note alongside the shown count", () => {
    render(<FilterBar {...baseProps} count={2000} truncated />);
    expect(screen.getByText(/2000 shown/)).toHaveTextContent(/showing latest 2000/);
  });

  it("disables export with no entries, and triggers a download once there are some", async () => {
    const user = userEvent.setup();
    const createObjectURL = vi.fn(() => "blob:mock");
    vi.stubGlobal("URL", { ...URL, createObjectURL, revokeObjectURL: vi.fn() });
    const clickSpy = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});

    const { rerender } = render(<FilterBar {...baseProps} entries={[]} />);
    expect(screen.getByRole("button", { name: /export/i })).toBeDisabled();

    const sample: Entry[] = [
      {
        id: "e1",
        protocol: "http",
        timestamp: "2026-01-01T00:00:00.000Z",
        elapsedMs: 5,
        node: "n",
        src: { ip: "10.0.0.1", port: 1 },
        dst: { ip: "10.0.0.2", port: 2 },
        request: { summary: "GET /" },
        response: {},
        status: "success",
        statusCode: 200,
      },
    ];
    rerender(<FilterBar {...baseProps} entries={sample} count={1} />);
    const exportBtn = screen.getByRole("button", { name: /export/i });
    expect(exportBtn).toBeEnabled();

    await user.click(exportBtn);
    await user.click(screen.getByRole("button", { name: /as json/i }));

    expect(createObjectURL).toHaveBeenCalledTimes(1);
    expect(clickSpy).toHaveBeenCalledTimes(1);
  });

  // PCAP export is the one export that does not come from the in-page buffer:
  // the hub synthesizes the same file from its whole ring buffer, so the
  // download isn't capped at whatever MAX_ENTRIES this tab happens to hold.
  describe("PCAP export", () => {
    const sample: Entry[] = [
      {
        id: "e1",
        protocol: "http",
        timestamp: "2026-01-01T00:00:00.000Z",
        elapsedMs: 5,
        node: "n",
        src: { ip: "10.0.0.1", port: 1 },
        dst: { ip: "10.0.0.2", port: 2 },
        request: { summary: "GET /" },
        response: {},
        status: "success",
        statusCode: 200,
      },
    ];

    function stubDownload() {
      const createObjectURL = vi.fn(() => "blob:mock");
      vi.stubGlobal("URL", { ...URL, createObjectURL, revokeObjectURL: vi.fn() });
      const clickSpy = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
      return { createObjectURL, clickSpy };
    }

    // Also stubs GET /api/fields, which useFields() hits on mount.
    function stubFetch(pcapResponse: Partial<Response>) {
      const fetchMock = vi.fn((url: string) =>
        url.startsWith("/api/pcap")
          ? Promise.resolve(pcapResponse)
          : Promise.resolve({ ok: true, json: () => Promise.resolve({ fields: [] }) })
      );
      vi.stubGlobal("fetch", fetchMock);
      return fetchMock;
    }

    it("downloads what the hub serves, scoped to the active filter", async () => {
      const user = userEvent.setup();
      const fetchMock = stubFetch({ ok: true, blob: () => Promise.resolve(new Blob([new Uint8Array([0xd4, 0xc3])])) });
      const { createObjectURL } = stubDownload();

      render(<FilterBar {...baseProps} entries={sample} count={1} value='protocol == "http"' />);
      await user.click(screen.getByRole("button", { name: /export/i }));
      await user.click(screen.getByRole("button", { name: /as pcap/i }));

      await waitFor(() => expect(createObjectURL).toHaveBeenCalledTimes(1));
      expect(fetchMock).toHaveBeenCalledWith("/api/pcap?filter=protocol+%3D%3D+%22http%22");
    });

    it("passes the brushed window through when viewing a historical range", async () => {
      const user = userEvent.setup();
      const fetchMock = stubFetch({ ok: true, blob: () => Promise.resolve(new Blob()) });
      const { createObjectURL } = stubDownload();
      const historicalRange = { since: "2026-01-01T12:00:00.000Z", until: "2026-01-01T12:05:00.000Z" };

      render(<FilterBar {...baseProps} entries={sample} count={1} historicalRange={historicalRange} />);
      await user.click(screen.getByRole("button", { name: /export/i }));
      await user.click(screen.getByRole("button", { name: /as pcap/i }));

      await waitFor(() => expect(createObjectURL).toHaveBeenCalledTimes(1));
      expect(fetchMock).toHaveBeenCalledWith(
        "/api/pcap?since=2026-01-01T12%3A00%3A00.000Z&until=2026-01-01T12%3A05%3A00.000Z"
      );
    });

    it.each([503, 404, "network"] as const)("reports %s failures and exports only visible rows on request", async (failure) => {
      const user = userEvent.setup();
      const fetchMock = vi.fn((url: string) => {
        if (!url.startsWith("/api/pcap")) return Promise.resolve({ ok: true, json: () => Promise.resolve({ fields: [] }) });
        return failure === "network" ? Promise.reject(new Error("Network error")) : Promise.resolve({ ok: false, status: failure });
      });
      vi.stubGlobal("fetch", fetchMock);
      const { createObjectURL, clickSpy } = stubDownload();
      const download = vi.spyOn(HTMLAnchorElement.prototype, "download", "set");

      // The hub may retain more entries than the single row loaded in this tab.
      render(<FilterBar {...baseProps} entries={sample} count={5000} />);
      await user.click(screen.getByRole("button", { name: /export/i }));
      await user.click(screen.getByRole("button", { name: /as pcap/i }));
      expect(await screen.findByText(/Hub PCAP export failed/)).toBeInTheDocument();
      expect(createObjectURL).not.toHaveBeenCalled();
      await user.click(screen.getByRole("button", { name: /export visible rows as partial pcap/i }));
      await waitFor(() => expect(clickSpy).toHaveBeenCalledTimes(1));
      expect(download).toHaveBeenCalledWith(expect.stringMatching(/-partial\.pcap$/));
      expect(screen.getByText(/Other retained entries are not included/)).toBeInTheDocument();
    });

    it("retries a failed hub export and downloads the complete result", async () => {
      const user = userEvent.setup();
      let attempts = 0;
      const fetchMock = vi.fn((url: string) => {
        if (!url.startsWith("/api/pcap")) return Promise.resolve({ ok: true, json: () => Promise.resolve({ fields: [] }) });
        attempts += 1;
        return Promise.resolve(attempts === 1
          ? { ok: false, status: 503 }
          : { ok: true, blob: () => Promise.resolve(new Blob()) });
      });
      vi.stubGlobal("fetch", fetchMock);
      const { clickSpy } = stubDownload();
      const download = vi.spyOn(HTMLAnchorElement.prototype, "download", "set");
      render(<FilterBar {...baseProps} entries={sample} count={5000} />);
      await user.click(screen.getByRole("button", { name: /export/i }));
      await user.click(screen.getByRole("button", { name: /as pcap/i }));
      await user.click(await screen.findByRole("button", { name: /retry hub pcap/i }));
      await waitFor(() => expect(clickSpy).toHaveBeenCalledTimes(1));
      expect(download).toHaveBeenCalledWith(expect.stringMatching(/(?<!-partial)\.pcap$/));
    });
  });

});
