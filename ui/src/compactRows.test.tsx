// @vitest-environment jsdom
import { act, render, renderHook, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "./App";
import { CompareView } from "./components/CompareView";
import { EntryDetail } from "./components/EntryDetail";
import { FilterBar } from "./components/FilterBar";
import { TrafficTable } from "./components/TrafficTable";
import {
  DETAIL_CACHE_MAX,
  DETAIL_TTL_MS,
  cachedDetail,
  fetchDetail,
  hydrateEntries,
  invalidateDetail,
  resetDetails,
  skipPausedFrame,
} from "./entryDetail";
import { downloadFile } from "./export";
import { useHub } from "./useHub";
import type { Entry } from "./types";

vi.mock("./export", async (actual) => ({ ...(await actual<typeof import("./export")>()), downloadFile: vi.fn() }));

function row(id: string, seq = 1): Entry {
  return {
    id,
    seq,
    compact: true,
    protocol: "http",
    timestamp: "2026-01-01T00:00:00Z",
    elapsedMs: 42,
    node: "n1",
    src: { ip: "10.0.0.1", port: 1234, name: "web" },
    dst: { ip: "10.0.0.2", port: 80, name: "api" },
    request: { summary: `GET /${id}`, method: "GET", path: `/${id}` },
    response: { summary: "200 OK", statusCode: 200 },
    status: "success",
    statusCode: 200,
  };
}

function full(id: string, body = `{"id":"${id}"}`, seq = 1): Entry {
  const e = row(id, seq);
  delete e.compact;
  e.request.headers = { "x-token": "abc" };
  e.response.body = body;
  return e;
}

const notFound = () => new Response("not found", { status: 404 });

// Serves /api/entry/{id} from details; absent ids are 404.
function stubDetails(details: Record<string, Entry>) {
  const request = vi.fn(async (url: string) => {
    if (!url.startsWith("/api/entry/")) return Response.json([]);
    const entry = details[decodeURIComponent(url.slice("/api/entry/".length))];
    return entry ? Response.json(entry) : notFound();
  });
  vi.stubGlobal("fetch", request);
  return request;
}

const batchFrame = (entries: Entry[]) =>
  `{"type":"entryBatch","count":${entries.length},"entries":${JSON.stringify(entries)}}`;

beforeEach(() => resetDetails());
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  localStorage.clear();
});

describe("compact rows in the table", () => {
  it("render without any detail request", () => {
    const request = stubDetails({});
    vi.spyOn(HTMLElement.prototype, "offsetHeight", "get").mockReturnValue(500);
    vi.spyOn(HTMLElement.prototype, "offsetWidth", "get").mockReturnValue(500);
    render(
      <TrafficTable entries={[row("a")]} selectedId={null} onSelect={() => {}} onLoadOlder={() => {}}
        loadingOlder={false} noMoreHistory={false} pinnedIds={new Set()} onTogglePin={() => {}} onCompare={() => {}} />
    );
    expect(screen.getByText("GET /a")).toBeInTheDocument();
    expect(screen.getByText("42ms")).toBeInTheDocument();
    expect(screen.getByText("web")).toBeInTheDocument();
    expect(request).not.toHaveBeenCalled();
  });

  it("distinguishes an unknown HTTP/2 latency from measured zero without hydration", () => {
    const request = stubDetails({});
    vi.spyOn(HTMLElement.prototype, "offsetHeight", "get").mockReturnValue(500);
    vi.spyOn(HTMLElement.prototype, "offsetWidth", "get").mockReturnValue(500);
    const entries = [{ ...row("unknown"), elapsedMs: 0, latencyUnknown: true }, { ...row("measured", 2), elapsedMs: 0 }];
    render(
      <TrafficTable entries={entries} selectedId={null} onSelect={() => {}} onLoadOlder={() => {}}
        loadingOlder={false} noMoreHistory={false} pinnedIds={new Set()} onTogglePin={() => {}} onCompare={() => {}} />
    );
    const unknown = screen.getByRole("button", { name: /GET \/unknown/ });
    const measured = screen.getByRole("button", { name: /GET \/measured/ });
    expect(within(unknown).getByRole("cell", { name: "—" })).toBeInTheDocument();
    expect(within(unknown).queryByRole("cell", { name: "0ms" })).not.toBeInTheDocument();
    expect(within(measured).getByRole("cell", { name: "0ms" })).toBeInTheDocument();
    expect(request).not.toHaveBeenCalled();
  });
});

describe("entry detail on demand", () => {
  it("fetches the full entry on open and enables curl and bodies", async () => {
    const user = userEvent.setup();
    const request = stubDetails({ a: full("a") });
    const view = render(<EntryDetail entry={row("a")} onClose={() => {}} />);

    expect(screen.getByRole("status")).toHaveTextContent("Loading headers and bodies");
    expect(screen.getByRole("button", { name: /curl/ })).toBeDisabled();
    expect(await screen.findByRole("tab", { name: "body" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /curl/ })).toBeEnabled();

    const write = vi.spyOn(navigator.clipboard, "writeText");
    await user.click(screen.getByRole("button", { name: /curl/ }));
    expect(write).toHaveBeenCalledWith(expect.stringContaining("x-token: abc"));

    // Reopening is served from the cache.
    view.unmount();
    render(<EntryDetail entry={row("a")} onClose={() => {}} />);
    expect(screen.getByRole("tab", { name: "body" })).toBeInTheDocument();
    expect(request).toHaveBeenCalledTimes(1);
  });

  it("keeps the summary row when the hub no longer retains the entry", async () => {
    stubDetails({});
    render(<EntryDetail entry={row("gone")} onClose={() => {}} />);
    expect(await screen.findByText(/no longer retained/)).toBeInTheDocument();
    expect(screen.getByText("GET /gone")).toBeInTheDocument();
    expect(screen.queryByRole("tab", { name: "body" })).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: /curl/ })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Copy finding" })).toBeEnabled();
  });

  it("offers a retry after a failed request", async () => {
    const user = userEvent.setup();
    const request = vi.fn()
      .mockResolvedValueOnce(new Response("boom", { status: 500 }))
      .mockResolvedValue(Response.json(full("a")));
    vi.stubGlobal("fetch", request);
    render(<EntryDetail entry={row("a")} onClose={() => {}} />);
    await user.click(await screen.findByRole("button", { name: "Retry" }));
    expect(await screen.findByRole("tab", { name: "body" })).toBeInTheDocument();
  });

  it("refetches when a correction arrives, keeping the old detail meanwhile", async () => {
    const user = userEvent.setup();
    const details = { a: full("a", "first") };
    const request = stubDetails(details);
    render(<EntryDetail entry={row("a")} onClose={() => {}} />);
    await user.click(await screen.findByRole("tab", { name: "body" }));
    expect(screen.getByText("first")).toBeInTheDocument();

    details.a = full("a", "corrected");
    act(() => invalidateDetail("a"));
    expect(screen.getByText("first")).toBeInTheDocument();
    expect(await screen.findByText("corrected")).toBeInTheDocument();
    expect(request).toHaveBeenCalledTimes(2);

    // An eviction after that must not strip what is already on screen.
    request.mockResolvedValue(notFound());
    await act(async () => invalidateDetail("a"));
    expect(screen.getByText("corrected")).toBeInTheDocument();
  });

  it("never shows one entry's detail under another", async () => {
    stubDetails({ a: full("a", "body-of-a"), b: full("b", "body-of-b") });
    const view = render(<EntryDetail entry={row("a")} onClose={() => {}} />);
    await screen.findByRole("tab", { name: "body" });
    view.rerender(<EntryDetail entry={row("b")} onClose={() => {}} />);
    expect(screen.getByRole("status")).toHaveTextContent("Loading");
    expect(screen.queryByRole("tab", { name: "body" })).not.toBeInTheDocument();
  });

  it("does not request detail for an already full entry", () => {
    const request = stubDetails({});
    render(<EntryDetail entry={full("a")} onClose={() => {}} />);
    expect(screen.getByRole("tab", { name: "body" })).toBeInTheDocument();
    expect(request).not.toHaveBeenCalled();
  });

  it("compares full bodies, and says so when one is gone", async () => {
    stubDetails({ a: full("a", "left"), b: full("b", "right") });
    const view = render(<CompareView a={row("a")} b={row("b")} onClose={() => {}} restoreFocus={() => {}} />);
    expect(await screen.findByText("- left")).toBeInTheDocument();
    expect(screen.getByText("+ right")).toBeInTheDocument();
    view.unmount();

    render(<CompareView a={row("a")} b={row("gone")} onClose={() => {}} restoreFocus={() => {}} />);
    expect(await screen.findByText(/B: entry no longer retained/)).toBeInTheDocument();
    expect(screen.queryByText("identical")).not.toBeInTheDocument();
  });
});

describe("detail cache", () => {
  it("is bounded, expires, and shares concurrent requests", async () => {
    const details: Record<string, Entry> = {};
    for (let i = 0; i <= DETAIL_CACHE_MAX; i++) details[`e${i}`] = full(`e${i}`);
    const request = stubDetails(details);

    await Promise.all([fetchDetail("e0"), fetchDetail("e0")]);
    expect(request).toHaveBeenCalledTimes(1);
    for (let i = 1; i <= DETAIL_CACHE_MAX; i++) await fetchDetail(`e${i}`);
    expect(cachedDetail("e0")).toBeUndefined(); // oldest evicted
    expect(cachedDetail("e1")).toBeDefined();

    vi.useFakeTimers();
    vi.setSystemTime(Date.now() + DETAIL_TTL_MS);
    expect(cachedDetail("e1")).toBeUndefined();
  });

  it("does not publish a response overtaken by a correction, even to the first caller", async () => {
    let release!: (r: Response) => void;
    vi.stubGlobal("fetch", vi.fn()
      .mockImplementationOnce(() => new Promise<Response>((resolve) => { release = resolve; }))
      .mockResolvedValueOnce(Response.json(full("a", "corrected"))));
    const pending = fetchDetail("a");
    invalidateDetail("a");
    release(Response.json(full("a", "stale")));
    await expect(pending).resolves.toMatchObject({ response: { body: "corrected" } });
    expect(cachedDetail("a")?.response.body).toBe("corrected");
  });

  it("returns null for a 404 without caching it", async () => {
    const request = stubDetails({});
    await expect(fetchDetail("a")).resolves.toBeNull();
    await expect(fetchDetail("a")).resolves.toBeNull();
    expect(request).toHaveBeenCalledTimes(2);
  });

  it("counts a paused batch from its prefix and drops corrected ids", async () => {
    stubDetails({ a: full("a"), "a-2": full("a-2") });
    await fetchDetail("a");
    await fetchDetail("a-2");
    expect(skipPausedFrame(batchFrame([row("a-2"), row("z")]))?.count).toBe(2);
    expect(cachedDetail("a-2")).toBeUndefined();
    expect(cachedDetail("a")).toBeDefined(); // a prefix of the id that did arrive
    expect(skipPausedFrame('{"type":"stats","stats":{}}')).toBeNull();
    // A full-entry batch from an older hub has no count and is parsed as before.
    expect(skipPausedFrame('{"type":"entryBatch","entries":[]}')).toBeNull();
  });

  it("does not count revisions and invalidates a retraction with both wire fields", async () => {
    stubDetails({ a: full("a"), b: full("b") });
    await Promise.all([fetchDetail("a"), fetchDetail("b")]);
    const revision = JSON.stringify({ ...row("a"), rev: 1 });
    const frame = `{"type":"entryBatch","count":1,"captures":0,"entries":[${revision}],"removedIds":["b"],"retracted":[{"id":"b","seq":2,"rev":1}]}`;
    expect(skipPausedFrame(frame)?.count).toBe(0);
    expect(cachedDetail("a")).toBeUndefined();
    expect(cachedDetail("b")).toBeUndefined();
  });
});

class FakeWebSocket {
  static last: FakeWebSocket;
  onopen: (() => void) | null = null;
  onclose: (() => void) | null = null;
  onerror: (() => void) | null = null;
  onmessage: ((ev: { data: string }) => void) | null = null;
  constructor(public url: string) {
    FakeWebSocket.last = this;
  }
  close() {}
}

describe("live stream", () => {
  beforeEach(() => {
    vi.stubGlobal("WebSocket", FakeWebSocket);
    vi.stubGlobal("requestAnimationFrame", (cb: FrameRequestCallback) => {
      queueMicrotask(() => cb(0));
      return 1;
    });
    vi.stubGlobal("cancelAnimationFrame", () => {});
  });

  it("asks for compact rows, with or without a filter", () => {
    stubDetails({});
    const view = renderHook(({ filter }) => useHub(filter), { initialProps: { filter: "" } });
    expect(FakeWebSocket.last.url).toMatch(/\/ws\?view=compact$/);
    view.rerender({ filter: 'dst.name == "a b"' });
    expect(FakeWebSocket.last.url).toContain("/ws?view=compact&filter=dst.name%20%3D%3D%20%22a%20b%22");
    view.unmount();
  });

  it("tallies paused batches without parsing them and still invalidates corrected detail", async () => {
    const request = stubDetails({ a: full("a") });
    const view = renderHook(() => useHub(""));
    const send = (data: string) => act(() => FakeWebSocket.last.onmessage!({ data }));

    send(batchFrame([row("a")]));
    await waitFor(() => expect(view.result.current.entries).toHaveLength(1));
    await fetchDetail("a");
    act(() => view.result.current.setPaused(true));

    const frames = [batchFrame([row("b"), row("c")]), batchFrame([{ ...row("a"), appsec: { action: "ban", checkedAt: "" } }])];
    const parse = vi.spyOn(JSON, "parse");
    frames.forEach(send);
    expect(parse).not.toHaveBeenCalled();
    expect(view.result.current.pausedCount).toBe(3);
    expect(view.result.current.entries).toHaveLength(1);
    expect(cachedDetail("a")).toBeUndefined();
    expect(request.mock.calls.filter(([url]) => url.startsWith("/api/entry/"))).toHaveLength(1);
    view.unmount();
  });

  it("invalidates cached detail when a live correction arrives", async () => {
    stubDetails({ a: full("a") });
    const view = renderHook(() => useHub(""));
    await fetchDetail("a");
    act(() => FakeWebSocket.last.onmessage!({ data: batchFrame([row("a")]) }));
    expect(cachedDetail("a")).toBeUndefined();
    view.unmount();
  });

  it("retracts a compact HTTP stream and refreshes detail even when paused", async () => {
    stubDetails({ a: full("a") });
    const view = renderHook(() => useHub(""));
    const send = (data: string) => act(() => FakeWebSocket.last.onmessage!({ data }));
    send(batchFrame([row("a")]));
    await waitFor(() => expect(view.result.current.entries).toHaveLength(1));
    await fetchDetail("a");
    const retraction = '{"type":"entryBatch","count":0,"entries":[],"removedIds":["a"]}';

    act(() => view.result.current.setPaused(true));
    send(retraction);
    expect(cachedDetail("a")).toBeUndefined();
    expect(view.result.current.pausedCount).toBe(0);
    expect(view.result.current.entries).toHaveLength(1);

    act(() => view.result.current.setPaused(false));
    await fetchDetail("a");
    send(retraction);
    expect(cachedDetail("a")).toBeUndefined();
    await waitFor(() => expect(view.result.current.entries).toHaveLength(0));
    view.unmount();
  });
});

describe("pinned live rows", () => {
  it("snapshot the full entry at pin time, so compare survives eviction", async () => {
    const user = userEvent.setup();
    const details: Record<string, Entry> = { a: full("a", "left"), b: full("b", "right") };
    stubDetails(details);
    vi.stubGlobal("WebSocket", FakeWebSocket);
    vi.spyOn(HTMLElement.prototype, "offsetHeight", "get").mockReturnValue(500);
    vi.spyOn(HTMLElement.prototype, "offsetWidth", "get").mockReturnValue(500);
    history.replaceState(null, "", "/");
    render(<App />);
    act(() => FakeWebSocket.last.onmessage!({ data: batchFrame([row("a", 1), row("b", 2)]) }));

    await user.click(await screen.findByRole("checkbox", { name: "pin GET /a to compare" }));
    await user.click(screen.getByRole("checkbox", { name: "pin GET /b to compare" }));
    await waitFor(() => expect(cachedDetail("b")).toBeDefined());

    // The hub forgets both, and so does the detail cache.
    delete details.a;
    delete details.b;
    resetDetails();
    await user.click(screen.getByRole("button", { name: "compare pinned (2)" }));
    expect(screen.getByText("- left")).toBeInTheDocument();
    expect(screen.getByText("+ right")).toBeInTheDocument();
  });
});

describe("exports of live rows", () => {
  const scope = () => new URLSearchParams({ filter: "protocol == http" });

  it("pages the hub backwards and keeps order, reporting what it lost", async () => {
    const request = vi.fn(async (url: string) => {
      const before = Number(new URL(url, "http://x").searchParams.get("before_seq"));
      if (before === 10) return Response.json([full("c", "c", 9), full("other", "o", 7)]);
      if (before === 7) return Response.json([full("b", "b", 5)]);
      return Response.json([]);
    });
    vi.stubGlobal("fetch", request);
    const older = full("old", "old", 1);
    const result = await hydrateEntries([row("c", 9), row("b", 5), row("evicted", 3), older], scope());

    expect(result.missing).toBe(1);
    expect(result.entries.map((e) => [e.id, !!e.compact])).toEqual(
      [["c", false], ["b", false], ["evicted", true], ["old", false]]);
    const first = new URL(request.mock.calls[0][0], "http://x").searchParams;
    expect(first.get("filter")).toBe("protocol == http");
    expect(first.get("limit")).toBe("500");
  });

  const bar = (entries: Entry[]) => (
    <FilterBar value="" onApply={() => {}} paused={false} pausedCount={0} onTogglePause={() => {}} onClear={() => {}}
      view="list" onViewChange={() => {}} count={entries.length} truncated={false} filterError={null}
      entries={entries} historicalRange={null} />
  );

  async function exportAs(name: RegExp) {
    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: /export/ }));
    await user.click(screen.getByRole("button", { name }));
  }

  beforeEach(() => vi.mocked(downloadFile).mockClear());

  const stubExport = (retained: Entry[], pcap = 404) => {
    const request = vi.fn(async (url: string) => {
      if (url.startsWith("/api/entries?")) return Response.json(retained);
      if (url.startsWith("/api/pcap")) return new Response("no", { status: pcap });
      return Response.json({ fields: [] });
    });
    vi.stubGlobal("fetch", request);
    return request;
  };

  it("writes full entries to JSON", async () => {
    stubExport([full("a", "payload")]);
    render(bar([row("a")]));
    await exportAs(/JSON \(full entries\)/);
    await waitFor(() => expect(downloadFile).toHaveBeenCalled());
    const [content, filename] = vi.mocked(downloadFile).mock.calls[0];
    expect(JSON.parse(content as string)[0].response.body).toBe("payload");
    expect(filename).not.toContain("partial");
  });

  it("labels a JSON export that had to keep rows", async () => {
    stubExport([]);
    render(bar([row("a")]));
    await exportAs(/JSON/);
    expect(await screen.findByText(/1 of 1 could not be fetched/)).toBeInTheDocument();
    const [content, filename] = vi.mocked(downloadFile).mock.calls[0];
    expect(JSON.parse(content as string)[0].compact).toBe(true);
    expect(filename).toContain("-partial.json");
  });

  it("still saves the rows when the hub is unreachable", async () => {
    vi.stubGlobal("fetch", vi.fn(async (url: string) => {
      if (url.startsWith("/api/fields")) return Response.json({ fields: [] });
      throw new TypeError("offline");
    }));
    render(bar([row("a")]));
    await exportAs(/JSON/);
    await waitFor(() => expect(downloadFile).toHaveBeenCalled());
    expect(vi.mocked(downloadFile).mock.calls[0][1]).toContain("-partial.json");
    expect(JSON.parse(vi.mocked(downloadFile).mock.calls[0][0] as string)[0].id).toBe("a");
  });

  it("exports CSV from the rows without fetching entries", async () => {
    const request = stubExport([]);
    render(bar([row("a")]));
    await exportAs(/CSV/);
    expect(vi.mocked(downloadFile).mock.calls[0][0]).toContain("GET /a");
    expect(request.mock.calls.some(([url]) => url.startsWith("/api/entries"))).toBe(false);
  });

  it("hydrates only after explicit partial PCAP selection", async () => {
    const request = stubExport([full("a", "payload")]);
    render(bar([row("a")]));
    await exportAs(/PCAP/);
    const partial = await screen.findByRole("button", { name: "Export visible rows as partial PCAP" });
    expect(downloadFile).not.toHaveBeenCalled();
    expect(request.mock.calls.some(([url]) => url.startsWith("/api/entries?"))).toBe(false);
    await userEvent.click(partial);
    await waitFor(() => expect(downloadFile).toHaveBeenCalled());
    expect(request.mock.calls.some(([url]) => url.startsWith("/api/entries?"))).toBe(true);
    const pcap = vi.mocked(downloadFile).mock.calls[0][0] as Uint8Array;
    expect(new TextDecoder().decode(pcap)).toContain("payload");
  });
});

describe("one-way latency", () => {
  it("shows unavailable duration for pushes and legacy noreply while preserving measured zero", () => {
    stubDetails({});
    vi.spyOn(HTMLElement.prototype, "offsetHeight", "get").mockReturnValue(500);
    vi.spyOn(HTMLElement.prototype, "offsetWidth", "get").mockReturnValue(500);
    const entries: Entry[] = [
      { ...row("redis"), protocol: "redis", elapsedMs: 0, latencyUnknown: true },
      { ...row("valkey", 2), protocol: "valkey", elapsedMs: 0, latencyUnknown: true },
      { ...row("noreply", 3), protocol: "memcached", elapsedMs: 0, request: { summary: "SET noreply", memcached: { command: "set", outcome: "noreply" } } },
      { ...row("zero", 4), protocol: "memcached", elapsedMs: 0 },
    ];
    render(<TrafficTable entries={entries} selectedId={null} onSelect={() => {}} onLoadOlder={() => {}}
      loadingOlder={false} noMoreHistory={false} pinnedIds={new Set()} onTogglePin={() => {}} onCompare={() => {}} />);
    for (const name of [/GET \/redis/, /GET \/valkey/, /SET noreply/]) {
      expect(within(screen.getByRole("button", { name })).getByRole("cell", { name: "—" })).toBeInTheDocument();
    }
    expect(within(screen.getByRole("button", { name: /GET \/zero/ })).getByRole("cell", { name: "0ms" })).toBeInTheDocument();
  });
});
