import { describe, expect, it, vi, beforeEach } from "vitest";
import { act, render, waitFor, fireEvent, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Timeline } from "./Timeline";
import type { TimelineBucket } from "../types";

function bucket(minuteOffset: number, entries: number, errors = 0, warnings = 0): TimelineBucket {
  return {
    start: new Date(2026, 0, 1, 12, minuteOffset, 0).toISOString(),
    entries,
    errors,
    warnings,
  };
}

function stubTimeline(buckets: TimelineBucket[], bucketSeconds = 60) {
  vi.stubGlobal(
    "fetch",
    vi.fn(() => Promise.resolve({ ok: true, json: () => Promise.resolve({ bucketSeconds, buckets }) }))
  );
}

beforeEach(() => {
  vi.clearAllMocks();
});

describe("Timeline", () => {
  it("shows an empty axis and keeps capture coverage available with no buckets", async () => {
    vi.stubGlobal("fetch", vi.fn(async (url: string) => ({
      ok: true,
      json: async () => url.startsWith("/api/coverage?")
        ? { series: [] }
        : { bucketSeconds: 60, buckets: [] },
    })));
    render(<Timeline filter="" onRangeSelect={vi.fn()} />);
    expect(screen.getByRole("img", { name: "Empty timeline axis" })).toBeVisible();
    expect(await screen.findByText("No traffic observed in this timeline window.")).toBeVisible();

    fireEvent.click(screen.getByRole("button", { name: "Capture coverage" }));
    expect(await screen.findByText("No capture evidence retained in this window.")).toBeVisible();
    expect(fetch).toHaveBeenCalledWith("/api/coverage?since=15m", expect.objectContaining({ signal: expect.any(AbortSignal) }));
  });

  it("renders once buckets load", async () => {
    stubTimeline([bucket(0, 10), bucket(1, 5), bucket(2, 20)]);
    render(<Timeline filter="" onRangeSelect={vi.fn()} />);
    expect(await screen.findByRole("img", { name: /3 buckets of 60s/ })).toBeVisible();
  });

  it("requests /api/timeline with the current filter", async () => {
    stubTimeline([bucket(0, 1)]);
    render(<Timeline filter='protocol == "http"' onRangeSelect={vi.fn()} />);
    await waitFor(() => expect(fetch).toHaveBeenCalled());
    const url = (fetch as unknown as ReturnType<typeof vi.fn>).mock.calls[0][0] as string;
    expect(url).toContain("/api/timeline?");
    expect(new URL(url, "http://localhost").searchParams.get("filter")).toBe('protocol == "http"');
  });

  it("reports the drag-selected range's since/until on mouseup", async () => {
    // Stubbed getBoundingClientRect (test-setup.ts) is {left:0, width:800};
    // 4 buckets -> 200px each.
    const buckets = [bucket(0, 10), bucket(1, 5), bucket(2, 20), bucket(3, 8)];
    stubTimeline(buckets, 60);
    const onRangeSelect = vi.fn();
    render(<Timeline filter="" onRangeSelect={onRangeSelect} />);
    const svg = await screen.findByRole("img", { name: /traffic histogram/ });

    fireEvent.mouseDown(svg, { clientX: 50 }); // bucket 0
    fireEvent.mouseMove(svg, { clientX: 450 }); // bucket 2
    fireEvent.mouseUp(svg, { clientX: 450 });

    expect(onRangeSelect).toHaveBeenCalledTimes(1);
    const [since, until] = onRangeSelect.mock.calls[0];
    expect(since).toBe(buckets[0].start);
    expect(until).toBe(new Date(new Date(buckets[2].start).getTime() + 60_000).toISOString());
  });

  it("ends a live selection at the current time inside the latest bucket", async () => {
    const current = bucket(0, 10);
    const now = new Date(Date.parse(current.start) + 10_000);
    const clock = vi.spyOn(Date, "now").mockReturnValue(now.getTime());
    try {
      stubTimeline([current], 60);
      const onRangeSelect = vi.fn();
      render(<Timeline filter="" onRangeSelect={onRangeSelect} />);
      const svg = await screen.findByRole("img", { name: /traffic histogram/ });
      fireEvent.mouseDown(svg, { clientX: 50 });
      fireEvent.mouseUp(svg, { clientX: 50 });
      expect(onRangeSelect).toHaveBeenCalledExactlyOnceWith(current.start, now.toISOString());
    } finally {
      clock.mockRestore();
    }
  });

  it("reports a single-bucket range on a plain click (no drag)", async () => {
    const buckets = [bucket(0, 10), bucket(1, 5)]; // 400px each
    stubTimeline(buckets, 60);
    const onRangeSelect = vi.fn();
    render(<Timeline filter="" onRangeSelect={onRangeSelect} />);
    const svg = await screen.findByRole("img", { name: /traffic histogram/ });

    fireEvent.mouseDown(svg, { clientX: 700 }); // bucket 1
    fireEvent.mouseUp(svg, { clientX: 700 });

    expect(onRangeSelect).toHaveBeenCalledWith(
      buckets[1].start,
      new Date(new Date(buckets[1].start).getTime() + 60_000).toISOString()
    );
  });

  it("handles a drag released in reverse order (end before start)", async () => {
    const buckets = [bucket(0, 10), bucket(1, 5), bucket(2, 20), bucket(3, 8)];
    stubTimeline(buckets, 60);
    const onRangeSelect = vi.fn();
    render(<Timeline filter="" onRangeSelect={onRangeSelect} />);
    const svg = await screen.findByRole("img", { name: /traffic histogram/ });

    fireEvent.mouseDown(svg, { clientX: 450 }); // bucket 2
    fireEvent.mouseMove(svg, { clientX: 50 }); // dragged back to bucket 0
    fireEvent.mouseUp(svg, { clientX: 50 });

    const [since, until] = onRangeSelect.mock.calls[0];
    expect(since).toBe(buckets[0].start); // lower bound regardless of drag direction
    expect(until).toBe(new Date(new Date(buckets[2].start).getTime() + 60_000).toISOString());
  });

  it.each([
    { gesture: "click", endX: 450, firstMinute: 2 },
    { gesture: "reverse drag", endX: 50, firstMinute: 0 },
  ])("keeps the original bars through a live poll during a $gesture", async ({ endX, firstMinute }) => {
    vi.useFakeTimers();
    try {
      vi.setSystemTime(new Date(Date.parse(bucket(10, 0).start)));
      let buckets = [bucket(0, 10), bucket(1, 5), bucket(2, 20), bucket(3, 8)];
      const request = vi.fn(async () => ({ ok: true, json: async () => ({ bucketSeconds: 60, buckets }) }));
      vi.stubGlobal("fetch", request);
      const onRangeSelect = vi.fn();
      render(<Timeline filter="" onRangeSelect={onRangeSelect} />);
      await act(async () => {});
      const svg = screen.getByRole("img", { name: /4 buckets of 60s/ });
      fireEvent.mouseDown(svg, { clientX: 450 });

      buckets = [bucket(1, 5), bucket(2, 20), bucket(3, 8), bucket(4, 9), bucket(5, 6)];
      await act(() => vi.advanceTimersByTimeAsync(10_000));
      expect(request).toHaveBeenCalledTimes(2);
      expect(svg).toHaveAccessibleName(/4 buckets of 60s/);

      if (endX !== 450) fireEvent.mouseMove(svg, { clientX: endX });
      fireEvent.mouseUp(svg, { clientX: endX });
      expect(onRangeSelect).toHaveBeenCalledExactlyOnceWith(bucket(firstMinute, 0).start, bucket(3, 0).start);
      expect(svg).toHaveAccessibleName(/5 buckets of 60s/);
    } finally {
      vi.useRealTimers();
      vi.unstubAllGlobals();
    }
  });

  it("does not call onRangeSelect for a mouse-leave with no prior mousedown", async () => {
    stubTimeline([bucket(0, 10), bucket(1, 5)]);
    const onRangeSelect = vi.fn();
    render(<Timeline filter="" onRangeSelect={onRangeSelect} />);
    const svg = await screen.findByRole("img", { name: /traffic histogram/ });

    fireEvent.mouseLeave(svg);
    expect(onRangeSelect).not.toHaveBeenCalled();
  });
});

it("keeps the original half-open range in the keyboard picker after buckets refresh", async () => {
  const buckets = [bucket(0, 10), bucket(1, 5), bucket(2, 20), bucket(3, 8)];
  stubTimeline(buckets);
  const onRangeSelect = vi.fn();
  const user = userEvent.setup();
  const { rerender } = render(<Timeline filter="" onRangeSelect={onRangeSelect} />);
  await screen.findByRole("img", { name: /traffic histogram/ });
  const trigger = screen.getByRole("button", { name: "Timeline options" });
  await user.tab();
  await user.tab();
  expect(trigger).toHaveFocus();
  await user.keyboard("{Enter}");
  await user.tab();
  expect(screen.getByRole("button", { name: "Select timeline range" })).toHaveFocus();
  await user.keyboard("{Enter}");
  expect(screen.getByLabelText("First bucket")).toHaveFocus();
  await user.selectOptions(screen.getByLabelText("First bucket"), buckets[1].start);
  await user.selectOptions(screen.getByLabelText("Last bucket"), buckets[2].start);
  stubTimeline([bucket(3, 5), bucket(4, 10)], 120);
  rerender(<Timeline filter="http" onRangeSelect={onRangeSelect} />);
  await screen.findByRole("img", { name: /2 buckets of 120s/ });
  await user.tab();
  expect(screen.getByRole("button", { name: "Apply timeline range" })).toHaveFocus();
  await user.keyboard("{Enter}");
  expect(onRangeSelect).toHaveBeenCalledExactlyOnceWith(buckets[1].start, buckets[3].start);
  expect(trigger).toHaveFocus();
});

it("shows capture loss and disconnect samples without implying continuous coverage", async () => {
  const start = bucket(0, 0).start;
  const lostAt = new Date(Date.parse(start) + 10_000).toISOString();
  const disconnectedAt = new Date(Date.parse(start) + 20_000).toISOString();
  vi.stubGlobal("fetch", vi.fn(async (url: string) => ({
    ok: true,
    json: async () => url.startsWith("/api/coverage?")
      ? { series: [{ source: "worker", node: "node-a", samples: [
        { at: lostAt, state: "degraded", deltaSince: start, loss: { ringDrops: 3 } },
        { at: disconnectedAt, state: "disconnected" },
        { at: bucket(1, 0).start, state: "paused" },
      ] }] }
      : { bucketSeconds: 60, buckets: [bucket(0, 0)] },
  })));
  render(<Timeline filter="http" onRangeSelect={vi.fn()} />);
  const button = await screen.findByRole("button", { name: "Capture coverage" });
  expect(fetch).toHaveBeenCalledTimes(1);
  fireEvent.click(button);
  const list = await screen.findByRole("list", { name: "Capture coverage signals" });
  expect(list).toHaveTextContent("node-a · disconnected");
  expect(list).toHaveTextContent("node-a · degraded · ringDrops +3");
  expect(list).not.toHaveTextContent("paused");
  expect(screen.getByText(/Samples do not establish continuous coverage/)).toBeVisible();
  expect(fetch).toHaveBeenCalledWith(
    `/api/coverage?${new URLSearchParams({ since: start })}`,
    expect.objectContaining({ signal: expect.any(AbortSignal) }),
  );
});

it("reports an empty coverage response as missing evidence", async () => {
  vi.stubGlobal("fetch", vi.fn(async (url: string) => ({
    ok: true,
    json: async () => url.startsWith("/api/coverage?")
      ? { series: [] }
      : { bucketSeconds: 60, buckets: [bucket(0, 0)] },
  })));
  render(<Timeline filter="" onRangeSelect={vi.fn()} />);
  fireEvent.click(await screen.findByRole("button", { name: "Capture coverage" }));
  expect(await screen.findByText("No capture evidence retained in this window.")).toBeVisible();
});

it("explains why coverage is unavailable when the API token is disabled", async () => {
  vi.stubGlobal("fetch", vi.fn(async (url: string) => url.startsWith("/api/coverage?")
    ? { ok: false, status: 503 }
    : { ok: true, json: async () => ({ bucketSeconds: 60, buckets: [bucket(0, 0)] }) }));
  render(<Timeline filter="" onRangeSelect={vi.fn()} />);
  fireEvent.click(await screen.findByRole("button", { name: "Capture coverage" }));
  expect(await screen.findByText("Capture coverage requires a configured hub API token.")).toBeVisible();
});


it("requests fixed bounds for both traffic and worker capture evidence", async () => {
  const since = bucket(0, 0).start;
  const until = bucket(2, 0).start;
  vi.stubGlobal("fetch", vi.fn(async (url: string) => ({
    ok: true,
    json: async () => url.startsWith("/api/coverage?")
      ? { series: [{ source: "worker", node: "node-a", latest: { state: "stale" },
          samples: [{ at: since, state: "not_reported_active" }] }] }
      : { bucketSeconds: 60, buckets: [bucket(0, 1), bucket(1, 0)] },
  })));
  render(<Timeline filter="" range={{ since, until }} onRangeSelect={vi.fn()} />);
  fireEvent.click(await screen.findByRole("button", { name: "Capture coverage" }));
  expect(await screen.findByRole("list", { name: "Worker capture state" })).toHaveTextContent("node-a · stale");
  expect(screen.getByRole("list", { name: "Capture coverage signals" })).toHaveTextContent("node-a · not reported active");
  const query = new URLSearchParams({ since, until });
  expect(fetch).toHaveBeenCalledWith(`/api/timeline?${query}&endExclusive=true`, expect.objectContaining({ signal: expect.any(AbortSignal) }));
  expect(fetch).toHaveBeenCalledWith(`/api/coverage?${query}`, expect.objectContaining({ signal: expect.any(AbortSignal) }));
});

it("clamps the brush to the exact fixed bounds inside the first and last buckets", async () => {
  const buckets = [bucket(0, 3), bucket(1, 2)];
  const since = buckets[0].start.replace(".000Z", ".000000001Z");
  const until = buckets[1].start.replace(".000Z", ".000000002Z");
  stubTimeline(buckets);
  const onRangeSelect = vi.fn();
  render(<Timeline filter="" range={{ since, until }} onRangeSelect={onRangeSelect} />);
  const svg = await screen.findByRole("img", { name: /traffic histogram/ });

  fireEvent.mouseDown(svg, { clientX: 50 });
  fireEvent.mouseMove(svg, { clientX: 700 });
  fireEvent.mouseUp(svg, { clientX: 700 });

  expect(onRangeSelect).toHaveBeenCalledExactlyOnceWith(since, until);
});

it("does not render a previous query's buckets while the new query loads", async () => {
  stubTimeline([bucket(0, 1)]);
  const onRangeSelect = vi.fn();
  const { rerender } = render(<Timeline filter="" onRangeSelect={onRangeSelect} />);
  await screen.findByRole("img", { name: /traffic histogram/ });
  vi.stubGlobal("fetch", vi.fn(() => new Promise(() => {})));
  rerender(<Timeline filter="http" onRangeSelect={onRangeSelect} />);
  expect(screen.getByRole("img", { name: "Empty timeline axis" })).toBeVisible();
  expect(screen.getByRole("status")).toHaveTextContent("Loading traffic timeline");
  expect(screen.getByRole("button", { name: "Timeline options" })).toBeDisabled();
});

it("can retry a failed timeline request", async () => {
  vi.stubGlobal("fetch", vi.fn(async () => ({ ok: false })));
  render(<Timeline filter="" onRangeSelect={vi.fn()} />);
  expect(await screen.findByText("Traffic timeline could not be loaded.")).toBeVisible();
  stubTimeline([bucket(0, 1)]);
  await act(async () => { fireEvent.click(screen.getByRole("button", { name: "Retry timeline" })); });

  expect(await screen.findByRole("img", { name: /traffic histogram/ })).toBeVisible();
  expect(screen.queryByRole("status")).not.toBeInTheDocument();
});

it("skips telemetry for a fixed window wider than 30 minutes", async () => {
  const since = bucket(0, 0).start;
  const until = bucket(30, 0).start.replace(".000Z", ".000000001Z");
  stubTimeline([]);
  render(<Timeline filter="" range={{ since, until }} onRangeSelect={vi.fn()} />);
  fireEvent.click(screen.getByRole("button", { name: "Capture coverage" }));
  expect(screen.getByText("Capture coverage is available for windows of up to 30 minutes.")).toBeVisible();
  await screen.findByText("No traffic observed in this timeline window.");
  expect(fetch).toHaveBeenCalledTimes(1);
});

it("keeps the previous live coverage on screen while the next rolling window loads", async () => {
  vi.useFakeTimers();
  try {
    let buckets = [bucket(0, 1)];
    const next = new URLSearchParams({ since: bucket(1, 0).start }).toString();
    vi.stubGlobal("fetch", vi.fn((url: string) => {
      if (!url.startsWith("/api/coverage?")) {
        return Promise.resolve({ ok: true, json: async () => ({ bucketSeconds: 60, buckets }) });
      }
      // The moved window never answers: only the previous snapshot can be shown.
      if (url.endsWith(next)) return new Promise(() => {});
      return Promise.resolve({ ok: true, json: async () => ({ series: [] }) });
    }));
    render(<Timeline filter="" onRangeSelect={vi.fn()} />);
    await act(async () => {});
    fireEvent.click(screen.getByRole("button", { name: "Capture coverage" }));
    await act(async () => {});
    expect(screen.getByText("No capture evidence retained in this window.")).toBeVisible();

    buckets = [bucket(1, 1)];
    await act(async () => vi.advanceTimersByTimeAsync(10_000));
    expect(fetch).toHaveBeenCalledWith(`/api/coverage?${next}`, expect.anything());
    expect(screen.queryByText("Loading capture coverage…")).not.toBeInTheDocument();
    expect(screen.getByText("No capture evidence retained in this window.")).toBeVisible();
  } finally {
    vi.useRealTimers();
  }
});

it("does not reuse coverage across fixed windows", async () => {
  const first = { since: bucket(0, 0).start, until: bucket(5, 0).start };
  const second = { since: bucket(5, 0).start, until: bucket(10, 0).start };
  vi.stubGlobal("fetch", vi.fn((url: string) => url.startsWith("/api/coverage?")
    ? url.includes(encodeURIComponent(second.until)) ? new Promise(() => {}) : Promise.resolve({ ok: true, json: async () => ({ series: [] }) })
    : Promise.resolve({ ok: true, json: async () => ({ bucketSeconds: 60, buckets: [bucket(0, 1)] }) })));
  const { rerender } = render(<Timeline filter="" range={first} onRangeSelect={vi.fn()} />);
  fireEvent.click(screen.getByRole("button", { name: "Capture coverage" }));
  expect(await screen.findByText("No capture evidence retained in this window.")).toBeVisible();
  rerender(<Timeline filter="" range={second} onRangeSelect={vi.fn()} />);
  expect(screen.getByText("Loading capture coverage…")).toBeVisible();
});

it("says no traffic was observed when every returned bucket is empty", async () => {
  stubTimeline([bucket(0, 0), bucket(1, 0), bucket(2, 0)]);
  render(<Timeline filter="" onRangeSelect={vi.fn()} />);
  expect(await screen.findByRole("img", { name: /3 buckets of 60s/ })).toBeVisible();
  expect(screen.getByRole("status")).toHaveTextContent("No traffic observed in this timeline window.");
});

it("alerts on a first-load failure but only reports a failed refresh of stale buckets", async () => {
  vi.useFakeTimers();
  try {
    const fetcher = vi.fn().mockResolvedValue({ ok: false });
    vi.stubGlobal("fetch", fetcher);
    render(<Timeline filter="" onRangeSelect={vi.fn()} />);
    await act(async () => {});
    expect(screen.getByRole("alert")).toHaveTextContent("Traffic timeline could not be loaded.");

    fetcher.mockResolvedValueOnce({ ok: true, json: async () => ({ bucketSeconds: 60, buckets: [bucket(0, 1)] }) });
    await act(async () => fireEvent.click(screen.getByRole("button", { name: "Retry timeline" })));
    expect(screen.getByRole("img", { name: /1 buckets of 60s/ })).toBeVisible();

    await act(async () => vi.advanceTimersByTimeAsync(10_000));
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(screen.getByRole("status")).toHaveTextContent("Stale timeline · refresh failed.");
    expect(screen.getByRole("status").closest(".notice")).toHaveClass("notice--warn");
  } finally {
    vi.useRealTimers();
  }
});

it("closes the timeline options on an outside click", async () => {
  stubTimeline([bucket(0, 1)]);
  const user = userEvent.setup();
  render(<Timeline filter="" onRangeSelect={vi.fn()} />);
  await screen.findByRole("img", { name: /traffic histogram/ });
  await user.click(screen.getByRole("button", { name: "Timeline options" }));
  await user.click(screen.getByRole("button", { name: "Select timeline range" }));
  expect(screen.getByLabelText("First bucket")).toBeVisible();

  await user.click(screen.getByLabelText("Last bucket"));
  expect(screen.getByLabelText("First bucket")).toBeVisible();
  await user.click(document.body);
  expect(screen.queryByLabelText("First bucket")).not.toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Timeline options" })).toHaveAttribute("aria-expanded", "false");
});

it("keeps focus in the toolbar when Escape closes options whose trigger is now disabled", async () => {
  stubTimeline([bucket(0, 1)]);
  const user = userEvent.setup();
  const { rerender } = render(<Timeline filter="" onRangeSelect={vi.fn()} />);
  await screen.findByRole("img", { name: /traffic histogram/ });
  await user.click(screen.getByRole("button", { name: "Timeline options" }));
  vi.stubGlobal("fetch", vi.fn(() => new Promise(() => {})));
  rerender(<Timeline filter="http" onRangeSelect={vi.fn()} />);
  screen.getByRole("button", { name: "Select timeline range" }).focus();

  await user.keyboard("{Escape}");
  expect(screen.getByRole("button", { name: "Timeline options" })).toBeDisabled();
  expect(screen.getByRole("button", { name: "Capture coverage" })).toHaveFocus();
});
