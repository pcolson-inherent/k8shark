import { fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { CaptureCoverageSummary } from "./CaptureCoverageSummary";

afterEach(() => vi.unstubAllGlobals());

it("shows a disconnected worker whose last evidence predates the window", async () => {
  vi.stubGlobal("fetch", vi.fn(async () => ({
    ok: true,
    json: async () => ({
      series: [{
        source: "worker",
        node: "node-a",
        latest: { state: "disconnected", observedAt: "2026-01-01T11:59:00Z" },
        samples: [],
      }],
    }),
  })));
  render(<CaptureCoverageSummary label="Coverage" range={{
    since: "2026-01-01T12:00:00Z",
    until: "2026-01-01T12:15:00Z",
  }} />);
  const details = screen.getByText("Coverage").closest("details")!;
  details.open = true;
  fireEvent(details, new Event("toggle"));

  expect(await screen.findByText("node-a · disconnected")).toBeVisible();
  expect(screen.getByText(/1 of 1 returned workers/)).toBeVisible();
  expect(screen.getByText(/Latest observations are shown below/)).toBeVisible();
});

it("shows the shared legend and report for an exact 30-minute window", async () => {
  const range = { since: "2026-01-01T12:00:00.000000001Z", until: "2026-01-01T12:30:00.000000001Z" };
  const fetcher = vi.fn(async () => Response.json({
    series: [{ source: "worker", node: "node-a", samples: [{ at: range.since, state: "paused" }] }],
  }));
  vi.stubGlobal("fetch", fetcher);
  render(<CaptureCoverageSummary label="Coverage" range={range} />);
  expect(fetcher).not.toHaveBeenCalled();
  const details = screen.getByText("Coverage").closest("details")!;
  details.open = true;
  fireEvent(details, new Event("toggle"));

  expect(await screen.findByRole("list", { name: "Capture coverage legend" })).toHaveTextContent("Paused");
  expect(screen.getByRole("list", { name: "Capture coverage signals" })).toHaveTextContent("node-a · paused");
  expect(fetcher).toHaveBeenCalledExactlyOnceWith(
    `/api/coverage?${new URLSearchParams(range)}`,
    expect.objectContaining({ signal: expect.any(AbortSignal) }),
  );
});
