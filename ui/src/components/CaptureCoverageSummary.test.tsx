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
