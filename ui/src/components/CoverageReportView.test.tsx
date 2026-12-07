import { render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import type { CoverageResult } from "../useTimelineCoverage";
import { CoverageReportView } from "./CoverageReportView";

const range = { since: "2026-01-01T12:00:00.000000001Z", until: "2026-01-01T12:10:00Z" };

describe("CoverageReportView", () => {
  it("draws one mark per in-window sample and lists only observed states in the legend", () => {
    const coverage: CoverageResult = { kind: "loaded", report: { window: range, series: [
      { source: "worker", node: "node-a", samples: [
        { at: "2026-01-01T12:00:00Z", state: "disconnected" },
        { at: range.since, state: "reported_active" },
        { at: "2026-01-01T12:05:00Z", state: "not_reported_active" },
        { at: range.until, state: "paused" },
      ] },
    ] } };
    render(<CoverageReportView coverage={coverage} tooLong={false} />);

    const legend = screen.getByRole("list", { name: "Capture coverage legend" });
    expect(within(legend).getAllByRole("listitem").map((item) => item.textContent))
      .toEqual(["Reported active", "Not reported active"]);
    const track = screen.getByRole("img", { name: "Capture coverage samples at recorded times only" });
    const marks = [...track.querySelectorAll<HTMLElement>(".coverage-mark")];
    expect(marks).toHaveLength(2);
    expect(parseFloat(marks[0].style.left)).toBe(0);
    expect(parseFloat(marks[1].style.left)).toBeCloseTo(50);
    expect(screen.getByRole("list", { name: "Capture coverage signals" })).toHaveTextContent("node-a · not reported active");
    expect(screen.getByText(/Samples do not establish continuous coverage/)).toBeVisible();
  });

  it("distinguishes partial telemetry and relay samples from retained traffic and worker evidence", () => {
    const coverage: CoverageResult = { kind: "loaded", report: {
      window: range,
      retentionCutoff: "2026-01-01T12:02:00Z",
      series: [
        { source: "hubble", samples: [{ at: "2026-01-01T12:03:00Z", state: "degraded" }], moreSamples: true },
        { source: "worker", node: "node-a", samples: [], latest: { state: "unavailable" } },
      ],
    } };
    const { rerender } = render(<CoverageReportView coverage={coverage} tooLong={false} />);

    expect(screen.getByText(/^Part of this window is older/)).toBeVisible();
    expect(screen.getByText(/Coverage history is limited/)).toBeVisible();
    expect(screen.getByText(/Retained traffic comes from the hub/)).toBeVisible();
    expect(screen.getByText("No worker capture evidence retained in this window.")).toBeVisible();
    expect(screen.getByRole("list", { name: "Capture coverage signals" })).toHaveTextContent("Hubble relay · degraded");
    expect(screen.queryByText(/returned workers have interruption/)).not.toBeInTheDocument();

    rerender(<CoverageReportView coverage={{ kind: "loaded", report: {
      window: range, retentionCutoff: range.until, series: [],
    } }} tooLong={false} />);
    expect(screen.getByText(/^This window is older/)).toBeVisible();
    expect(screen.queryByRole("list", { name: "Capture coverage legend" })).not.toBeInTheDocument();
  });

  it("reports an unconfigured Hubble relay in text instead of plotting a disabled lane", () => {
    const coverage: CoverageResult = { kind: "loaded", report: { window: range, series: [
      { source: "hubble", latest: { state: "disabled" }, samples: [
        { at: "2026-01-01T12:01:00Z", state: "disabled" },
        { at: "2026-01-01T12:02:00Z", state: "disabled" },
      ] },
    ] } };
    render(<CoverageReportView coverage={coverage} tooLong={false} />);

    expect(screen.getByText("Hubble relay is not configured; only worker samples are reported.")).toBeVisible();
    expect(screen.getByText("No capture evidence retained in this window.")).toBeVisible();
    expect(screen.queryByRole("img", { name: "Capture coverage samples at recorded times only" })).not.toBeInTheDocument();
    expect(screen.queryByText("Other reported state")).not.toBeInTheDocument();
  });

  it("labels relay-only states and keeps Hubble marks distinguishable from worker marks", () => {
    const coverage: CoverageResult = { kind: "loaded", report: { window: range, series: [
      { source: "worker", node: "node-a", samples: [{ at: "2026-01-01T12:01:00Z", state: "reported_active" }] },
      { source: "hubble", samples: [
        { at: "2026-01-01T12:02:00Z", state: "no_telemetry" },
        { at: "2026-01-01T12:03:00Z", state: "unavailable" },
        { at: "2026-01-01T12:04:00Z", state: "reported_active" },
        { at: "not a timestamp", state: "degraded" },
      ] },
    ] } };
    render(<CoverageReportView coverage={coverage} tooLong={false} />);

    const legend = screen.getByRole("list", { name: "Capture coverage legend" });
    expect(within(legend).getAllByRole("listitem").map((item) => item.textContent)).toEqual([
      "Reported active", "Connected, no telemetry yet", "Unavailable",
      "Worker sample (solid)", "Hubble relay sample (outlined)",
    ]);
    const track = screen.getByRole("img", { name: "Capture coverage samples at recorded times only" });
    const marks = [...track.querySelectorAll<HTMLElement>(".coverage-mark")];
    // Lanes group by state; both sources share the reported-active lane but not its marker.
    expect(marks.map((mark) => [mark.parentElement?.dataset.state, mark.dataset.source, mark.title.replace(/^.*? · /, "")]))
      .toEqual([
        ["reported_active", "worker", "node-a · reported active"],
        ["reported_active", "hubble", "Hubble relay · reported active"],
        ["no_telemetry", "hubble", "Hubble relay · no telemetry"],
        ["unavailable", "hubble", "Hubble relay · unavailable"],
      ]);
    expect(screen.queryByText("Other reported state")).not.toBeInTheDocument();
    expect(screen.queryByRole("list", { name: "Capture coverage signals" })).not.toBeInTheDocument();
  });
});
