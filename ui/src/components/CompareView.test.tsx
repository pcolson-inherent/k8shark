import { describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import { CompareView } from "./CompareView";
import type { Entry } from "../types";

// Both entries are non-compact, so useEntryDetail resolves them synchronously
// (state "full", no fetch) — these tests need no network stubs.
function entry(overrides: Partial<Entry> & { id: string }): Entry {
  return {
    protocol: "http",
    timestamp: "2026-01-01T00:00:00.000Z",
    elapsedMs: 42,
    node: "node-1",
    src: { ip: "10.0.0.1", port: 1234, name: "frontend" },
    dst: { ip: "10.0.0.2", port: 8080, name: "backend" },
    request: { summary: "GET /api/cart" },
    response: { statusCode: 200, body: "line one\nline two" },
    status: "success",
    statusCode: 200,
    ...overrides,
  };
}

// A and B differ only in latency (42 vs 99 ms) and in the second body line.
const a = entry({ id: "a1" });
const b = entry({ id: "b2", elapsedMs: 99, response: { statusCode: 200, body: "line one\nline CHANGED" } });

function renderCompare(a: Entry, b: Entry) {
  return render(<CompareView a={a} b={b} onClose={vi.fn()} restoreFocus={vi.fn()} />);
}

describe("CompareView", () => {
  it("labels the A/B columns with the entry id and a summary subtitle", () => {
    const { container } = renderCompare(a, b);
    // thead starts with an empty corner <th>, so the A/B columns are [1]/[2].
    const [, thA, thB] = container.querySelectorAll("th");
    expect(thA!.textContent).toContain("A · a1");
    expect(thB!.textContent).toContain("B · b2");
    // The summary rides along as a subtitle so the columns stay identifiable
    // even when the ids are cryptic.
    expect(thA!.querySelector(".compare-sub")!.textContent).toBe("GET /api/cart");
    expect(thB!.querySelector(".compare-sub")!.textContent).toBe("GET /api/cart");
  });

  it("marks only the meta rows that actually differ", () => {
    const { container } = renderCompare(a, b);
    const bodyRows = container.querySelectorAll("tbody tr");
    expect(bodyRows).toHaveLength(7); // protocol, status, latency, time, source, destination, summary
    const diffRows = Array.from(container.querySelectorAll("tr.diff-row"));
    // Only latency differs (42 vs 99 ms); status/protocol/etc. match.
    expect(diffRows).toHaveLength(1);
    expect(diffRows[0]!.textContent).toContain("latency");
    expect(diffRows[0]!.textContent).toContain("42 ms");
    expect(diffRows[0]!.textContent).toContain("99 ms");
  });

  it.each([
    { response: { http: { bodyState: "open" as const } } },
    { pairing: "unpaired-response" as const },
    { latencyUnknown: true },
  ])("shows unavailable timing while preserving measured zero", (overrides) => {
    const { container } = renderCompare(entry({ id: "missing", elapsedMs: 0, ...overrides }), entry({ id: "zero", elapsedMs: 0 }));
    const latency = container.querySelectorAll("tbody tr")[2]!;
    expect(Array.from(latency.querySelectorAll("td")).map((cell) => cell.textContent)).toEqual(["latency", "—", "0 ms"]);
  });

  it("diffs the response bodies line by line", () => {
    const { container } = renderCompare(a, b);
    expect(screen.getByText("response body diff")).toBeInTheDocument();
    expect(container.querySelectorAll(".diff-line.diff-same")).toHaveLength(1);
    expect(container.querySelector(".diff-line.diff-del")!.textContent).toContain("line two");
    expect(container.querySelector(".diff-line.diff-add")!.textContent).toContain("line CHANGED");
  });

  it("says identical when both bodies match", () => {
    const { container } = renderCompare(a, { ...b, elapsedMs: 42, response: a.response });
    expect(screen.getByText("identical")).toBeInTheDocument();
    expect(container.querySelectorAll(".diff-line")).toHaveLength(0);
  });

  it("falls back to an em dash when an entry has no summary", () => {
    const { container } = renderCompare({ ...a, request: {} }, b);
    // [1] because thead starts with an empty corner <th>.
    expect(container.querySelectorAll("th")[1]!.querySelector(".compare-sub")!.textContent).toBe("—");
  });
});
