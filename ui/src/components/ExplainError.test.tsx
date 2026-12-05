import { act, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { invalidateDetail } from "../entryDetail";
import type { Entry } from "../types";
import { EntryDetail } from "./EntryDetail";

const timestamp = "2026-01-01T00:00:00Z";
const entry: Entry = {
  id: "request/one", protocol: "http", timestamp, elapsedMs: 42, node: "node-1",
  src: { ip: "10.0.0.1", port: 1234 }, dst: { ip: "10.0.0.2", port: 8080 },
  request: { summary: "GET /", method: "GET", path: "/" },
  response: { summary: "503 Service Unavailable", statusCode: 503 },
  status: "error", statusCode: 503,
};

afterEach(() => vi.unstubAllGlobals());

describe("Explain this error", () => {
  it("only offers explanations for observed HTTP 5xx", () => {
    const onClose = vi.fn();
    const { rerender } = render(<EntryDetail entry={{ ...entry, protocol: "tcp" }} onClose={onClose} />);
    const action = { name: "Explain this error" };
    expect(screen.queryByRole("button", action)).toBeNull();
    rerender(<EntryDetail entry={{ ...entry, statusCode: 200, response: { summary: "200 OK" } }} onClose={onClose} />);
    expect(screen.queryByRole("button", action)).toBeNull();
    rerender(<EntryDetail entry={entry} onClose={onClose} />);
    expect(screen.getByRole("button", action)).toBeInTheDocument();
  });

  it("keeps timestamped current readiness separate from historical unknowns", async () => {
    const observedAt = "2026-01-01T00:05:00Z";
    const fetch = vi.fn().mockResolvedValue(Response.json({
      id: entry.id, statusCode: 503, timestamp,
      currentReadiness: { observedAt, readyBackends: 0 },
    }));
    vi.stubGlobal("fetch", fetch);
    render(<EntryDetail entry={entry} onClose={vi.fn()} />);
    await userEvent.click(screen.getByRole("button", { name: "Explain this error" }));
    const panel = within(screen.getByRole("region", { name: "Error explanation" }));
    expect(await panel.findByText(/Observed HTTP 503/)).toContainElement(
      panel.getByText(/Observed HTTP 503/).querySelector(`time[datetime="${timestamp}"]`),
    );
    expect(panel.getByText(/Current backend readiness/)).toHaveTextContent("0 ready backends");
    expect(panel.getByText(/Current backend readiness/).querySelector("time")).toHaveAttribute("datetime", observedAt);
    expect(panel.getByText(/Cause unknown.*readiness at the time of the request are unknown/)).toBeInTheDocument();
    expect(fetch).toHaveBeenCalledWith("/api/entry/request%2Fone/explanation", expect.objectContaining({ cache: "no-store" }));
  });

  it("shows loading, supports retry and reports an expired entry", async () => {
    let finish!: (response: Response) => void;
    const fetch = vi.fn().mockReturnValueOnce(new Promise<Response>((resolve) => { finish = resolve; }))
      .mockResolvedValueOnce(new Response(null, { status: 404 }));
    vi.stubGlobal("fetch", fetch);
    render(<EntryDetail entry={entry} onClose={vi.fn()} />);
    await userEvent.click(screen.getByRole("button", { name: "Explain this error" }));
    expect(screen.getByText("Loading explanation…")).toBeInTheDocument();
    await act(async () => finish(new Response(null, { status: 500 })));
    await userEvent.click(screen.getByRole("button", { name: "Retry explanation" }));
    expect(await screen.findByText("Entry no longer retained by the hub.")).toBeInTheDocument();
  });

  it("clears a loaded HTTP 500 explanation when the entry expires", async () => {
    vi.stubGlobal("fetch", vi.fn()
      .mockResolvedValueOnce(Response.json({ id: entry.id, statusCode: 500, timestamp }))
      .mockResolvedValueOnce(new Response(null, { status: 404 })));
    render(<EntryDetail entry={{ ...entry, statusCode: 500, response: { summary: "500" } }} onClose={vi.fn()} />);
    await userEvent.click(screen.getByRole("button", { name: "Explain this error" }));
    expect(await screen.findByText(/Observed HTTP 500/)).toBeInTheDocument();
    expect(screen.getByText(/Cause unknown.*Capture coverage/)).toBeInTheDocument();
    act(() => invalidateDetail(entry.id));
    expect(screen.queryByText(/Observed HTTP 500/)).toBeNull();
    expect(await screen.findByText("Entry no longer retained by the hub.")).toBeInTheDocument();
  });

  it("discards in-flight evidence on a selection switch", async () => {
    let finish!: (response: Response) => void;
    const fetch = vi.fn().mockReturnValueOnce(new Promise<Response>((resolve) => { finish = resolve; }))
      .mockResolvedValueOnce(Response.json({ id: "new", statusCode: 502, timestamp, backendReset: timestamp }));
    vi.stubGlobal("fetch", fetch);
    const onClose = vi.fn();
    const { rerender } = render(<EntryDetail entry={entry} onClose={onClose} />);
    await userEvent.click(screen.getByRole("button", { name: "Explain this error" }));
    rerender(<EntryDetail entry={{ ...entry, id: "new" }} onClose={onClose} />);
    expect(fetch.mock.calls[0][1].signal.aborted).toBe(true);
    await userEvent.click(screen.getByRole("button", { name: "Explain this error" }));
    expect(await screen.findByText(/Backend TCP reset/)).toBeInTheDocument();
    expect(screen.getByText(/Cause unknown/)).toBeInTheDocument();
    await act(async () => finish(Response.json({ id: entry.id, statusCode: 503, timestamp })));
    expect(screen.queryByText(/Observed HTTP 503/)).toBeNull();
  });
});
