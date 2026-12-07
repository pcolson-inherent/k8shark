import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { NamespacesView } from "./NamespacesView";

const range = { since: "2026-12-05T00:00:00Z", until: "2026-12-05T00:15:00Z" };
const direct = {
  src: "shop", dst: "data", via: "direct", expected: false,
  count: 8, signals: ["namespaces"], lastSeen: range.since,
  ciliumVerdicts: { forwarded: 4, dropped: 3, audit: 1 },
};
const ingress = {
  src: "app", dst: "data", via: "ingress", expected: true,
  count: 2, signals: ["http-host", "ingress-ip"], lastSeen: range.since,
  ciliumVerdicts: { forwarded: 0, dropped: 0, audit: 0 },
};
const data = {
  edges: [direct, ingress], namespaces: ["app", "data", "shop"],
  inventory: { ready: true, hosts: 3, errors: ["Traefik legacy CRD absent"] },
  coverage: {
    enabled: true, captureActive: false, capturedEntries: 2, hubbleEntries: 8, hubbleAlwaysOn: true,
    hubble: { enabled: true, connected: true }, ambiguousIngressEntries: 1, totalEdges: 2,
    retainedSince: range.since, retainedUntil: range.until, unexpectedForwarded: 4, unexpectedAudit: 1, ingressObservations: 2,
  },
};

describe("NamespacesView", () => {
  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  it("shows readiness, sorts edges, and pivots from the matrix with the current filter and time window", async () => {
    const fetcher = vi.fn<(input: string) => Promise<Response>>(async () => Response.json(data));
    vi.stubGlobal("fetch", fetcher);
    const onApply = vi.fn();
    render(<NamespacesView filter="status == success or status == warning" range={range} onApply={onApply} />);

    const user = userEvent.setup();
    await screen.findByText(/unexpected direct observations forwarded/);
    expect(screen.getByText(/No active capture reported/)).toBeTruthy();
    expect(screen.getByText("Traefik legacy CRD absent")).toBeTruthy();
    const q = new URL(String(fetcher.mock.calls[0][0]), "http://localhost").searchParams;
    expect(q.get("filter")).toBe("status == success or status == warning");
    expect(q.get("since")).toBe(range.since);
    expect(q.get("until")).toBe(range.until);
    const table = screen.getByRole("table", { name: /Namespace edges/ });
    expect(within(table).getAllByRole("row")[1].textContent).toContain("shop");
    await user.click(within(table).getByRole("button", { name: "Source" }));
    expect(within(table).getAllByRole("row")[1].textContent).toContain("app");
    await user.click(screen.getByRole("button", { name: "app to data, Via ingress, 2, expected" }));
    expect(onApply).toHaveBeenCalledWith(
      'crossing.src == "app" and crossing.dst == "data" and crossing.via == ingress and crossing.expected == true',
      range,
    );
  });

  it("requests all retained traffic in Live and updates the matrix when toggling unexpected-only", async () => {
    const fetcher = vi.fn(async (input: string) => {
      const q = new URL(input, "http://localhost").searchParams;
      return Response.json(q.get("unexpectedOnly") === "true"
        ? { ...data, edges: [direct], namespaces: ["data", "shop"], coverage: { ...data.coverage, totalEdges: 1 } }
        : data);
    });
    vi.stubGlobal("fetch", fetcher);
    render(<NamespacesView filter="" range={null} onApply={vi.fn()} />);
    const user = userEvent.setup();
    await screen.findByRole("button", { name: "Show Via ingress entries from app to data" });
    await user.click(screen.getByRole("checkbox", { name: "Unexpected only" }));
    await waitFor(() => expect(screen.queryByRole("button", { name: "Show Via ingress entries from app to data" })).toBeNull());
    const calls = fetcher.mock.calls;
    const q = new URL(calls[calls.length - 1][0], "http://localhost").searchParams;
    expect(q.get("unexpectedOnly")).toBe("true");
    expect(q.has("since")).toBe(false);
    expect(q.has("until")).toBe(false);
  });

  it("keeps a failed refresh visible only in its original scope", async () => {
    vi.useFakeTimers();
    const fetcher = vi.fn()
      .mockResolvedValueOnce(Response.json(data))
      .mockResolvedValueOnce(new Response("namespace request unavailable", { status: 503 }))
      .mockImplementation(() => new Promise(() => {}));
    vi.stubGlobal("fetch", fetcher);
    const onApply = vi.fn();
    const { rerender } = render(<NamespacesView filter="" range={range} onApply={onApply} />);
    await act(async () => {});
    expect(screen.getByRole("table", { name: /Namespace edges/ })).toBeVisible();

    await act(async () => vi.advanceTimersByTimeAsync(5000));
    expect(screen.getByRole("alert")).toHaveTextContent("Stale results · refresh failed.");
    expect(screen.getByRole("table", { name: /Namespace edges/ })).toBeVisible();

    rerender(<NamespacesView filter="protocol == http" range={range} onApply={onApply} />);
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(screen.queryByRole("table", { name: /Namespace edges/ })).not.toBeInTheDocument();
    expect(screen.getByRole("status")).toHaveTextContent("Loading namespace flows…");
  });

  it("reports a request failure and retries the same scope", async () => {
    const fetcher = vi.fn()
      .mockResolvedValueOnce(new Response("namespace request unavailable", { status: 503 }));
    vi.stubGlobal("fetch", fetcher);
    render(<NamespacesView filter="protocol == http" range={range} onApply={vi.fn()} />);
    expect(await screen.findByRole("alert")).toHaveTextContent("namespace request unavailable");
    let answer!: (response: Response) => void;
    fetcher.mockImplementationOnce(() => new Promise<Response>((resolve) => { answer = resolve; }));
    await userEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(screen.getByRole("status")).toHaveTextContent("Loading namespace flows…");
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    answer(Response.json(data));
    expect(await screen.findByRole("table", { name: /Namespace edges/ })).toBeVisible();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(fetcher.mock.calls[0][0]).toBe(fetcher.mock.calls[1][0]);
  });
});
