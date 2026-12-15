import { act, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { ExplainConnection } from "./ExplainConnection";

afterEach(() => vi.unstubAllGlobals());

it("uses the selected range and renders current state apart from historical observations", async () => {
  const range = { since: "2026-03-01T10:00:00Z", until: "2026-03-01T10:15:00Z" };
  const fetcher = vi.fn().mockResolvedValue({
    ok: true,
    json: async () => ({
      window: range, cause: "Unknown", observed: [], retainedSpan: "none", truncated: false,
      current: { checkedAt: range.until, detail: "No ready backend. Historical readiness is unknown." },
      missing: ["Worker evidence may be missing on node-a."],
    }),
  });
  vi.stubGlobal("fetch", fetcher);
  render(<ExplainConnection range={range} />);
  fireEvent.click(screen.getByText("Explain a connection"));
  fireEvent.change(screen.getByLabelText("Source pod"), { target: { value: "shop/frontend" } });
  fireEvent.change(screen.getByLabelText("Destination"), { target: { value: "service:shop/catalog" } });
  fireEvent.click(screen.getByRole("button", { name: "Explain" }));
  expect(await screen.findByText("Cause · Unknown")).toBeInTheDocument();
  expect(screen.getByText("No matching retained evidence.")).toBeInTheDocument();
  expect(screen.getByText(/No ready backend/)).toBeInTheDocument();
  expect(screen.getByText(/missing on node-a/)).toBeInTheDocument();
  expect(fetcher).toHaveBeenCalledWith(
    `/api/explain-connection?${new URLSearchParams({ source: "shop/frontend", destination: "service:shop/catalog", ...range })}`,
  );
});

it("discards a pending explanation when the destination is edited mid-flight", async () => {
  const range = { since: "2026-03-01T10:00:00Z", until: "2026-03-01T10:15:00Z" };
  let finish!: (response: Response) => void;
  const fetcher = vi.fn()
    .mockReturnValueOnce(new Promise<Response>((resolve) => { finish = resolve; }))
    .mockResolvedValueOnce(Response.json({
      window: range, cause: "Backend reset", observed: [], retainedSpan: "none", truncated: false, missing: [],
    }));
  vi.stubGlobal("fetch", fetcher);
  render(<ExplainConnection range={range} />);
  fireEvent.click(screen.getByText("Explain a connection"));
  fireEvent.change(screen.getByLabelText("Source pod"), { target: { value: "shop/frontend" } });
  fireEvent.change(screen.getByLabelText("Destination"), { target: { value: "service:shop/catalog" } });
  fireEvent.click(screen.getByRole("button", { name: "Explain" }));
  expect(screen.getByRole("button", { name: "Checking…" })).toBeDisabled();

  // Edit the destination while the catalog lookup is still in flight.
  fireEvent.change(screen.getByLabelText("Destination"), { target: { value: "service:shop/cart" } });
  expect(screen.getByRole("button", { name: "Explain" })).toBeEnabled();

  // The stale catalog response must not surface under the new destination.
  await act(async () => finish(Response.json({
    window: range, cause: "Policy denied for catalog", observed: [], retainedSpan: "none", truncated: false, missing: [],
  })));
  expect(screen.queryByText(/Policy denied/)).toBeNull();
  expect(screen.queryByRole("alert")).toBeNull();

  // A fresh lookup for the edited destination works and shows its own result.
  fireEvent.click(screen.getByRole("button", { name: "Explain" }));
  expect(await screen.findByText("Cause · Backend reset")).toBeInTheDocument();
  expect(fetcher).toHaveBeenLastCalledWith(
    `/api/explain-connection?${new URLSearchParams({ source: "shop/frontend", destination: "service:shop/cart", ...range })}`,
  );
});

it("clears a completed explanation when the inputs are edited afterwards", async () => {
  const range = { since: "2026-03-01T10:00:00Z", until: "2026-03-01T10:15:00Z" };
  vi.stubGlobal("fetch", vi.fn().mockResolvedValue(Response.json({
    window: range, cause: "Unknown", observed: [], retainedSpan: "none", truncated: false, missing: [],
  })));
  render(<ExplainConnection range={range} />);
  fireEvent.click(screen.getByText("Explain a connection"));
  fireEvent.change(screen.getByLabelText("Source pod"), { target: { value: "shop/frontend" } });
  fireEvent.change(screen.getByLabelText("Destination"), { target: { value: "service:shop/catalog" } });
  fireEvent.click(screen.getByRole("button", { name: "Explain" }));
  expect(await screen.findByText("Cause · Unknown")).toBeInTheDocument();

  fireEvent.change(screen.getByLabelText("Destination"), { target: { value: "service:shop/cart" } });
  expect(screen.queryByText("Cause · Unknown")).toBeNull();
});

it("clears a failed explanation when the inputs are edited afterwards", async () => {
  vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response("destination is required", { status: 400 })));
  render(<ExplainConnection range={null} />);
  fireEvent.click(screen.getByText("Explain a connection"));
  fireEvent.change(screen.getByLabelText("Source pod"), { target: { value: "shop/frontend" } });
  fireEvent.change(screen.getByLabelText("Destination"), { target: { value: "service:shop/catalog" } });
  fireEvent.click(screen.getByRole("button", { name: "Explain" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("destination is required");

  fireEvent.change(screen.getByLabelText("Source pod"), { target: { value: "shop/backend" } });
  expect(screen.queryByRole("alert")).toBeNull();
});
