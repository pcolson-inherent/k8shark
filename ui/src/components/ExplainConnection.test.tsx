import { fireEvent, render, screen } from "@testing-library/react";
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
