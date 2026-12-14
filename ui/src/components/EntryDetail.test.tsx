import { describe, expect, it, vi, beforeEach } from "vitest";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { EntryDetail } from "./EntryDetail";
import { PROTO_COLORS, UNKNOWN_PROTO_COLOR } from "../constants";
import type { Entry } from "../types";

const httpEntry: Entry = {
  id: "e1",
  protocol: "http",
  timestamp: "2026-01-01T00:00:00.000Z",
  elapsedMs: 42,
  node: "node-1",
  src: { ip: "10.0.0.1", port: 1234, name: "frontend", namespace: "shop" },
  dst: { ip: "10.0.0.2", port: 8080, name: "backend", namespace: "orders" },
  request: {
    summary: "POST /api/cart",
    method: "POST",
    path: "/api/cart",
    host: "backend",
    headers: { "content-type": "application/json" },
  },
  response: {
    summary: "200 OK",
    statusCode: 200,
    contentType: "application/json",
    body: '{"ok":true,"count":3}',
    headers: { "content-type": "application/json" },
    http: { version: "HTTP/1.1", ttfbMs: 12 },
  },
  status: "success",
  statusCode: 200,
};

beforeEach(() => {
  vi.clearAllMocks();
  localStorage.clear();
});

describe("EntryDetail", () => {
  it("filters both directions by IP and port independently of pod names", async () => {
    const onApply = vi.fn();
    render(<EntryDetail entry={httpEntry} onClose={vi.fn()} onApply={onApply} />);

    await userEvent.click(screen.getByRole("button", { name: "Follow IPs and ports" }));

    expect(onApply).toHaveBeenCalledWith(
      '(src.ip == "10.0.0.1" and src.port == 1234 and dst.ip == "10.0.0.2" and dst.port == 8080) or ' +
      '(src.ip == "10.0.0.2" and src.port == 8080 and dst.ip == "10.0.0.1" and dst.port == 1234)',
    );
  });

  it("renders the overview tab by default with protocol-specific fields", () => {
    render(<EntryDetail entry={httpEntry} onClose={vi.fn()} />);
    expect(screen.getByRole("tab", { name: "overview", selected: true })).toBeInTheDocument();
    expect(screen.getByText("POST")).toBeInTheDocument();
    expect(screen.getByText("/api/cart")).toBeInTheDocument();
  });

  it("pivots on gRPC status zero", async () => {
    const onApply = vi.fn();
    render(<EntryDetail entry={{ ...httpEntry, http2: {
      streamId: 3, outcome: "complete", grpc: { service: "demo.Users", method: "Get", status: 0 },
    } }} onClose={vi.fn()} onApply={onApply} />);
    await userEvent.click(screen.getByRole("button", { name: "Filter gRPC status 0" }));
    expect(onApply).toHaveBeenCalledWith("grpc.status == 0");
  });

  it("shows upload and download timing with a zero wait when they overlap", () => {
    render(<EntryDetail entry={{
      ...httpEntry,
      request: { ...httpEntry.request, http: { uploadMs: 125, timingSource: "capture" } },
      response: { ...httpEntry.response, http: { finalTtfbMs: 0, downloadMs: 30, uploadOverlapMs: 55, timingSource: "capture" } },
    }} onClose={vi.fn()} />);
    expect(screen.getByText("Upload: 125 ms")).toBeInTheDocument();
    expect(screen.getByText("Wait for final response: 0 ms")).toBeInTheDocument();
    expect(screen.getByText("Download: 30 ms")).toBeInTheDocument();
    expect(screen.getByText("Final response started 55 ms before upload ended.")).toBeInTheDocument();
  });

  it.each([[0, "0", "complete"], [undefined, "not known", "unknown"]] as const)(
    "shows terminal gRPC status %s without suggesting the request can be replayed", (status, label, outcome) => {
      render(<EntryDetail entry={{
        ...httpEntry,
        request: { method: "POST", path: "/demo.Users/Get", http: { version: "HTTP/2.0" } },
        response: { statusCode: 200, http: { version: "HTTP/2.0" } },
        http2: { streamId: 3, outcome, grpc: { service: "demo.Users", method: "Get", status } },
      }} onClose={vi.fn()} />);
      expect(screen.getByRole("row", { name: "HTTP/2 stream 3" })).toBeInTheDocument();
      expect(screen.getByRole("row", { name: `gRPC status ${label}` })).toBeInTheDocument();
      expect(screen.getByRole("row", { name: "gRPC service demo.Users" })).toBeInTheDocument();
      expect(screen.getByText(/^Metadata only/)).toBeInTheDocument();
      expect(screen.queryByRole("button", { name: /copy this request as a curl command/ })).not.toBeInTheDocument();
    },
  );

  it("distinguishes an interrupted response even with no captured preview", async () => {
    const user = userEvent.setup();
    render(<EntryDetail entry={{
      ...httpEntry, response: {
        ...httpEntry.response, body: undefined,
        http: { bodyState: "incomplete", observedBytes: 12, transferEncoding: ["chunked"] },
      },
    }} onClose={vi.fn()} />);
    expect(screen.getByText("incomplete")).toBeInTheDocument();
    await user.click(screen.getByRole("tab", { name: "response" }));
    expect(screen.getByRole("row", { name: "body bytes observed 12 B" })).toBeInTheDocument();
    await user.click(screen.getByRole("tab", { name: "body" }));
    expect(screen.getByText("No body preview available.")).toBeInTheDocument();
  });

  it("shows a broker confirm's direction and scope without inventing latency", () => {
    render(<EntryDetail entry={{
      ...httpEntry, protocol: "amqp", elapsedMs: 0,
      src: { ip: "10.0.0.2", port: 5672, name: "broker" }, dst: httpEntry.src,
      request: { method: "Ack", amqp: { channel: 7, deliveryTag: "0", multiple: true } },
      response: {},
    }} onClose={vi.fn()} />);
    expect(screen.getByText("broker → frontend")).toBeInTheDocument();
    expect(screen.getByRole("row", { name: "channel 7" })).toBeInTheDocument();
    expect(screen.getByRole("row", { name: "delivery tag 0" })).toBeInTheDocument();
    expect(screen.getByRole("row", { name: "scope all outstanding tags" })).toBeInTheDocument();
    expect(screen.queryByText("latency")).not.toBeInTheDocument();
  });

  it("identifies an AppSec verdict as detection only", () => {
    const entry: Entry = { ...httpEntry, appsec: { action: "captcha", httpStatus: 403, checkedAt: httpEntry.timestamp } };
    render(<EntryDetail entry={entry} onClose={vi.fn()} />);
    expect(screen.getByText("AppSec")).toBeInTheDocument();
    expect(screen.getByText("captcha (HTTP 403)")).toBeInTheDocument();
    expect(screen.getByText(/detection only/i)).toBeInTheDocument();
  });

  it("shows DNS transport and the truncation flag for an incomplete reply", () => {
    const entry: Entry = {
      ...httpEntry,
      protocol: "dns",
      status: "warning",
      statusCode: 0,
      request: { summary: "A? svc.local", question: "svc.local", dns: { transport: "udp" } },
      response: { summary: "NOERROR (truncated)", dns: { rcode: "NOERROR", transport: "udp", truncated: true, outcome: "other" } },
    };
    render(<EntryDetail entry={entry} onClose={vi.fn()} />);
    expect(screen.getByText("udp")).toBeInTheDocument();
    expect(screen.getByText("truncated (TC)").nextSibling).toHaveTextContent("yes");
    expect(screen.queryByText("no data")).not.toBeInTheDocument();
  });

  it("shows observed DNS TTLs and record data while preserving legacy and OPT semantics", async () => {
    const entry: Entry = { ...httpEntry, protocol: "dns", response: { dns: { answers: [
      { name: "zero", type: "A", data: "1.2.3.4", ttl: 0 },
      { name: "positive", type: "MX", data: "10 mail.example.test", ttl: 60 },
      { name: "legacy", type: "SRV", data: "0 0 0 ." },
      { name: "edns", type: "OPT", data: "", ttl: 32768 },
    ] } } };
    render(<EntryDetail entry={entry} onClose={vi.fn()} />);
    await userEvent.click(screen.getByRole("tab", { name: "response" }));
    expect(screen.getByText("zero → 1.2.3.4 (ttl 0)")).toBeInTheDocument();
    expect(screen.getByText("positive → 10 mail.example.test (ttl 60)")).toBeInTheDocument();
    expect(screen.getByText("legacy → 0 0 0 .")).toBeInTheDocument();
    expect(screen.getByText("edns")).toBeInTheDocument();
    expect(screen.queryByText(/ttl 32768/)).not.toBeInTheDocument();
  });

  it("shows TXT chunk boundaries without raw capture and keeps legacy data", async () => {
    const entry: Entry = { ...httpEntry, protocol: "dns", response: { dns: { answers: [
      { name: "split", type: "TXT", data: '"ab" "cd"' },
      { name: "single", type: "TXT", data: "ab cd" },
      { name: "empty", type: "TXT", data: '""' },
      { name: "legacy", type: "TXT", data: "legacy text" },
    ] } } };
    render(<EntryDetail entry={entry} onClose={vi.fn()} />);
    await userEvent.click(screen.getByRole("tab", { name: "response" }));
    expect(screen.getByText('split → "ab" "cd"')).toBeInTheDocument();
    expect(screen.getByText("single → ab cd")).toBeInTheDocument();
    expect(screen.getByText('empty → ""')).toBeInTheDocument();
    expect(screen.getByText("legacy → legacy text")).toBeInTheDocument();
  });

  it("distinguishes partial MySQL capture from a server error while showing observed results", async () => {
    const user = userEvent.setup();
    const entry: Entry = {
      ...httpEntry, protocol: "mysql", status: "warning", statusCode: 0,
      request: { query: "CALL report()", mysql: { command: "COM_QUERY" } },
      response: { mysql: {
        resultState: "partial", resultCount: 1, rowsReturned: 2,
        results: [{ kind: "rows", rowsReturned: 2, columnCount: 1, columns: [{ name: "id", type: "LONG" }] }],
      } },
    };
    const { rerender } = render(<EntryDetail entry={entry} onClose={vi.fn()} />);
    expect(screen.getByRole("row", { name: "result state partial capture" })).toBeInTheDocument();
    expect(screen.queryByRole("row", { name: /SQLSTATE/ })).not.toBeInTheDocument();
    await user.click(screen.getByRole("tab", { name: "response" }));
    expect(screen.getByText("2 rows returned · id (LONG)")).toBeInTheDocument();

    rerender(<EntryDetail entry={{
      ...entry, status: "error", response: { mysql: { resultState: "error", sqlstate: "70100", errorCode: 1317 } },
    }} onClose={vi.fn()} />);
    expect(screen.getByRole("row", { name: "SQLSTATE 70100" })).toBeInTheDocument();
    expect(screen.getByRole("row", { name: "error code 1317" })).toBeInTheDocument();
    expect(screen.queryByText("partial capture")).not.toBeInTheDocument();
  });

  it("calls onClose from the close button", async () => {
    const user = userEvent.setup();
    const onClose = vi.fn();
    render(<EntryDetail entry={httpEntry} onClose={onClose} />);
    await user.click(screen.getByRole("button", { name: /close/i }));
    expect(onClose).toHaveBeenCalled();
  });

  it("filters on the source/destination endpoint and follows the conversation, when onApply is provided", async () => {
    const user = userEvent.setup();
    const onApply = vi.fn();
    render(<EntryDetail entry={httpEntry} onClose={vi.fn()} onApply={onApply} />);

    await user.click(screen.getByRole("button", { name: /filter to source/i }));
    expect(onApply).toHaveBeenLastCalledWith('src.name == "frontend" and src.namespace == "shop"');

    await user.click(screen.getByRole("button", { name: /filter to destination/i }));
    expect(onApply).toHaveBeenLastCalledWith('dst.name == "backend" and dst.namespace == "orders"');

    await user.click(screen.getByRole("button", { name: /follow this pair/i }));
    expect(onApply).toHaveBeenLastCalledWith('src.name == "frontend" and src.namespace == "shop" and dst.name == "backend" and dst.namespace == "orders"');
  });

  it("hides flow filters without onApply", () => {
    render(<EntryDetail entry={httpEntry} onClose={vi.fn()} />);
    expect(screen.queryByRole("button", { name: /filter to source/i })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /filter to destination/i })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /follow this pair/i })).not.toBeInTheDocument();
  });

  it("switches tabs on click and via ArrowRight keyboard navigation", async () => {
    const user = userEvent.setup();
    render(<EntryDetail entry={httpEntry} onClose={vi.fn()} />);

    await user.click(screen.getByRole("tab", { name: "response" }));
    expect(screen.getByRole("tab", { name: "response" })).toHaveAttribute("aria-selected", "true");
    expect(screen.getByText("ttfb")).toBeInTheDocument();

    screen.getByRole("tab", { name: "response" }).focus();
    await user.keyboard("{ArrowRight}");
    const headersTab = screen.getByRole("tab", { name: "headers" });
    expect(headersTab).toHaveAttribute("aria-selected", "true");
    expect(headersTab).toHaveFocus();
  });

  it("resets to the overview tab when the entry changes", () => {
    const { rerender } = render(<EntryDetail entry={httpEntry} onClose={vi.fn()} />);
    rerender(<EntryDetail entry={{ ...httpEntry, id: "e2" }} onClose={vi.fn()} />);
    expect(screen.getByRole("tab", { name: "overview", selected: true })).toBeInTheDocument();
  });

  it("pretty-prints and highlights a JSON body", async () => {
    const user = userEvent.setup();
    render(<EntryDetail entry={httpEntry} onClose={vi.fn()} />);
    await user.click(screen.getByRole("tab", { name: "body" }));

    const body = document.querySelector("pre.body");
    expect(body).not.toBeNull();
    expect(body!.querySelector(".jk")).toBeTruthy(); // a highlighted key
    expect(body!.textContent).toContain('"ok"');
  });

  it("copies the displayed body via the copy button", async () => {
    const user = userEvent.setup();
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", { value: { writeText }, configurable: true });

    render(<EntryDetail entry={httpEntry} onClose={vi.fn()} />);
    await user.click(screen.getByRole("tab", { name: "body" }));
    await user.click(screen.getByRole("button", { name: /copy response body/i }));

    expect(writeText).toHaveBeenCalledTimes(1);
    expect(JSON.parse(writeText.mock.calls[0][0])).toEqual({ ok: true, count: 3 });
    // Screen readers get an explicit confirmation (UI-10): the button's own
    // aria-label is static and wouldn't otherwise announce the state change.
    expect(await screen.findByText(/copied to clipboard/i)).toBeInTheDocument();
  });

  it("copies the request as a curl command from the header button", async () => {
    const user = userEvent.setup();
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", { value: { writeText }, configurable: true });

    render(<EntryDetail entry={httpEntry} onClose={vi.fn()} />);
    await user.click(screen.getByRole("button", { name: /copy this request as a curl command/i }));

    expect(writeText).toHaveBeenCalledTimes(1);
    expect(writeText.mock.calls[0][0]).toBe("curl -X 'POST' 'http://backend/api/cart' -H 'content-type: application/json'");
    expect(await screen.findByText(/copied to clipboard/i)).toBeInTheDocument();
  });

  it("does not show a curl button for a non-HTTP entry", () => {
    const dnsEntry: Entry = { ...httpEntry, protocol: "dns" };
    render(<EntryDetail entry={dnsEntry} onClose={vi.fn()} />);
    expect(screen.queryByRole("button", { name: /copy this request as a curl command/i })).not.toBeInTheDocument();
  });

  it("does not render a body tab for an entry with no body", () => {
    const noBody: Entry = { ...httpEntry, request: { ...httpEntry.request, }, response: { ...httpEntry.response, body: undefined } };
    render(<EntryDetail entry={noBody} onClose={vi.fn()} />);
    expect(screen.queryByRole("tab", { name: "body" })).not.toBeInTheDocument();
  });

  // UI-11: resizable panel.
  it("restores the persisted width and resets it (with localStorage) on handle double-click", async () => {
    localStorage.setItem("k8shark.detailWidth", "600");
    const { container, unmount } = render(<EntryDetail entry={httpEntry} onClose={vi.fn()} />);
    const panel = container.querySelector(".detail") as HTMLElement;
    expect(panel.style.width).toBe("600px");

    const handle = container.querySelector(".detail-resize") as HTMLElement;
    await userEvent.dblClick(handle);
    expect(panel.style.width).toBe("440px");
    expect(localStorage.getItem("k8shark.detailWidth")).toBe("440");
    unmount();
  });

  it("clamps a persisted width below the minimum back up to 320", () => {
    localStorage.setItem("k8shark.detailWidth", "50");
    const { container } = render(<EntryDetail entry={httpEntry} onClose={vi.fn()} />);
    const panel = container.querySelector(".detail") as HTMLElement;
    expect(panel.style.width).toBe("320px");
  });

  // The head is the entry's compact identity: status and latency used to be
  // two .detail-meta rows and now live as chips beside the proto badge.
  it("shows status and latency as head chips, not duplicate meta rows", () => {
    const { container } = render(<EntryDetail entry={httpEntry} onClose={vi.fn()} />);
    const head = container.querySelector(".detail-head") as HTMLElement;
    const meta = container.querySelector(".detail-meta") as HTMLElement;
    expect(within(head).getByText("200")).toBeInTheDocument();
    expect(within(head).getByText("42 ms")).toBeInTheDocument();
    expect(within(meta).queryByText("200")).not.toBeInTheDocument();
    expect(within(meta).queryByText("42 ms")).not.toBeInTheDocument();
  });

  it("groups the head actions (curl, Copy finding, close) together", () => {
    const { container } = render(<EntryDetail entry={httpEntry} onClose={vi.fn()} />);
    const actions = container.querySelector(".detail-actions") as HTMLElement;
    expect(within(actions).getByRole("button", { name: /copy this request as a curl command/i })).toBeInTheDocument();
    expect(within(actions).getByRole("button", { name: "Copy finding" })).toBeInTheDocument();
    expect(within(actions).getByRole("button", { name: "close" })).toBeInTheDocument();
  });

  it("paints the head proto badge from the protocol palette with a neutral fallback", () => {
    const { container, rerender } = render(<EntryDetail entry={httpEntry} onClose={vi.fn()} />);
    const badge = container.querySelector(".proto-badge.big") as HTMLElement;
    // The palette moved to CSS variables (theme tokens), so the contract is
    // "the inline style references the protocol's var()"; jsdom's cssstyle
    // can't round-trip var() through toHaveStyle, so compare the style
    // attribute (same pattern as the table badge test).
    expect(badge.getAttribute("style")).toContain(`background: ${PROTO_COLORS.http}`);
    // A protocol a newer worker might emit but this front doesn't know a
    // colour for — the only way to reach the fallback style.
    rerender(<EntryDetail entry={{ ...httpEntry, protocol: "quic" as Entry["protocol"] }} onClose={vi.fn()} />);
    expect(badge.getAttribute("style")).toContain(`background: ${UNKNOWN_PROTO_COLOR}`);
  });
});

it("previews a finding and copies only the displayed shareable fields", async () => {
  const user = userEvent.setup();
  const writeText = vi.spyOn(navigator.clipboard, "writeText").mockResolvedValue();
  const shareEntry: Entry = {
    ...httpEntry,
    request: {
      ...httpEntry.request,
      summary: "POST /api/cart?token=query-secret",
      path: "https://user:authority-secret@backend/api/cart?token=query-secret#fragment-secret",
      headers: { authorization: "header-secret" },
      body: "request-secret",
      http: { query: { token: "query-map-secret" } },
    },
    response: { ...httpEntry.response, body: "response-secret" },
    pairing: "unpaired-request",
    appsec: { action: "ban", checkedAt: httpEntry.timestamp },
    policy: { verdict: "DROPPED", direction: "egress", dropReason: "POLICY_DENIED" },
  };
  history.replaceState(null, "", "/?filter=scope-secret");
  try {
    render(<EntryDetail entry={shareEntry} onClose={vi.fn()} />);
    await user.click(screen.getByRole("button", { name: "Copy finding" }));
    const preview = within(screen.getByRole("dialog", { name: "Finding preview" }));
    expect(writeText).not.toHaveBeenCalled();
    const text = preview.getByText(/shop\/frontend → orders\/backend/).textContent!;
    for (const value of [
      shareEntry.timestamp, "http", "POST /api/cart", "Status success 200", "Latency unavailable",
      "Pairing unpaired-request", "AppSec ban", "Cilium DROPPED egress POLICY_DENIED",
      `${location.origin}/?entry=e1`,
    ]) expect(text).toContain(value);
    expect(text).not.toContain("secret");

    await user.click(preview.getByRole("button", { name: "Copy to clipboard" }));
    expect(writeText).toHaveBeenCalledExactlyOnceWith(text);
  } finally {
    writeText.mockRestore();
    history.replaceState(null, "", "/");
  }
});
