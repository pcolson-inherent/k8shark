// Component tests for the DNS troubleshooting view. Fixtures mirror the wire
// shapes the worker emits for DNS entries (paired query+reply, query-only with
// pairing "unpaired-request", response-only with "unpaired-response").
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { App } from "../App";
import type { DNSDetail, Entry } from "../types";
import { DnsView } from "./DnsView";

const range = { since: "2026-01-01T10:00:00.000Z", until: "2026-01-01T10:05:00.000Z" };

let seq = 100;
const nextSeq = () => seq++;

const DNS_SERVER = { ip: "10.96.0.10", port: 53, name: "kube-dns" };

function client(pod: string) {
  return { ip: "10.42.0.9", port: 41234, name: pod, namespace: "shop" };
}

type Outcome = NonNullable<DNSDetail["outcome"]>;

function statusFor(outcome: Outcome): Entry["status"] {
  if (outcome === "answer") return "success";
  if (outcome === "nodata" || outcome === "other") return "warning";
  return "error";
}

/** A paired DNS query whose reply was observed (the normal case). */
function paired(opts: {
  pod: string;
  qname: string;
  qtype?: string;
  transport: "udp" | "tcp";
  outcome: Outcome;
  rcode: string;
  truncated?: boolean;
  at: number;
  elapsedMs?: number;
}): Entry {
  const qtype = opts.qtype ?? "A";
  const respDns: DNSDetail = {
    id: 1234,
    questions: [{ name: opts.qname, type: qtype, class: "IN" }],
    transport: opts.transport,
    truncated: opts.truncated ?? false,
    outcome: opts.outcome,
    rcode: opts.rcode,
    authoritative: false,
    recursionAvailable: true,
  };
  return {
    id: `dns-paired-${nextSeq()}`,
    seq: nextSeq(),
    protocol: "dns",
    timestamp: new Date(opts.at).toISOString(),
    elapsedMs: opts.elapsedMs ?? 3,
    node: "node-1",
    src: client(opts.pod),
    dst: DNS_SERVER,
    request: {
      summary: "DNS query",
      question: opts.qname,
      dns: {
        id: 1234,
        questions: [{ name: opts.qname, type: qtype, class: "IN" }],
        transport: opts.transport,
        truncated: false,
        authoritative: false,
        recursionAvailable: true,
      },
    },
    response: {
      summary: opts.truncated ? `${opts.rcode} (truncated)` : opts.rcode,
      answer: opts.outcome === "answer" ? "10.0.0.5" : "",
      dns: respDns,
    },
    status: statusFor(opts.outcome),
    statusCode: 0,
  };
}

/** A query-only entry: the worker saw the query but never paired a reply. */
function queryOnly(opts: {
  pod: string;
  qname: string;
  qtype?: string;
  transport: "udp" | "tcp";
  outcome?: "no-reply";
  pairingReason: string;
  at: number;
}): Entry {
  const qtype = opts.qtype ?? "A";
  const reqDns: DNSDetail = {
    id: 4321,
    questions: [{ name: opts.qname, type: qtype, class: "IN" }],
    transport: opts.transport,
    truncated: false,
    authoritative: false,
    recursionAvailable: true,
    ...(opts.outcome ? { outcome: opts.outcome } : {}),
  };
  return {
    id: `dns-query-${nextSeq()}`,
    seq: nextSeq(),
    protocol: "dns",
    timestamp: new Date(opts.at).toISOString(),
    elapsedMs: 0,
    node: "node-1",
    src: client(opts.pod),
    dst: DNS_SERVER,
    request: { summary: "DNS query", question: opts.qname, dns: reqDns },
    response: {},
    status: "warning",
    statusCode: 0,
    pairing: "unpaired-request",
    pairingReason: opts.pairingReason,
  };
}

afterEach(() => {
  history.replaceState(null, "", "/");
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

it("queries /api/entries scoped by the active filter and range, and renders the observations", async () => {
  const entries: Entry[] = [
    paired({ pod: "api", qname: "svc.shop.svc.cluster.local", transport: "udp", outcome: "nxdomain", rcode: "3", at: 1_000 }),
    paired({ pod: "api", qname: "svc", transport: "udp", outcome: "answer", rcode: "0", at: 1_400, elapsedMs: 7, truncated: true }),
  ];
  vi.stubGlobal("fetch", vi.fn(() => Promise.resolve(Response.json(entries))));
  render(<DnsView filter="namespace == shop" range={range} onOpenEntry={vi.fn()} />);

  await screen.findByText("svc.shop.svc.cluster.local", { selector: "td.top-key" });
  const url = new URL(vi.mocked(fetch).mock.calls[0][0] as string, location.origin);
  expect(url.pathname).toBe("/api/entries");
  expect(url.searchParams.get("filter")).toBe('(namespace == shop) and (protocol == dns)');
  expect(url.searchParams.get("since")).toBe(range.since);
  expect(url.searchParams.get("until")).toBe(range.until);
  expect(url.searchParams.get("limit")).toBe("500");

  // Per-observation detail: qname, qtype, transport, result, rcode, truncation, latency.
  const rows = screen.getAllByRole("row");
  expect(rows).toHaveLength(3); // header + two observations
  const answerRow = within(rows[2]);
  expect(answerRow.getByText("svc", { selector: "td.top-key" })).toBeVisible();
  expect(answerRow.getByText("7 ms")).toBeVisible();
  expect(answerRow.getAllByText("yes")).toHaveLength(1); // truncated column
  expect(screen.getAllByText("shop/api").length).toBeGreaterThanOrEqual(2);
  expect(screen.getByText("2 DNS entries · 1 inferred sequence")).toBeVisible();
});

it("shows an inferred search-suffix chain and never joins a different pod's queries into it", async () => {
  const entries: Entry[] = [
    paired({ pod: "api", qname: "svc.shop.svc.cluster.local", transport: "udp", outcome: "nxdomain", rcode: "3", at: 1_000 }),
    paired({ pod: "web", qname: "svc", transport: "udp", outcome: "answer", rcode: "0", at: 1_200 }),
    queryOnly({ pod: "api", qname: "svc", transport: "udp", outcome: "no-reply", pairingReason: "transaction ID reused; no reply observed", at: 1_400 }),
  ];
  vi.stubGlobal("fetch", vi.fn(() => Promise.resolve(Response.json(entries))));
  render(<DnsView filter="" range={null} onOpenEntry={vi.fn()} />);

  const badge = await screen.findByText("Search-suffix retries (inferred)");
  expect(badge).toBeVisible();
  const sequence = badge.closest(".dns-sequence")!;
  expect(sequence).toHaveTextContent('no reply observed for "svc"');
  expect(sequence).toHaveTextContent("(inferred)");
  // The other pod's observed answer must not be merged into this chain.
  expect(sequence).not.toHaveTextContent("answer observed");
  // The intro copy explains the vocabulary; the results themselves never
  // claim a timeout.
  expect(screen.getByRole("table").textContent?.toLowerCase()).not.toContain("timeout");
});

it("labels a UDP→TCP fallback and the truncated reply when both were observed", async () => {
  const entries: Entry[] = [
    paired({ pod: "api", qname: "big.example.com", transport: "udp", outcome: "other", rcode: "0", truncated: true, at: 1_000 }),
    paired({ pod: "api", qname: "big.example.com", transport: "tcp", outcome: "answer", rcode: "0", at: 1_300 }),
  ];
  vi.stubGlobal("fetch", vi.fn(() => Promise.resolve(Response.json(entries))));
  render(<DnsView filter="" range={null} onOpenEntry={vi.fn()} />);

  const badge = await screen.findByText("UDP→TCP fallback (inferred)");
  expect(badge.closest(".dns-sequence")).toHaveTextContent("truncated UDP reply for \"big.example.com\"");
  // The observation table still reports the truncated UDP attempt itself.
  expect(screen.getAllByText("big.example.com", { selector: "td.top-key" })).toHaveLength(2);
  expect(screen.getByText("yes")).toBeVisible();
});

it("keeps an untracked reply distinct from an observed no-reply outcome", async () => {
  const entries: Entry[] = [
    queryOnly({ pod: "api", qname: "a.example", transport: "udp", pairingReason: "pending memory budget exhausted", at: 1_000 }),
    queryOnly({ pod: "api", qname: "b.example", transport: "udp", outcome: "no-reply", pairingReason: "pending query evicted; no reply observed", at: 1_100 }),
  ];
  vi.stubGlobal("fetch", vi.fn(() => Promise.resolve(Response.json(entries))));
  render(<DnsView filter="" range={null} onOpenEntry={vi.fn()} />);

  await screen.findByText("a.example");
  expect(screen.getByText("reply not tracked")).toBeVisible();
  expect(screen.getByText("no reply observed")).toBeVisible();
  expect(screen.getByText("pending memory budget exhausted")).toBeVisible();
  // Latency is only meaningful for paired observations.
  expect(screen.queryByText("0 ms")).not.toBeInTheDocument();
  expect(screen.getByRole("table").textContent?.toLowerCase()).not.toContain("timeout");
});

it("scopes the count, sequences and table to the selected pod", async () => {
  const entries: Entry[] = [
    paired({ pod: "api", qname: "svc.shop.svc.cluster.local", transport: "udp", outcome: "nxdomain", rcode: "3", at: 1_000 }),
    paired({ pod: "api", qname: "svc", transport: "udp", outcome: "answer", rcode: "0", at: 1_400 }),
    paired({ pod: "web", qname: "api.shop.svc.cluster.local", transport: "udp", outcome: "nxdomain", rcode: "3", at: 1_100 }),
    paired({ pod: "web", qname: "api", transport: "udp", outcome: "answer", rcode: "0", at: 1_500 }),
  ];
  vi.stubGlobal("fetch", vi.fn(() => Promise.resolve(Response.json(entries))));
  render(<DnsView filter="" range={null} onOpenEntry={vi.fn()} />);

  expect(await screen.findAllByText("Search-suffix retries (inferred)")).toHaveLength(2);
  expect(screen.getByText("4 DNS entries · 2 inferred sequences")).toBeVisible();

  const selector = screen.getByLabelText("Source pod");
  expect(within(selector as HTMLElement).getAllByRole("option").map((o) => o.textContent)).toEqual([
    "All pods", "shop/api", "shop/web",
  ]);
  fireEvent.change(selector, { target: { value: "shop/web" } });

  expect(screen.getByText("2 of 4 DNS entries from shop/web · 1 inferred sequence")).toBeVisible();
  // Only the selected pod's chain and rows stay, so every Open targets it.
  const sequence = screen.getByText("Search-suffix retries (inferred)").closest(".dns-sequence")!;
  expect(sequence).toHaveTextContent('answer observed for "api"');
  const table = screen.getByRole("table");
  expect(within(table).getAllByRole("row")).toHaveLength(3); // header + 2 web rows
  expect(table.textContent).not.toContain("shop/api");
  expect(table.textContent).not.toContain("svc.shop.svc.cluster.local");
  expect(within(table).getAllByRole("button", { name: "Open" })).toHaveLength(2);
});

it("keeps the selected pod when a fresh sample no longer contains it", async () => {
  const api = paired({ pod: "api", qname: "api.example", transport: "udp", outcome: "answer", rcode: "0", at: 1_000 });
  const web = paired({ pod: "web", qname: "web.example", transport: "udp", outcome: "answer", rcode: "0", at: 1_200 });
  vi.useFakeTimers();
  vi.stubGlobal("fetch", vi.fn()
    .mockResolvedValueOnce(Response.json([api, web]))
    .mockResolvedValueOnce(Response.json([web])));
  await act(async () => { render(<DnsView filter="" range={null} onOpenEntry={vi.fn()} />); });
  const selector = screen.getByLabelText("Source pod");
  fireEvent.change(selector, { target: { value: "shop/api" } });
  expect(screen.getByText("api.example")).toBeVisible();

  await act(async () => vi.advanceTimersByTimeAsync(5000));
  expect(selector).toHaveValue("shop/api");
  expect(screen.getByText("0 of 1 DNS entries from shop/api · 0 inferred sequences")).toBeVisible();
  expect(screen.getByText("No DNS entries from shop/api in this sample.")).toBeVisible();
  expect(screen.queryByRole("button", { name: "Open" })).not.toBeInTheDocument();

  fireEvent.change(selector, { target: { value: "" } });
  expect(screen.getByText("web.example")).toBeVisible();
});

it("retries an initial failure and keeps results visible after a failed poll", async () => {
  const entries: Entry[] = [
    paired({ pod: "api", qname: "ok.example", transport: "udp", outcome: "answer", rcode: "0", at: 1_000 }),
    paired({ pod: "api", qname: "also-ok.example", transport: "udp", outcome: "answer", rcode: "0", at: 1_100 }),
  ];
  vi.useFakeTimers();
  vi.stubGlobal("fetch", vi.fn()
    .mockResolvedValueOnce(new Response(null, { status: 503 }))
    .mockResolvedValueOnce(Response.json(entries))
    .mockResolvedValueOnce(new Response(null, { status: 503 }))
    .mockResolvedValueOnce(Response.json([])));
  await act(async () => { render(<DnsView filter="" range={null} onOpenEntry={vi.fn()} />); });
  expect(screen.getByRole("alert")).toHaveTextContent("Request failed");
  await act(async () => { fireEvent.click(screen.getByRole("button", { name: "Retry" })); });

  expect(screen.getByText("2 DNS entries · 0 inferred sequences")).toBeVisible();
  await act(async () => vi.advanceTimersByTimeAsync(5000));
  expect(screen.getByRole("alert")).toHaveTextContent("Stale results");
  expect(screen.getByText("ok.example")).toBeVisible();
  await act(async () => { fireEvent.click(screen.getByRole("button", { name: "Retry" })); });
  expect(screen.getByText("No DNS traffic matches this scope.")).toBeVisible();
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
});

it("reports a full page as capped coverage", async () => {
  const entries = Array.from({ length: 500 }, (_, i) =>
    paired({ pod: "api", qname: `q${i}.example`, transport: "udp", outcome: "answer", rcode: "0", at: i * 10 }));
  vi.stubGlobal("fetch", vi.fn(() => Promise.resolve(Response.json(entries))));
  render(<DnsView filter="" range={null} onOpenEntry={vi.fn()} />);

  await screen.findByText("q0.example");
  expect(screen.getByText(/capped at the most recent 500 DNS entries/)).toBeVisible();
});

it("opens an observation in List through the entry-id clause", async () => {
  const onOpenEntry = vi.fn();
  const entry = paired({ pod: "api", qname: "svc", transport: "udp", outcome: "answer", rcode: "0", at: 1_000 });
  vi.stubGlobal("fetch", vi.fn(() => Promise.resolve(Response.json([entry]))));
  render(<DnsView filter="" range={null} onOpenEntry={onOpenEntry} />);

  fireEvent.click(await screen.findByRole("button", { name: "Open" }));
  expect(onOpenEntry).toHaveBeenCalledWith(`entry.id == ${JSON.stringify(entry.id)}`, entry.id);
});

it("switches to the DNS view from the filter bar and keeps the incident scope", async () => {
  const dnsEntry = paired({ pod: "api", qname: "svc", transport: "udp", outcome: "answer", rcode: "0", at: 1_735_728_060_000 });
  class Socket { close() {} }
  vi.stubGlobal("WebSocket", Socket);
  vi.stubGlobal("fetch", vi.fn((url: string) => {
    if (url.startsWith("/api/entries?")) return Promise.resolve(Response.json([dnsEntry]));
    if (url === "/api/stats/history") return Promise.resolve(Response.json([]));
    return Promise.resolve(new Response(null, { status: 404 }));
  }));
  history.replaceState(null, "", `?${new URLSearchParams({ ...range })}`);
  render(<App />);

  fireEvent.click(await screen.findByRole("button", { name: "DNS" }));
  await screen.findByRole("region", { name: "DNS troubleshooting" });
  expect(new URLSearchParams(location.search).get("view")).toBe("dns");
  expect(screen.getByText("svc", { selector: "td.top-key" })).toBeVisible();
  await waitFor(() => {
    const calls = vi.mocked(fetch).mock.calls.map(([url]) => new URL(String(url), location.origin));
    expect(calls.some((url) => url.pathname === "/api/entries" &&
      url.searchParams.get("filter") === "protocol == dns" &&
      url.searchParams.get("since") === range.since)).toBe(true);
  });
});
