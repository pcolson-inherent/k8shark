// Synthetic-fixture tests for the DNS grouping helper. Fixtures mirror the
// wire shapes the worker emits (see internal/worker/pipeline.go): paired
// query+reply entries, query-only entries (pairing "unpaired-request", the
// "no-reply" verdict carried on request.dns.outcome), and response-only
// entries (pairing "unpaired-response").
import { describe, expect, it } from "vitest";
import type { DNSDetail, Entry } from "./types";
import {
  DNS_SEQ_GAP_MS,
  DNS_SEQ_MAX,
  groupDns,
  replyLabel,
} from "./dnsGrouping";

const POD_A = "api-7d9f-abc12";
const POD_B = "web-5c6d-def34";

type DnsOutcome = NonNullable<DNSDetail["outcome"]>;

let seq = 10;
const nextSeq = () => seq++;

const CLIENT_IP = "10.42.0.9";
const DNS_IP = "10.96.0.10";

function dnsServer() {
  return { ip: DNS_IP, port: 53, name: "kube-dns" };
}

function client(pod: string) {
  return { ip: CLIENT_IP, port: 41234, name: pod };
}

function statusFor(outcome: DnsOutcome): Entry["status"] {
  if (outcome === "answer") return "success";
  if (outcome === "nodata" || outcome === "other") return "warning";
  return "error";
}

/** A paired DNS query whose reply was observed (the normal case). */
function paired(opts: {
  pod: string;
  qname: string;
  qtype: string;
  qclass?: string | null;
  transport: "udp" | "tcp";
  outcome: DnsOutcome;
  rcode: string;
  truncated?: boolean; // TC bit on the observed reply
  at: number;
  elapsedMs?: number;
}): Entry {
  const question = {
    name: opts.qname,
    type: opts.qtype,
    ...(opts.qclass === null ? {} : { class: opts.qclass ?? "IN" }),
  };
  const respDns: DNSDetail = {
    id: 1234,
    questions: [question],
    transport: opts.transport,
    truncated: opts.truncated ?? false,
    outcome: opts.outcome,
    rcode: opts.rcode,
    authoritative: false,
    recursionAvailable: true,
  };
  return {
    id: `paired-${nextSeq()}`,
    seq: nextSeq(),
    protocol: "dns",
    timestamp: new Date(opts.at).toISOString(),
    elapsedMs: opts.elapsedMs ?? 3,
    node: "node-1",
    src: client(opts.pod),
    dst: dnsServer(),
    request: {
      summary: "DNS query",
      question: opts.qname,
      dns: {
        id: 1234,
        questions: [question],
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

/**
 * A query-only entry: the worker saw the query but never paired a reply.
 * With `outcome: "no-reply"` the worker concluded no reply was observed;
 * without it the reply was neither observed nor ruled out (e.g. the pending
 * budget was exhausted and the worker stopped looking).
 */
function queryOnly(opts: {
  pod: string;
  qname: string;
  qtype: string;
  transport: "udp" | "tcp";
  outcome?: "no-reply";
  pairingReason: string;
  at: number;
}): Entry {
  const reqDns: DNSDetail = {
    id: 4321,
    questions: [{ name: opts.qname, type: opts.qtype, class: "IN" }],
    transport: opts.transport,
    truncated: false,
    authoritative: false,
    recursionAvailable: true,
    ...(opts.outcome ? { outcome: opts.outcome } : {}),
  };
  return {
    id: `query-only-${nextSeq()}`,
    seq: nextSeq(),
    protocol: "dns",
    timestamp: new Date(opts.at).toISOString(),
    elapsedMs: 0,
    node: "node-1",
    src: client(opts.pod),
    dst: dnsServer(),
    request: {
      summary: opts.outcome ? "DNS query (no reply observed)" : "DNS query",
      question: opts.qname,
      dns: reqDns,
    },
    response: {},
    status: "warning",
    statusCode: 0,
    pairing: "unpaired-request",
    pairingReason: opts.pairingReason,
  };
}

/** A reply observed without its query (query side dropped or unseen). */
function responseOnly(opts: {
  pod: string;
  qname: string;
  qtype: string;
  outcome: DnsOutcome;
  rcode: string;
  at: number;
  reason?: string;
}): Entry {
  const respDns: DNSDetail = {
    id: 9999,
    questions: [{ name: opts.qname, type: opts.qtype, class: "IN" }],
    transport: "udp",
    truncated: false,
    outcome: opts.outcome,
    rcode: opts.rcode,
    authoritative: false,
    recursionAvailable: true,
  };
  return {
    id: `resp-only-${nextSeq()}`,
    seq: nextSeq(),
    protocol: "dns",
    timestamp: new Date(opts.at).toISOString(),
    elapsedMs: 0,
    node: "node-1",
    src: client(opts.pod),
    dst: dnsServer(),
    request: {},
    response: { summary: opts.rcode, dns: respDns },
    status: statusFor(opts.outcome),
    statusCode: 0,
    pairing: "unpaired-response",
    pairingReason: opts.reason ?? "no request observed",
  };
}

describe("groupDns: search-suffix retry chains", () => {
  it("uses each NXDOMAIN reply time when building a suffix chain", () => {
    const first = paired({ pod: POD_A, qname: "svc.first.local", qtype: "A", transport: "udp", outcome: "nxdomain", rcode: "3", at: 1_000, elapsedMs: 100 });
    const second = paired({ pod: POD_A, qname: "svc.second.local", qtype: "A", transport: "udp", outcome: "nxdomain", rcode: "3", at: 1_020 });
    const bare = paired({ pod: POD_A, qname: "svc", qtype: "A", transport: "udp", outcome: "answer", rcode: "0", at: 1_200 });

    expect(groupDns([first, second, bare]).sequences.map((s) => s.observations.map((o) => o.id)))
      .toEqual([[second.id, bare.id]]);
    const sequentialSecond = { ...second, timestamp: new Date(1_100).toISOString() };
    expect(groupDns([first, sequentialSecond, bare]).sequences.map((s) => s.observations.map((o) => o.id)))
      .toEqual([[first.id, second.id, bare.id]]);
  });

  it("joins a suffix chain that ends on the bare name, labelled inferred, success only on an observed answer", () => {
    const entries: Entry[] = [
      paired({ pod: POD_A, qname: "svc.shop.svc.cluster.local", qtype: "A", transport: "udp", outcome: "nxdomain", rcode: "3", at: 1_000 }),
      paired({ pod: POD_A, qname: "svc.svc.cluster.local", qtype: "A", transport: "udp", outcome: "nxdomain", rcode: "3", at: 1_400 }),
      paired({ pod: POD_A, qname: "svc.cluster.local", qtype: "A", transport: "udp", outcome: "nxdomain", rcode: "3", at: 1_800 }),
      paired({ pod: POD_A, qname: "svc", qtype: "A", transport: "udp", outcome: "answer", rcode: "0", at: 2_200 }),
    ];
    const g = groupDns(entries);
    expect(g.sequences).toHaveLength(1);
    const s = g.sequences[0];
    expect(s.kind).toBe("search-suffix");
    expect(s.inferred).toBe(true);
    expect(s.summary).toContain("inferred");
    expect(s.summary).toContain("answer observed for \"svc\"");
    expect(s.answerObserved).toBe(true);
    expect(s.observations.map((o) => o.qname)).toEqual([
      "svc.shop.svc.cluster.local",
      "svc.svc.cluster.local",
      "svc.cluster.local",
      "svc",
    ]);
  });

  it("never calls a chain a success without an observed answer, and never says timeout", () => {
    const entries: Entry[] = [
      paired({ pod: POD_A, qname: "svc.svc.cluster.local", qtype: "A", transport: "udp", outcome: "nxdomain", rcode: "3", at: 1_000 }),
      queryOnly({ pod: POD_A, qname: "svc", qtype: "A", transport: "udp", outcome: "no-reply", pairingReason: "transaction ID reused; no reply observed", at: 1_400 }),
    ];
    const g = groupDns(entries);
    const s = g.sequences[0];
    expect(s.answerObserved).toBe(false);
    expect(s.summary).toContain("no reply observed for \"svc\"");
    expect(s.summary).toContain("inferred");
    // The worker's own conclusion wording — never a timeout claim.
    expect(s.summary.toLowerCase()).not.toContain("timeout");
    const noReply = g.observations.find((o) => o.id.startsWith("query-only"))!;
    expect(noReply.replyState).toBe("no-reply");
    expect(replyLabel(noReply)).toBe("no reply observed");
  });

  it("keeps a missing response distinct from an observed no-reply outcome", () => {
    // Budget exhausted: the worker stopped tracking — reply neither observed nor ruled out.
    const untracked = queryOnly({ pod: POD_A, qname: "svc", qtype: "A", transport: "udp", pairingReason: "pending memory budget exhausted", at: 1_000 });
    // Worker concluded no reply was observed.
    const noReply = queryOnly({ pod: POD_A, qname: "other", qtype: "A", transport: "udp", outcome: "no-reply", pairingReason: "pending query evicted; no reply observed", at: 1_100 });
    const g = groupDns([untracked, noReply]);
    const u = g.observations.find((o) => o.id === untracked.id)!;
    const n = g.observations.find((o) => o.id === noReply.id)!;
    expect(u.replyState).toBe("untracked");
    expect(n.replyState).toBe("no-reply");
    expect(replyLabel(u)).not.toBe(replyLabel(n));
    expect(replyLabel(u)).toBe("reply not tracked");
    expect(replyLabel(n)).toBe("no reply observed");
    // Both are query-only with their own reasons surfaced verbatim.
    expect(u.pairingReason).toBe("pending memory budget exhausted");
    expect(n.pairingReason).toBe("pending query evicted; no reply observed");
  });

  it("describes a chain ending on an untracked query as untracked, not as a failure verdict", () => {
    const entries: Entry[] = [
      paired({ pod: POD_A, qname: "svc.svc.cluster.local", qtype: "A", transport: "udp", outcome: "nxdomain", rcode: "3", at: 1_000 }),
      queryOnly({ pod: POD_A, qname: "svc", qtype: "A", transport: "udp", pairingReason: "request backlog overflow", at: 1_400 }),
    ];
    const g = groupDns(entries);
    const s = g.sequences[0];
    expect(s.answerObserved).toBe(false);
    expect(s.summary).toContain("was not tracked");
    expect(s.summary).toContain("inferred");
  });

  it("requires every candidate but the last to be NXDOMAIN before inferring a walk", () => {
    // The suffix lookup was served with NOERROR/no-data — not a suffix miss.
    const entries: Entry[] = [
      paired({ pod: POD_A, qname: "svc.shop.svc.cluster.local", qtype: "A", transport: "udp", outcome: "nodata", rcode: "0", at: 1_000 }),
      paired({ pod: POD_A, qname: "svc", qtype: "A", transport: "udp", outcome: "answer", rcode: "0", at: 1_400 }),
    ];
    expect(groupDns(entries).sequences).toHaveLength(0);
  });

  it("bounds a chain to the most recent names when it exceeds the cap", () => {
    const base = 2_000_000;
    const entries: Entry[] = [];
    for (let i = 0; i < 10; i++) {
      entries.push(paired({ pod: POD_A, qname: `svc.s${i}.local`, qtype: "A", transport: "udp", outcome: "nxdomain", rcode: "3", at: base + i * 200 }));
    }
    entries.push(paired({ pod: POD_A, qname: "svc", qtype: "A", transport: "udp", outcome: "answer", rcode: "0", at: base + 11 * 200 }));
    const g = groupDns(entries);
    expect(g.sequences).toHaveLength(1);
    const s = g.sequences[0];
    expect(s.observations.length).toBeLessThanOrEqual(DNS_SEQ_MAX);
    expect(s.observations[s.observations.length - 1].qname).toBe("svc");
    // The oldest names drop off the front; the chain stays contiguous to the answer.
    expect(s.observations[0].qname).toBe("svc.s3.local");
  });
});

describe("groupDns: search-suffix name relationship", () => {
  it("uses the observed unsuffixed query rather than the longest common prefix", () => {
    const entries = [
      paired({ pod: POD_A, qname: "api.prod.local", qtype: "A", transport: "udp", outcome: "nxdomain", rcode: "3", at: 1_000 }),
      paired({ pod: POD_A, qname: "api.prod.example", qtype: "A", transport: "udp", outcome: "nxdomain", rcode: "3", at: 1_300 }),
      paired({ pod: POD_A, qname: "api", qtype: "A", transport: "udp", outcome: "answer", rcode: "0", at: 1_500 }),
    ];
    const { sequences } = groupDns(entries);
    expect(sequences).toHaveLength(1);
    expect(sequences[0].observations.map((o) => o.qname)).toEqual(["api.prod.local", "api.prod.example", "api"]);
    expect(sequences[0].answerObserved).toBe(true);
  });

  it("does not infer a walk from a shared prefix without an unsuffixed query", () => {
    const entries = [
      paired({ pod: POD_A, qname: "api.prod.example", qtype: "A", transport: "udp", outcome: "nxdomain", rcode: "3", at: 1_000 }),
      paired({ pod: POD_A, qname: "api.dev.example", qtype: "A", transport: "udp", outcome: "answer", rcode: "0", at: 1_300 }),
    ];
    expect(groupDns(entries).sequences).toEqual([]);
  });

  it("does not label unrelated NXDOMAIN lookups inside the retry window as a walk", () => {
    const entries: Entry[] = [
      paired({ pod: POD_A, qname: "cache.shop.svc.cluster.local", qtype: "A", transport: "udp", outcome: "nxdomain", rcode: "3", at: 1_000 }),
      paired({ pod: POD_A, qname: "queue.shop.svc.cluster.local", qtype: "A", transport: "udp", outcome: "nxdomain", rcode: "3", at: 1_300 }),
      paired({ pod: POD_A, qname: "metrics.example.com", qtype: "A", transport: "udp", outcome: "answer", rcode: "0", at: 1_600 }),
    ];
    expect(groupDns(entries).sequences).toHaveLength(0);
  });

  it("keeps a walk when unrelated queries of the same pod and qtype interleave with it", () => {
    const entries: Entry[] = [
      paired({ pod: POD_A, qname: "google.com.shop.svc.cluster.local", qtype: "A", transport: "udp", outcome: "nxdomain", rcode: "3", at: 1_000 }),
      paired({ pod: POD_A, qname: "db.shop.svc.cluster.local", qtype: "A", transport: "udp", outcome: "answer", rcode: "0", at: 1_100 }),
      paired({ pod: POD_A, qname: "google.com.svc.cluster.local", qtype: "A", transport: "udp", outcome: "nxdomain", rcode: "3", at: 1_200 }),
      paired({ pod: POD_A, qname: "unrelated.cluster.local", qtype: "A", transport: "udp", outcome: "nxdomain", rcode: "3", at: 1_250 }),
      paired({ pod: POD_A, qname: "google.com.cluster.local", qtype: "A", transport: "udp", outcome: "nxdomain", rcode: "3", at: 1_400 }),
      paired({ pod: POD_A, qname: "google.com", qtype: "A", transport: "udp", outcome: "answer", rcode: "0", at: 1_600 }),
    ];
    const g = groupDns(entries);
    expect(g.sequences).toHaveLength(1);
    const s = g.sequences[0];
    expect(s.observations.map((o) => o.qname)).toEqual([
      "google.com.shop.svc.cluster.local",
      "google.com.svc.cluster.local",
      "google.com.cluster.local",
      "google.com",
    ]);
    expect(s.answerObserved).toBe(true);
    expect(s.summary).toContain('answer observed for "google.com"');
  });

  it("never merges walks for the same name from different pods, even interleaved", () => {
    const entries: Entry[] = [
      paired({ pod: POD_A, qname: "svc.shop.svc.cluster.local", qtype: "A", transport: "udp", outcome: "nxdomain", rcode: "3", at: 1_000 }),
      paired({ pod: POD_B, qname: "svc.web.svc.cluster.local", qtype: "A", transport: "udp", outcome: "nxdomain", rcode: "3", at: 1_050 }),
      paired({ pod: POD_A, qname: "svc.svc.cluster.local", qtype: "A", transport: "udp", outcome: "nxdomain", rcode: "3", at: 1_100 }),
      paired({ pod: POD_B, qname: "svc", qtype: "A", transport: "udp", outcome: "answer", rcode: "0", at: 1_150 }),
      queryOnly({ pod: POD_A, qname: "svc", qtype: "A", transport: "udp", outcome: "no-reply", pairingReason: "no reply observed", at: 1_200 }),
    ];
    const g = groupDns(entries);
    expect(g.sequences).toHaveLength(2);
    for (const s of g.sequences) {
      expect(new Set(s.observations.map((o) => o.pod)).size).toBe(1);
    }
    const a = g.sequences.find((s) => s.observations[0].pod === POD_A)!;
    expect(a.observations).toHaveLength(3);
    expect(a.answerObserved).toBe(false);
    expect(a.summary).toContain('no reply observed for "svc"');
    const b = g.sequences.find((s) => s.observations[0].pod === POD_B)!;
    expect(b.observations.map((o) => o.qname)).toEqual(["svc.web.svc.cluster.local", "svc"]);
    expect(b.answerObserved).toBe(true);
  });

  it("does not treat a repeat of the same candidate as a walk step", () => {
    const entries: Entry[] = [
      paired({ pod: POD_A, qname: "svc.shop.svc.cluster.local", qtype: "A", transport: "udp", outcome: "nxdomain", rcode: "3", at: 1_000 }),
      paired({ pod: POD_A, qname: "svc.shop.svc.cluster.local", qtype: "A", transport: "udp", outcome: "nxdomain", rcode: "3", at: 1_300 }),
    ];
    expect(groupDns(entries).sequences).toHaveLength(0);
  });
});

describe("groupDns: conservative non-joining", () => {
  it("does not join queries from different pods", () => {
    const entries: Entry[] = [
      paired({ pod: POD_A, qname: "svc.svc.cluster.local", qtype: "A", transport: "udp", outcome: "nxdomain", rcode: "3", at: 1_000 }),
      paired({ pod: POD_B, qname: "svc", qtype: "A", transport: "udp", outcome: "answer", rcode: "0", at: 1_300 }),
    ];
    const g = groupDns(entries);
    expect(g.sequences).toHaveLength(0);
    expect(g.pods).toEqual([POD_A, POD_B]);
  });

  it("does not join different qtypes or lookups further apart than the retry window", () => {
    const entries: Entry[] = [
      paired({ pod: POD_A, qname: "svc.svc.cluster.local", qtype: "A", transport: "udp", outcome: "nxdomain", rcode: "3", at: 1_000 }),
      // Different qtype: not a suffix retry of the same lookup.
      paired({ pod: POD_A, qname: "svc.svc.cluster.local", qtype: "AAAA", transport: "udp", outcome: "answer", rcode: "0", at: 1_200 }),
      // Same qtype but far apart: two independent lookups.
      paired({ pod: POD_A, qname: "svc", qtype: "A", transport: "udp", outcome: "answer", rcode: "0", at: 1_000 + DNS_SEQ_GAP_MS + 2_000 }),
    ];
    expect(groupDns(entries).sequences).toHaveLength(0);
  });

  it("scopes sequences to one pod while listing every pod for the selector", () => {
    const entries: Entry[] = [
      paired({ pod: POD_A, qname: "svc.svc.cluster.local", qtype: "A", transport: "udp", outcome: "nxdomain", rcode: "3", at: 1_000 }),
      paired({ pod: POD_A, qname: "svc", qtype: "A", transport: "udp", outcome: "answer", rcode: "0", at: 1_400 }),
      paired({ pod: POD_B, qname: "other", qtype: "A", transport: "udp", outcome: "answer", rcode: "0", at: 1_200 }),
    ];
    const all = groupDns(entries);
    expect(all.pods).toEqual([POD_A, POD_B]);
    expect(all.sequences).toHaveLength(1);
    // Every observation stays available for the selector; the scoped set
    // the view counts and tables holds only the selected pod.
    const scoped = groupDns(entries, POD_A);
    expect(scoped.pods).toEqual([POD_A, POD_B]);
    expect(scoped.observations).toHaveLength(3);
    expect(scoped.scoped.map((o) => o.pod)).toEqual([POD_A, POD_A]);
    expect(all.scoped).toHaveLength(3);
    expect(scoped.sequences).toHaveLength(1);
    expect(scoped.sequences[0].observations.every((o) => o.pod === POD_A)).toBe(true);
    expect(groupDns(entries, POD_B).sequences).toHaveLength(0);
  });
});

describe("groupDns: UDP→TCP fallback inference", () => {
  const truncatedUdp = (at: number, elapsedMs = 3) =>
    paired({ pod: POD_A, qname: "big.example.com", qtype: "A", transport: "udp", outcome: "other", rcode: "0", truncated: true, at, elapsedMs });
  const tcpAnswer = (at: number) =>
    paired({ pod: POD_A, qname: "big.example.com", qtype: "A", transport: "tcp", outcome: "answer", rcode: "0", at });

  it("matches ASCII case changes while preserving spelling and one-to-one reply timing", () => {
    const udp = paired({ pod: POD_A, qname: "Api.Example.com", qtype: "A", transport: "udp", outcome: "other", rcode: "0", truncated: true, at: 1_000, elapsedMs: 100 });
    const overlap = paired({ pod: POD_A, qname: "API.EXAMPLE.COM", qtype: "A", transport: "tcp", outcome: "answer", rcode: "0", at: 1_050 });
    const retry = paired({ pod: POD_A, qname: "api.example.com", qtype: "A", transport: "tcp", outcome: "answer", rcode: "0", at: 1_101 });
    const extra = paired({ pod: POD_A, qname: "aPi.example.com", qtype: "A", transport: "tcp", outcome: "answer", rcode: "0", at: 1_200 });
    const sequences = groupDns([udp, overlap, retry, extra]).sequences;
    expect(sequences.map((s) => s.observations.map((o) => o.id))).toEqual([[udp.id, retry.id]]);
    expect(sequences[0].observations.map((o) => o.qname)).toEqual(["Api.Example.com", "api.example.com"]);
    expect(sequences[0].summary).toContain('"Api.Example.com"');
  });

  it("keeps different names and non-ASCII case variants separate", () => {
    const udp = paired({ pod: POD_A, qname: "Api.Example.com", qtype: "A", transport: "udp", outcome: "other", rcode: "0", truncated: true, at: 1_000 });
    const other = paired({ pod: POD_A, qname: "other.example.com", qtype: "A", transport: "tcp", outcome: "answer", rcode: "0", at: 1_100 });
    const unicodeUdp = paired({ pod: POD_A, qname: "Ä.example.com", qtype: "A", transport: "udp", outcome: "other", rcode: "0", truncated: true, at: 1_000 });
    const unicodeTcp = paired({ pod: POD_A, qname: "ä.example.com", qtype: "A", transport: "tcp", outcome: "answer", rcode: "0", at: 1_100 });
    expect(groupDns([udp, other, unicodeUdp, unicodeTcp]).sequences).toEqual([]);
  });

  it("requires the truncated UDP reply to precede the TCP query", () => {
    const udp = truncatedUdp(1_000, 100);
    const overlappingTcp = tcpAnswer(1_020);
    const laterTcp = tcpAnswer(1_101);
    expect(groupDns([udp, overlappingTcp]).sequences).toEqual([]);
    expect(groupDns([udp, overlappingTcp, laterTcp]).sequences.map((s) => s.observations.map((o) => o.id)))
      .toEqual([[udp.id, laterTcp.id]]);
  });

  it("uses a single TCP query once when multiple UDP attempts qualify", () => {
    const first = truncatedUdp(1_000);
    const second = truncatedUdp(1_100);
    const tcp = tcpAnswer(1_200);
    expect(groupDns([first, second, tcp]).sequences.map((s) => s.observations.map((o) => o.id)))
      .toEqual([[second.id, tcp.id]]);
  });

  it("keeps two distinct UDP/TCP pairs", () => {
    const first = truncatedUdp(1_000);
    const firstTcp = tcpAnswer(1_100);
    const second = truncatedUdp(1_200);
    const secondTcp = tcpAnswer(1_300);
    expect(groupDns([first, firstTcp, second, secondTcp]).sequences.map((s) => s.observations.map((o) => o.id)))
      .toEqual([[first.id, firstTcp.id], [second.id, secondTcp.id]]);
  });

  it("labels a fallback when a truncated UDP reply is followed by a TCP query", () => {
    const entries: Entry[] = [
      paired({ pod: POD_A, qname: "big.example.com", qtype: "A", transport: "udp", outcome: "other", rcode: "0", truncated: true, at: 1_000 }),
      paired({ pod: POD_A, qname: "big.example.com", qtype: "A", transport: "tcp", outcome: "answer", rcode: "0", at: 1_300 }),
    ];
    const g = groupDns(entries);
    const fb = g.sequences.filter((s) => s.kind === "udp-tcp-fallback");
    expect(fb).toHaveLength(1);
    expect(fb[0].inferred).toBe(true);
    expect(fb[0].summary).toContain("inferred");
    expect(fb[0].summary).toContain("truncated UDP reply");
    expect(fb[0].observations.map((o) => o.transport)).toEqual(["udp", "tcp"]);
    expect(fb[0].answerObserved).toBe(true);
  });

  it("does not label a fallback after a clean UDP answer, even when a TCP query follows", () => {
    const entries: Entry[] = [
      paired({ pod: POD_A, qname: "small.example.com", qtype: "A", transport: "udp", outcome: "answer", rcode: "0", at: 2_000 }),
      paired({ pod: POD_A, qname: "small.example.com", qtype: "A", transport: "tcp", outcome: "answer", rcode: "0", at: 2_300 }),
    ];
    expect(groupDns(entries).sequences.filter((s) => s.kind === "udp-tcp-fallback")).toHaveLength(0);
  });

  it.each([
    { outcome: undefined, reason: "pending memory budget exhausted", replyState: "untracked" },
    { outcome: "no-reply" as const, reason: "no reply observed", replyState: "no-reply" },
  ])("infers a fallback from a UDP attempt with reply state $replyState", ({ outcome, reason, replyState }) => {
    const entries: Entry[] = [
      queryOnly({ pod: POD_A, qname: "big.example.com", qtype: "A", transport: "udp", outcome, pairingReason: reason, at: 1_000 }),
      paired({ pod: POD_A, qname: "big.example.com", qtype: "A", transport: "tcp", outcome: "answer", rcode: "0", at: 1_500 }),
    ];
    const g = groupDns(entries);
    const fb = g.sequences.filter((s) => s.kind === "udp-tcp-fallback");
    expect(fb).toHaveLength(1);
    expect(fb[0].observations[0].replyState).toBe(replyState);
    // No truncation was observed, so the summary must not claim one.
    expect(fb[0].summary).toContain("no usable UDP answer");
    expect(fb[0].summary).not.toContain("truncated");
    expect(fb[0].summary).toContain("inferred");
  });

  it("does not infer a fallback when the TCP query arrives outside the retry window", () => {
    const entries: Entry[] = [
      paired({ pod: POD_A, qname: "big.example.com", qtype: "A", transport: "udp", outcome: "other", rcode: "0", truncated: true, at: 1_000 }),
      paired({ pod: POD_A, qname: "big.example.com", qtype: "A", transport: "tcp", outcome: "answer", rcode: "0", at: 1_000 + DNS_SEQ_GAP_MS + 1 }),
    ];
    expect(groupDns(entries).sequences.filter((s) => s.kind === "udp-tcp-fallback")).toHaveLength(0);
  });
});

describe("groupDns: question classes", () => {
  it.each([
    { first: "CH", second: "IN", matches: false },
    { first: "CH", second: "CH", matches: true },
    { first: null, second: "IN", matches: false },
    { first: null, second: null, matches: true },
  ])("groups fallback and suffix retries for classes $first and $second only when compatible", ({ first, second, matches }) => {
    const question = { pod: POD_A, qtype: "TXT", qname: "svc" };
    const truncated = paired({ ...question, qclass: first, transport: "udp", outcome: "other", rcode: "0", truncated: true, at: 1_000 });
    const tcp = paired({ ...question, qclass: second, transport: "tcp", outcome: "answer", rcode: "0", at: 1_100 });
    const suffixed = paired({ ...question, qname: "svc.search.local", qclass: first, transport: "udp", outcome: "nxdomain", rcode: "3", at: 1_000 });
    const bare = paired({ ...question, qclass: second, transport: "udp", outcome: "answer", rcode: "0", at: 1_100 });

    expect(groupDns([truncated, tcp]).sequences.map((s) => s.kind)).toEqual(matches ? ["udp-tcp-fallback"] : []);
    expect(groupDns([suffixed, bare]).sequences.map((s) => s.kind)).toEqual(matches ? ["search-suffix"] : []);
  });
});

describe("groupDns: observations", () => {
  it("surfaces response-only entries but never lets them anchor a query-side chain", () => {
    const entries: Entry[] = [
      responseOnly({ pod: POD_A, qname: "svc", qtype: "A", outcome: "answer", rcode: "0", at: 1_000 }),
      paired({ pod: POD_A, qname: "svc.svc.cluster.local", qtype: "A", transport: "udp", outcome: "nxdomain", rcode: "3", at: 1_200 }),
      paired({ pod: POD_A, qname: "svc", qtype: "A", transport: "udp", outcome: "answer", rcode: "0", at: 1_500 }),
    ];
    const g = groupDns(entries);
    expect(g.observations).toHaveLength(3);
    const ro = g.observations[0];
    expect(ro.replyState).toBe("response-only");
    expect(ro.pairingReason).toBe("no request observed");
    expect(replyLabel(ro)).toBe("response without query");
    const s = g.sequences[0];
    expect(s.observations.map((o) => o.qname)).toEqual(["svc.svc.cluster.local", "svc"]);
  });

  it("ignores non-DNS entries and carries rcode, transport and truncation through", () => {
    const http: Entry = {
      id: "http-1",
      seq: nextSeq(),
      protocol: "http",
      timestamp: new Date(500).toISOString(),
      elapsedMs: 10,
      node: "node-1",
      src: client(POD_A),
      dst: { ip: "10.0.0.7", port: 80, name: "web" },
      request: { method: "GET", path: "/" },
      response: { statusCode: 200 },
      status: "success",
      statusCode: 200,
    };
    const entries: Entry[] = [
      http,
      paired({ pod: POD_A, qname: "big.example.com", qtype: "AAAA", transport: "udp", outcome: "other", rcode: "0", truncated: true, at: 1_000, elapsedMs: 7 }),
    ];
    const g = groupDns(entries);
    expect(g.observations).toHaveLength(1);
    const o = g.observations[0];
    expect(o.qname).toBe("big.example.com");
    expect(o.qtype).toBe("AAAA");
    expect(o.rcode).toBe("0");
    expect(o.transport).toBe("udp");
    expect(o.truncated).toBe(true);
    expect(o.elapsedMs).toBe(7);
    expect(o.outcome).toBe("other");
  });
});
