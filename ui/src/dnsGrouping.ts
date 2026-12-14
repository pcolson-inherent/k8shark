// DNS observations and conservative retry-sequence inference for the DNS
// troubleshooting view. Pure functions over wire entries only.
//
// The worker reports what it observed on the wire — queries, replies, and
// the reasons it stopped tracking a pending query — but never resolver
// configuration (ndots, search domains). Sequences here are therefore
// *inferred* from query patterns within a single source pod, always labelled
// as inferred, and success is only claimed when an answer to the final query
// was actually observed. "no reply observed" is the worker's own conclusion
// (never rendered as a timeout), and a reply the worker stopped tracking
// (e.g. capture budget exhausted) is a distinct state: neither observed nor
// ruled out.

import type { Entry } from "./types";

// Bounds: a sequence is a short run of queries, and the view stays bounded.
export const DNS_SEQ_GAP_MS = 5_000; // max gap between consecutive queries in a sequence
export const DNS_SEQ_MAX = 8;        // max queries kept per sequence
export const DNS_SEQ_OPEN_MAX = 32;  // max pending suffix candidates per pod, type and class

export type DnsReplyState =
  | "observed"       // paired entry: a reply with a known outcome was observed
  | "no-reply"       // worker concluded no reply was observed (dns outcome "no-reply")
  | "untracked"      // worker stopped tracking the pending query; reply neither observed nor ruled out
  | "response-only"; // an unpaired response: reply seen without its query

export interface DnsObservation {
  id: string;
  seq: number;
  ts: number;
  pod: string;           // source identity: namespace/name, or ip when unenriched
  qname: string;
  qtype: string;         // "" when the wire question carried no type
  qclass: string;        // "" when neither side carried the class
  transport: "udp" | "tcp" | "";
  outcome: string;       // dns outcome: "", "answer", "nxdomain", … or "no-reply"
  rcode: string;         // wire rcode when observed
  replyState: DnsReplyState;
  elapsedMs: number;     // 0 when unpaired
  truncated: boolean;    // TC bit seen on the observed reply
  pairingReason: string;
}

export interface DnsSequence {
  kind: "search-suffix" | "udp-tcp-fallback";
  inferred: true;
  observations: DnsObservation[]; // ascending
  summary: string;                // honest verdict; success only when an answer was observed
  answerObserved: boolean;        // true only for an observed answer on the final query
}

export interface DnsGrouping {
  observations: DnsObservation[]; // ascending by time, then seq; every source pod
  pods: string[];                 // distinct source identities, sorted (selector options)
  scoped: DnsObservation[];       // observations of `pod` when given, else all of them
  sequences: DnsSequence[];       // inferred sequences over `scoped`
}

function podLabel(e: Entry): string {
  const who = e.src.name || e.src.ip;
  return e.src.namespace ? `${e.src.namespace}/${who}` : who;
}

function toObservation(e: Entry): DnsObservation {
  const rq = e.request.dns;
  const rs = e.response.dns;
  const question = rq?.questions?.[0] ?? rs?.questions?.[0];
  let replyState: DnsReplyState;
  if (e.pairing === "unpaired-response") replyState = "response-only";
  else if (rq?.outcome === "no-reply") replyState = "no-reply";
  else if (e.pairing === "unpaired-request") replyState = "untracked";
  else replyState = "observed";
  return {
    id: e.id,
    seq: e.seq ?? 0,
    ts: Date.parse(e.timestamp),
    pod: podLabel(e),
    qname: question?.name ?? e.request.question ?? e.response.question ?? "",
    qtype: question?.type ?? "",
    qclass: rq?.questions?.[0]?.class || rs?.questions?.[0]?.class || "",
    transport: rq?.transport ?? rs?.transport ?? "",
    outcome: rs?.outcome ?? rq?.outcome ?? "",
    rcode: rs?.rcode ?? rq?.rcode ?? "",
    replyState,
    elapsedMs: e.elapsedMs,
    truncated: (rs?.truncated ?? rq?.truncated) === true,
    pairingReason: e.pairingReason ?? "",
  };
}

function byTime(a: DnsObservation, b: DnsObservation): number {
  return a.ts - b.ts || a.seq - b.seq;
}

// Only query-side observations may take part in sequences: a response seen
// without its query is not evidence that a query was sent.
function isQuerySide(o: DnsObservation): boolean {
  return o.replyState !== "response-only";
}

// Paired entries are timestamped at query start. Elapsed time locates the
// observed reply, to the millisecond precision reported by the worker.
function replyReachedBy(o: DnsObservation, nextTs: number): boolean {
  return o.elapsedMs >= 0 && o.ts + o.elapsedMs <= nextTs;
}

// A TCP retry is only inferred when the UDP attempt did not yield a usable
// answer: a truncated reply (TC), no reply observed, an untracked reply, or
// an error outcome. A clean answer, definitive NXDOMAIN or plain "no data"
// does not motivate a resolver fallback, so it is not labelled as one.
function udpAttemptWarrantsTcpRetry(o: DnsObservation): boolean {
  if (o.truncated) return true;
  if (o.replyState !== "observed") return true;
  return o.outcome !== "" && o.outcome !== "answer" && o.outcome !== "nodata" && o.outcome !== "nxdomain";
}

function plural(count: number, word: string): string {
  return `${count} ${word}${count === 1 ? "" : "s"}`;
}

function emitSearchSuffixChain(run: DnsObservation[], sequences: DnsSequence[]): void {
  const last = run[run.length - 1];
  const candidates = plural(run.length - 1, "NXDOMAIN candidate");
  let summary: string;
  let answerObserved = false;
  if (last.replyState === "observed" && last.outcome === "answer") {
    answerObserved = true;
    summary = `Likely search-suffix retries (inferred): ${candidates}, then an answer observed for "${last.qname}".`;
  } else if (last.replyState === "observed" && last.outcome === "nxdomain") {
    summary = `Likely search-suffix retries (inferred): ${candidates}, then NXDOMAIN for "${last.qname}".`;
  } else if (last.replyState === "no-reply") {
    summary = `Likely search-suffix retries (inferred): ${candidates}, then no reply observed for "${last.qname}".`;
  } else if (last.replyState === "untracked") {
    summary = `Likely search-suffix retries (inferred): ${candidates}, then the reply for "${last.qname}" was not tracked (worker stopped tracking the query).`;
  } else {
    const outcome = last.outcome === "nodata" ? "no data" : last.outcome || "unknown outcome";
    summary = `Likely search-suffix retries (inferred): ${candidates}, then ${outcome} for "${last.qname}" — no successful answer observed.`;
  }
  sequences.push({ kind: "search-suffix", inferred: true, observations: run, summary, answerObserved });
}

// Without resolver search-domain configuration, a shared prefix is ambiguous.
// Only report a walk when the unsuffixed query itself follows the NXDOMAINs.
function findSearchSuffixChains(list: DnsObservation[], sequences: DnsSequence[]): void {
  const pending = new Map<string, DnsObservation>();
  for (const o of list) {
    const name = o.qname.toLowerCase().replace(/\.$/, "");
    if (!name) continue;
    const run = [o];
    let lastTs = o.ts;
    for (const [candidate, observation] of [...pending].reverse()) {
      if (lastTs - observation.ts > DNS_SEQ_GAP_MS) break;
      if (!candidate.startsWith(name + ".")) continue;
      if (!replyReachedBy(observation, lastTs)) continue;
      lastTs = observation.ts;
      pending.delete(candidate);
      if (run.length < DNS_SEQ_MAX) run.push(observation);
    }
    if (run.length > 1) emitSearchSuffixChain(run.reverse(), sequences);
    pending.delete(name);
    if (o.replyState === "observed" && o.outcome === "nxdomain" && name.includes(".")) {
      pending.set(name, o);
      if (pending.size > DNS_SEQ_OPEN_MAX) {
        const oldest = pending.keys().next();
        if (!oldest.done) pending.delete(oldest.value);
      }
    }
  }
}

function findSequences(observations: DnsObservation[]): DnsSequence[] {
  const sequences: DnsSequence[] = [];
  const queries = observations.filter(isQuerySide);

  // Legacy questions with no class can group with one another. Keep them
  // separate from every known class rather than assuming IN.
  const byName = new Map<string, DnsObservation[]>();
  for (const o of queries) {
    if (!o.qname || !o.qtype) continue; // never correlate without a full question
    // DNS names compare case-insensitively for ASCII letters; retain the
    // original question on the observation for display.
    const name = o.qname.replace(/[A-Z]/g, (letter) => letter.toLowerCase());
    const key = `${o.pod}\n${name}\n${o.qtype}\n${o.qclass}`;
    const list = byName.get(key);
    if (list) list.push(o);
    else byName.set(key, [o]);
  }
  for (const list of byName.values()) {
    const matchedUdp = new Set<DnsObservation>();
    for (let i = 0; i < list.length; i++) {
      const tcp = list[i];
      if (tcp.transport !== "tcp") continue;
      // Use the most recent eligible, unmatched UDP query for each TCP query.
      for (let j = i - 1; j >= 0; j--) {
        const udp = list[j];
        if (tcp.ts - udp.ts > DNS_SEQ_GAP_MS) break;
        if (udp.transport !== "udp" || matchedUdp.has(udp) || !udpAttemptWarrantsTcpRetry(udp)) continue;
        if (udp.replyState === "observed" && !replyReachedBy(udp, tcp.ts)) continue;
        matchedUdp.add(udp);
        sequences.push({
          kind: "udp-tcp-fallback",
          inferred: true,
          observations: [udp, tcp],
          answerObserved: tcp.replyState === "observed" && tcp.outcome === "answer",
          summary: udp.replyState === "observed" && udp.truncated
            ? `UDP→TCP fallback (inferred): truncated UDP reply for "${udp.qname}", then a TCP query observed.`
            : `UDP→TCP fallback (inferred): no usable UDP answer for "${udp.qname}", then a TCP query observed.`,
        });
        break;
      }
    }
  }

  // Search-suffix candidates must share the pod, type and class of the
  // eventual unsuffixed query.
  const byType = new Map<string, DnsObservation[]>();
  for (const o of queries) {
    if (!o.qtype || !o.qname) continue; // never correlate without a full question
    const key = `${o.pod}\n${o.qtype}\n${o.qclass}`;
    const list = byType.get(key);
    if (list) list.push(o);
    else byType.set(key, [o]);
  }
  for (const list of byType.values()) findSearchSuffixChains(list, sequences);

  return sequences.sort((a, b) =>
    a.observations[0].ts - b.observations[0].ts ||
    a.observations[0].id.localeCompare(b.observations[0].id));
}

export function groupDns(entries: Entry[], pod?: string): DnsGrouping {
  const observations = entries
    .filter((e) => e.protocol === "dns")
    .map(toObservation)
    .sort(byTime);
  const pods = [...new Set(observations.map((o) => o.pod))].sort();
  const scoped = pod === undefined ? observations : observations.filter((o) => o.pod === pod);
  return { observations, pods, scoped, sequences: findSequences(scoped) };
}

// Outcome vocabulary mirrors EntryDetail: the worker's outcome values, with
// "no-reply" rendered as its own conclusion ("no reply observed"), never as
// a timeout.
export function replyLabel(o: DnsObservation): string {
  switch (o.replyState) {
    case "no-reply": return "no reply observed";
    case "untracked": return "reply not tracked";
    case "response-only": return "response without query";
    default:
      if (o.outcome === "no-reply") return "no reply observed";
      if (o.outcome === "nodata") return "no data";
      return o.outcome || "unknown";
  }
}
