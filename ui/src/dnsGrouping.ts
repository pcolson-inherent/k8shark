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
export const DNS_SEQ_OPEN_MAX = 32;  // max candidate chains tracked at once per pod and qtype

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
  // A walk interpretation needs every candidate but the last to be NXDOMAIN.
  const head = run.slice(0, -1);
  if (!head.every((o) => o.replyState === "observed" && o.outcome === "nxdomain")) return;
  // Keep the most recent queries when a run is longer than the bound.
  const capped = run.length > DNS_SEQ_MAX ? run.slice(run.length - DNS_SEQ_MAX) : run;
  const last = capped[capped.length - 1];
  const candidates = plural(capped.length - 1, "NXDOMAIN candidate");
  let summary: string;
  let answerObserved = false;
  if (last.replyState === "observed" && last.outcome === "answer") {
    answerObserved = true;
    summary = `Likely search-suffix retries (inferred): ${candidates}, then an answer observed for "${last.qname}".`;
  } else if (last.replyState === "observed" && last.outcome === "nxdomain") {
    summary = `Likely search-suffix retries (inferred): all ${capped.length} candidates NXDOMAIN — no successful answer observed.`;
  } else if (last.replyState === "no-reply") {
    summary = `Likely search-suffix retries (inferred): ${candidates}, then no reply observed for "${last.qname}".`;
  } else if (last.replyState === "untracked") {
    summary = `Likely search-suffix retries (inferred): ${candidates}, then the reply for "${last.qname}" was not tracked (worker stopped tracking the query).`;
  } else {
    const outcome = last.outcome === "nodata" ? "no data" : last.outcome || "unknown outcome";
    summary = `Likely search-suffix retries (inferred): ${candidates}, then ${outcome} for "${last.qname}" — no successful answer observed.`;
  }
  sequences.push({ kind: "search-suffix", inferred: true, observations: capped, summary, answerObserved });
}

function labels(name: string): string[] {
  return name.replace(/\.$/, "").toLowerCase().split(".").filter(Boolean);
}

// sharedBase is the longest run of leading labels a and b share, as long as it
// leaves a suffix on a (a is "<base>.<suffix>") and a != b. "" when the names
// share no leading label: they are not two candidates of one lookup.
function sharedBase(a: string, b: string): string {
  const la = labels(a);
  const lb = labels(b);
  let n = 0;
  while (n < la.length && n < lb.length && la[n] === lb[n]) n++;
  if (n === 0 || n === la.length || (n === lb.length && la.length === lb.length)) return "";
  return la.slice(0, n).join(".");
}

function isCandidateOf(name: string, base: string): boolean {
  return name.toLowerCase().replace(/\.$/, "").startsWith(base + ".");
}

function isBaseName(name: string, base: string): boolean {
  return name.toLowerCase().replace(/\.$/, "") === base;
}

interface SuffixChain {
  base: string; // "" until a second related query fixes it
  members: DnsObservation[];
}

// findSearchSuffixChains walks one pod+qtype list in time order. Only an
// observed NXDOMAIN opens or extends a chain; any other outcome on a related
// name, or the bare base name itself, closes it as the final query. Chains
// expire after DNS_SEQ_GAP_MS without a related query, and at most
// DNS_SEQ_OPEN_MAX are tracked at once (the oldest is dropped).
function findSearchSuffixChains(list: DnsObservation[], sequences: DnsSequence[]): void {
  let open: SuffixChain[] = [];
  const finish = (c: SuffixChain) => {
    if (c.base && c.members.length >= 2) emitSearchSuffixChain(c.members, sequences);
  };
  for (const o of list) {
    open = open.filter((c) => {
      if (o.ts - c.members[c.members.length - 1].ts <= DNS_SEQ_GAP_MS) return true;
      finish(c);
      return false;
    });
    let joined: SuffixChain | undefined;
    for (let i = open.length - 1; i >= 0 && !joined; i--) {
      const c = open[i];
      if (c.members.some((m) => m.qname.toLowerCase() === o.qname.toLowerCase())) continue;
      if (c.base) {
        if (isCandidateOf(o.qname, c.base) || isBaseName(o.qname, c.base)) joined = c;
      } else {
        const base = sharedBase(c.members[0].qname, o.qname);
        if (base) {
          c.base = base;
          joined = c;
        }
      }
    }
    const nxdomain = o.replyState === "observed" && o.outcome === "nxdomain";
    if (joined) {
      joined.members.push(o);
      if (!nxdomain || isBaseName(o.qname, joined.base)) {
        finish(joined);
        open = open.filter((c) => c !== joined);
      }
    } else if (nxdomain && labels(o.qname).length >= 2) {
      open.push({ base: "", members: [o] });
      if (open.length > DNS_SEQ_OPEN_MAX) open.shift();
    }
  }
  open.forEach(finish);
}

function findSequences(observations: DnsObservation[]): DnsSequence[] {
  const sequences: DnsSequence[] = [];
  const queries = observations.filter(isQuerySide);

  // UDP→TCP fallback: same pod, qname and qtype, UDP attempt first, TCP
  // query observed within the retry window. Never inferred from a UDP
  // attempt that got a usable answer.
  const byName = new Map<string, DnsObservation[]>();
  for (const o of queries) {
    if (!o.qname || !o.qtype) continue; // never correlate without a full question
    const key = `${o.pod}\n${o.qname}\n${o.qtype}`;
    const list = byName.get(key);
    if (list) list.push(o);
    else byName.set(key, [o]);
  }
  for (const list of byName.values()) {
    for (let i = 0; i < list.length; i++) {
      const udp = list[i];
      if (udp.transport !== "udp" || !udpAttemptWarrantsTcpRetry(udp)) continue;
      const tcp = list.slice(i + 1).find((o) => o.transport === "tcp");
      if (!tcp || tcp.ts - udp.ts > DNS_SEQ_GAP_MS) continue;
      sequences.push({
        kind: "udp-tcp-fallback",
        inferred: true,
        observations: [udp, tcp],
        answerObserved: tcp.replyState === "observed" && tcp.outcome === "answer",
        summary: udp.truncated
          ? `UDP→TCP fallback (inferred): truncated UDP reply for "${udp.qname}", then a TCP query observed.`
          : `UDP→TCP fallback (inferred): no usable UDP answer for "${udp.qname}", then a TCP query observed.`,
      });
    }
  }

  // Likely search-suffix retries: within one pod and qtype, queries that
  // share a base name — every NXDOMAIN candidate is "<base>.<suffix>" with a
  // distinct suffix, and the final query is "<base>" itself or another such
  // candidate. The base is the longest run of leading labels the first two
  // candidates share, so unrelated names never join, and unrelated queries
  // interleaved in the same pod are skipped instead of breaking the walk.
  // The resolver's search domains are never reported, so this stays an
  // inference; the final query decides the verdict and success is only
  // claimed when an answer to it was observed.
  const byType = new Map<string, DnsObservation[]>();
  for (const o of queries) {
    if (!o.qtype || !o.qname) continue; // never correlate without a full question
    const key = `${o.pod}\n${o.qtype}`;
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
