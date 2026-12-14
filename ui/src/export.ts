import type { Entry } from "./types";
import { hasMeasuredLatency } from "./entryLatency";

export function entriesToJSON(entries: Entry[]): string {
  return JSON.stringify(entries, null, 2);
}

const CSV_COLUMNS: Array<[string, (e: Entry) => string | number]> = [
  ["id", (e) => e.id],
  ["timestamp", (e) => e.timestamp],
  ["protocol", (e) => e.protocol],
  ["status", (e) => e.status],
  ["statusCode", (e) => e.statusCode],
  ["elapsedMs", (e) => hasMeasuredLatency(e) ? e.elapsedMs : ""],
  ["node", (e) => e.node],
  ["src", (e) => endpointLabel(e.src)],
  ["srcIp", (e) => e.src.ip],
  ["srcPort", (e) => e.src.port],
  ["dst", (e) => endpointLabel(e.dst)],
  ["dstIp", (e) => e.dst.ip],
  ["dstPort", (e) => e.dst.port],
  ["summary", (e) => e.request.summary || ""],
];

function endpointLabel(ep: Entry["src"]): string {
  if (!ep.name) return ep.ip;
  return ep.namespace ? `${ep.name}.${ep.namespace}` : ep.name;
}

function csvEscape(v: string | number): string {
  const s = String(v);
  const formula = typeof v === "string" && /^[=+@\t\r\n＝＋－＠-]/u.test(s);
  return formula || /[",\r\n]/.test(s) ? `"${formula ? "'" : ""}${s.replace(/"/g, '""')}"` : s;
}

export function entriesToCSV(entries: Entry[]): string {
  const header = CSV_COLUMNS.map(([name]) => name).join(",");
  const rows = entries.map((e) => CSV_COLUMNS.map(([, get]) => csvEscape(get(e))).join(","));
  return [header, ...rows].join("\n");
}

// downloadFile triggers a browser save-as for locally-generated content —
// nothing is fetched from anywhere, it's purely a Blob synthesized from data
// already loaded in the page. Accepts text (CSV/JSON) or binary (pcap.ts's
// Uint8Array) content alike; the cast below is a real BlobPart at runtime
// either way — TS's lib types are just stricter about ArrayBuffer vs.
// ArrayBufferLike than this ever needs to be.
export function downloadFile(content: BlobPart | Uint8Array, filename: string, mime: string): void {
  const blob = new Blob([content as BlobPart], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}
