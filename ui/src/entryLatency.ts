import type { Entry } from "./types";

export function hasMeasuredLatency(entry: Entry): boolean {
  return !entry.latencyUnknown && !entry.pairing && entry.response.http?.bodyState !== "open" && Number.isFinite(entry.elapsedMs);
}
