import type { Entry } from "./types";

export function hasMeasuredLatency(entry: Entry): boolean {
  switch (entry.protocol) {
    case "amqp":
    case "ws":
    case "icmp":
    case "cilium":
      return false;
  }
  return !(entry.protocol === "memcached" && entry.request.memcached?.outcome === "noreply") &&
    !entry.latencyUnknown && !entry.pairing && entry.response.http?.bodyState !== "open" && Number.isFinite(entry.elapsedMs);
}
