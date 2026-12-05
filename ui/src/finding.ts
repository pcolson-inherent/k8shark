import type { Endpoint, Entry } from "./types";

function endpoint(ep: Endpoint): string {
  const label = ep.name || ep.workload || ep.ip;
  return ep.namespace ? `${ep.namespace}/${label}` : label;
}

function operation(entry: Entry): string | undefined {
  const { request } = entry;
  if (entry.protocol === "http") {
    const target = request.path?.split(/[?#]/, 1)[0];
    const path = target?.replace(/^[a-z][a-z0-9+.-]*:\/\/[^/]*(?=\/|$)/i, "") || (target ? "/" : "");
    return [request.method, path].filter(Boolean).join(" ");
  }
  if (entry.protocol === "postgres") {
    // Share the SQL verb only. SQL text can contain literal credentials or data.
    return /^\s*(select|insert|update|delete|with|create|alter|drop|begin|commit|rollback|copy|set|show)\b/i
      .exec(request.query ?? "")?.[1].toUpperCase();
  }
  return request.command || request.mysql?.command || request.mongo?.command || request.kafka?.apiKey || request.method;
}

export function findingText(entry: Entry, permalink: string): string {
  const action = operation(entry);
  const status = [entry.status, entry.statusCode || ""].filter(Boolean).join(" ") || "unknown";
  const latency = entry.latencyUnknown || entry.pairing || entry.protocol === "amqp" || entry.response.http?.bodyState === "open"
    ? "unavailable" : `${entry.elapsedMs} ms`;
  return [
    `${entry.timestamp} · ${entry.protocol} · ${endpoint(entry.src)} → ${endpoint(entry.dst)}`,
    action,
    `Status ${status} · Latency ${latency}`,
    entry.pairing && `Pairing ${entry.pairing}`,
    entry.appsec && `AppSec ${entry.appsec.action}`,
    entry.policy && ["Cilium", entry.policy.verdict, entry.policy.direction, entry.policy.dropReason].filter(Boolean).join(" "),
    entry.compact && "Summary only: full entry unavailable.",
    permalink,
  ].filter(Boolean).join("\n");
}
