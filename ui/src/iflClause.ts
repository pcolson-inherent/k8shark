interface Locatable {
  name?: string;
  namespace?: string;
  ip: string;
}

export function iflString(value: string): string {
  return `"${value.replace(/(["\\])/g, "\\$1")}"`;
}

export function endpointSideClause(side: "src" | "dst", ep: Locatable): string {
  const identity = ep.name ? `${side}.name == ${iflString(ep.name)}` : `${side}.ip == ${iflString(ep.ip)}`;
  return ep.namespace ? `${identity} and ${side}.namespace == ${iflString(ep.namespace)}` : identity;
}

export function endpointClause(ep: Locatable): string {
  const src = endpointSideClause("src", ep);
  const dst = endpointSideClause("dst", ep);
  return ep.namespace ? `(${dst}) or (${src})` : `${dst} or ${src}`;
}

export function conversationClause(src: Locatable, dst: Locatable): string {
  return `${endpointSideClause("src", src)} and ${endpointSideClause("dst", dst)}`;
}

interface SocketEndpoint {
  ip: string;
  port?: number;
}

export function socketPairClause(src: SocketEndpoint, dst: SocketEndpoint): string | undefined {
  if (!src.ip || !dst.ip || !src.port || !dst.port) return undefined;
  const direction = (from: SocketEndpoint, to: SocketEndpoint) =>
    `src.ip == ${iflString(from.ip)} and src.port == ${from.port} and ` +
    `dst.ip == ${iflString(to.ip)} and dst.port == ${to.port}`;
  return `(${direction(src, dst)}) or (${direction(dst, src)})`;
}

// The workload union follows nodeLabel in graph.go: workload, then name, then IP.
function workloadLabelClause(side: "src" | "dst", namespace: string, label: string): string {
  const value = iflString(label);
  return `${side}.namespace == ${iflString(namespace)} and (${side}.workload == ${value} or ` +
    `(${side}.workload == "" and (${side}.name == ${value} or (${side}.name == "" and ${side}.ip == ${value}))))`;
}

export function groupClause(groupBy: "workload" | "namespace" | "src.workload" | "dst.workload" | "http_route", key: string): string {
  if (groupBy === "namespace") {
    return `src.namespace == ${iflString(key)} or dst.namespace == ${iflString(key)}`;
  }
  if (groupBy !== "workload") return `${groupBy} == ${iflString(key)}`;
  const slash = key.indexOf("/");
  const namespace = slash < 0 ? "" : key.slice(0, slash);
  const label = key.slice(slash + 1);
  return `(${workloadLabelClause("src", namespace, label)}) or (${workloadLabelClause("dst", namespace, label)})`;
}
export function graphEdgeClause(src: string, dst: string): string {
  return `src.node == ${iflString(src)} and dst.node == ${iflString(dst)}`;
}

export function entryIdsClause(ids: string[]): string {
  return ids.map((id) => `entry.id == ${iflString(id)}`).join(" or ");
}
