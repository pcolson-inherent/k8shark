import { describe, expect, it } from "vitest";
import { entriesToPcap } from "./pcap";
import type { Entry } from "./types";

const base: Entry = {
  id: "event", protocol: "http", timestamp: "2026-01-01T00:00:00Z",
  elapsedMs: 0, node: "n", src: { ip: "10.0.0.1", port: 1 },
  dst: { ip: "10.0.0.2", port: 2 }, request: { summary: "request" },
  response: { summary: "annotation" }, status: "", statusCode: 0,
};

function frames(entries: Entry[]): Uint8Array[] {
  const pcap = entriesToPcap(entries);
  const out: Uint8Array[] = [];
  for (let offset = 24; offset < pcap.length;) {
    const len = new DataView(pcap.buffer, pcap.byteOffset).getUint32(offset + 8, true);
    out.push(pcap.slice(offset + 16, offset + 16 + len));
    offset += 16 + len;
  }
  return out;
}

describe("PCAP standalone events", () => {
  it.each([[8, 0], [0, 0], [3, 3]])("preserves ICMP type %i code %i", (type, code) => {
    const packets = frames([{ ...base, protocol: "icmp", icmpv4: { type, code, id: 42, seq: 7 } }]);
    expect(packets).toHaveLength(1);
    expect(Array.from(packets[0].slice(26, 30))).toEqual([10, 0, 0, 1]);
    expect(Array.from(packets[0].slice(34, 36))).toEqual([type, code]);
    expect(Array.from(packets[0].slice(38, 42))).toEqual([0, 42, 0, 7]);
  });

  it("skips legacy ICMP and policy events while retaining real traffic", () => {
    expect(frames([
      { ...base, protocol: "icmp" },
      { ...base, protocol: "cilium", policy: { verdict: "DROPPED", l4: "UDP" } },
      { ...base, protocol: "cilium", policy: { verdict: "FORWARDED", l4: "TCP" } },
      base,
    ])).toHaveLength(2);
  });

  it.each(["amqp", "redis", "memcached"] as const)("emits only the observed direction for %s", (protocol) => {
    expect(frames([{ ...base, protocol, oneWay: true }])).toHaveLength(1);
  });

  it("keeps exchanges on nodes containing push and preserves push contents", () => {
    const exchange = { ...base, protocol: "redis" as const, node: "node-push-a", id: "node-push-a-1" };
    expect(frames([exchange])).toHaveLength(2);
    const push = { ...exchange, id: "node-push-a-push-2", oneWay: true,
      request: { command: "message channel", summary: "message channel" }, response: { summary: "hello" } };
    const packets = frames([push]);
    expect(packets).toHaveLength(1);
    expect(new TextDecoder().decode(packets[0].slice(54))).toBe("message channel hello");
    expect(frames([{ ...push, oneWay: false }])).toHaveLength(1);
  });
});

describe("generic flow samples", () => {
  it.each(["tcp", "udp"] as const)("exports only directional %s samples", (protocol) => {
    for (const reason of ["idle", "FIN", "reset"]) {
      const flow: Entry = { ...base, protocol, request: { summary: "flow", raw: { data: btoa("client") } },
        response: { summary: `${reason} · 1 pkts`, raw: { data: btoa("server") } } };
      expect(frames([flow])).toHaveLength(0);
      const packets = frames([{ ...flow, directionalRaw: true }]);
      expect(packets).toHaveLength(2);
      const offset = protocol === "tcp" ? 54 : 42;
      expect(packets.map((p) => new TextDecoder().decode(p.slice(offset)))).toEqual(["client", "server"]);
      expect(Array.from(packets[1].slice(26, 30))).toEqual([10, 0, 0, 2]);
      expect(frames([{ ...flow, directionalRaw: true, response: { summary: reason } }])).toHaveLength(1);
    }
  });
});
