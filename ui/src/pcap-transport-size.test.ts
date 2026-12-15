import { expect, it } from "vitest";
import { entriesToPcap } from "./pcap";
import type { Entry, Payload } from "./types";

function entry(protocol: Entry["protocol"], request: Payload, response: Payload, seconds = 0): Entry {
  return {
    id: String(seconds), protocol, request, response,
    timestamp: new Date(Date.UTC(2026, 0, 1, 0, 0, seconds)).toISOString(),
    elapsedMs: 1, node: "node-1", status: "success", statusCode: 0,
    src: { ip: "10.0.0.1", port: 40000 },
    dst: { ip: "10.0.0.2", port: 53 },
    l4: { seqStart: 100 },
  };
}

function readFrames(entries: Entry[]): Uint8Array[] {
  const out = entriesToPcap(entries);
  const view = new DataView(out.buffer, out.byteOffset, out.byteLength);
  const snaplen = view.getUint32(16, true);
  expect(snaplen).toBe(65535);
  const frames: Uint8Array[] = [];
  let offset = 24;
  while (offset < out.length) {
    const length = view.getUint32(offset + 8, true);
    expect(length).toBeGreaterThan(0);
    expect(length).toBeLessThanOrEqual(snaplen);
    expect(view.getUint32(offset + 12, true)).toBe(length);
    frames.push(out.subarray(offset + 16, offset + 16 + length));
    offset += 16 + length;
  }
  expect(offset).toBe(out.length);
  return frames;
}

function view(frame: Uint8Array): DataView {
  return new DataView(frame.buffer, frame.byteOffset, frame.byteLength);
}

it("replays UDP DNS, a TCP retry, and a response-only TCP entry", () => {
  const dns = (transport: "tcp" | "udp", flags: number, partial = false): Payload => ({
    dns: { transport },
    raw: {
      data: btoa(String.fromCharCode(0x12, 0x34, flags) + "\0".repeat(partial ? 5 : 9)),
      bytes: 12, truncated: partial,
    },
  });
  const frames = readFrames([
    entry("dns", dns("udp", 0), dns("udp", 0x82)),
    entry("dns", dns("tcp", 0), dns("tcp", 0x80), 1),
    entry("dns", {}, dns("tcp", 0x80), 2),
    entry("dns", dns("tcp", 0, true), {}, 3),
  ]);
  expect(frames.map((frame) => frame[23])).toEqual([17, 17, 6, 6, 6, 6]);
  const flags = [0, 0x82, 0, 0x80, 0x80, 0];
  frames.forEach((frame, i) => {
    const framedDNS = i >= 2 && i <= 4;
    const payload = frame.subarray(i < 2 ? 42 : 54);
    if (framedDNS) expect(view(payload).getUint16(0)).toBe(12);
    expect(Array.from(payload.subarray(framedDNS ? 2 : 0))).toEqual([
      0x12, 0x34, flags[i], ...Array<number>(i === 5 ? 5 : 9).fill(0),
    ]);
  });
  expect(view(frames[3]).getUint32(42)).toBe(114);
});

it.each(["tcp", "udp"] as const)("bounds %s frames at and above snaplen", (protocol) => {
  const headerLength = protocol === "tcp" ? 54 : 42;
  const maxPayload = 65535 - headerLength;
  for (const size of [maxPayload, 65536]) {
    const body = "x".repeat(size);
    const frames = readFrames([{ ...entry(protocol,
      { raw: { data: btoa(body), bytes: size } },
      { raw: { data: btoa("next"), bytes: 4 } }), directionalRaw: true }]);
    expect(frames).toHaveLength(2);
    const [first, second] = frames;
    expect(first.length).toBe(65535);
    expect(view(first).getUint16(16)).toBe(65521);
    expect(new TextDecoder().decode(first.subarray(headerLength))).toBe(body.slice(0, maxPayload));
    expect(new TextDecoder().decode(second.subarray(headerLength))).toBe("next");
    expect(Array.from(second.subarray(26, 34))).toEqual([10, 0, 0, 2, 10, 0, 0, 1]);
    if (protocol === "udp") {
      expect(view(first).getUint16(38)).toBe(65501);
    } else {
      expect(view(second).getUint32(42)).toBe(100 + maxPayload);
    }
  }
});
