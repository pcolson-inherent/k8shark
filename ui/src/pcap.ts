import type { Entry, Payload, Protocol } from "./types";
import { rawBytes } from "./rawView";

// pcap.ts synthesizes a classic libpcap (.pcap) file from entries already
// loaded client-side — same "export what's on screen" spirit as export.ts's
// CSV/JSON, not a live packet capture. k8shark doesn't retain full-frame
// bytes (see RawView: L7 payload only, bounded/truncated), so each entry's
// request/response becomes one *synthesized* Ethernet+IPv4+TCP/UDP/ICMP
// packet: real src/dst IP:port and, when available, real L4Info (MACs, TTL,
// TCP seq/ack/window/flags), but reconstructed headers, not a wire capture.
// Entry-local raw samples (base64 or legacy hex), bodies and summaries supply
// the payload. See payloadBytes for selection.
// IPv6 entries are skipped (not emitted) rather than writing a malformed IPv4
// packet — see ipv4Bytes.

const LINKTYPE_ETHERNET = 1;
const SNAPLEN = 65535;
const IPV4_MAX_LENGTH = 65535;
const ETHERNET_HEADER_LENGTH = 14;
const IPV4_HEADER_LENGTH = 20;
const TCP_HEADER_LENGTH = 20;
const DATAGRAM_HEADER_LENGTH = 8; // UDP and ICMP echo
const ETHERTYPE_IPV4 = 0x0800;
const PROTO_ICMP = 1;
const PROTO_TCP = 6;
const PROTO_UDP = 17;

// --- byte-level helpers ----------------------------------------------------

function concatBytes(parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

// checksum16 is the standard IP/TCP/UDP ones-complement-of-ones-complement-
// sum-of-16-bit-words algorithm, shared by ipv4Header (over just the header)
// and tcpUdpChecksum (over a pseudo-header + segment).
function checksum16(bytes: Uint8Array): number {
  let sum = 0;
  for (let i = 0; i < bytes.length; i += 2) {
    const hi = bytes[i];
    const lo = i + 1 < bytes.length ? bytes[i + 1] : 0;
    sum += (hi << 8) | lo;
  }
  while (sum >>> 16) sum = (sum & 0xffff) + (sum >>> 16);
  return ~sum & 0xffff;
}

function u16be(val: number): Uint8Array {
  return new Uint8Array([(val >>> 8) & 0xff, val & 0xff]);
}

function u32be(val: number): Uint8Array {
  return new Uint8Array([(val >>> 24) & 0xff, (val >>> 16) & 0xff, (val >>> 8) & 0xff, val & 0xff]);
}

function parseMac(mac: string | undefined, fallback: Uint8Array): Uint8Array {
  if (mac) {
    const parts = mac.split(":").map((h) => parseInt(h, 16));
    if (parts.length === 6 && parts.every((n) => Number.isInteger(n) && n >= 0 && n <= 255)) {
      return new Uint8Array(parts);
    }
  }
  return fallback;
}

function ipv4Bytes(ip: string): Uint8Array | null {
  const parts = ip.split(".").map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return new Uint8Array(parts);
}

// These stream dissectors share a directional prefix across messages, and
// parser read-ahead can include later messages. Mirrors hub pcapUsesRawSample.
const connectionRawProtocols = new Set<Protocol>([
  "http", "redis", "valkey", "postgres", "mysql", "mongodb", "kafka", "amqp",
]);

// Choose the longer of an eligible raw sample and the body, with raw winning
// ties. When neither is available, use the one-line summary.
function payloadBytes(entry: Entry, p: Payload | undefined): Uint8Array {
  if (!p) return new Uint8Array(0);
  const raw = connectionRawProtocols.has(entry.protocol) ? new Uint8Array(0) : rawBytes(p.raw);
  // Encode first: the comparison must be byte-vs-byte, since a UTF-8 body is
  // longer in bytes than in JS string units.
  const body = p.body ? new TextEncoder().encode(p.body) : new Uint8Array(0);
  if (raw.length > 0 && raw.length >= body.length) {
    // Workers strip the TCP length word. Partial samples stay unframed.
    if (entry.protocol === "dns" && protocolNumber(entry) === PROTO_TCP &&
        !p.raw?.truncated && (!p.raw?.bytes || p.raw.bytes === raw.length) && raw.length <= 65535) {
      return concatBytes([u16be(raw.length), raw]);
    }
    return raw;
  }
  if (body.length > 0) return body;
  return p.summary ? new TextEncoder().encode(p.summary) : new Uint8Array(0);
}

function isRedisPush(entry: Entry): boolean {
  if (entry.protocol !== "redis" && entry.protocol !== "valkey") return false;
  if (entry.oneWay) return true;
  const prefix = `${entry.node}-push-`;
  const command = entry.request?.command?.toLowerCase().split(/\s+/)[0];
  return !!entry.node && entry.id.startsWith(prefix) && /^[0-9a-z]+$/.test(entry.id.slice(prefix.length)) &&
    ["message", "pmessage", "smessage", "push"].includes(command ?? "");
}

function directionPayload(entry: Entry, forward: boolean): Uint8Array {
  if (entry.protocol === "tcp" || entry.protocol === "udp") {
    return entry.directionalRaw ? rawBytes(forward ? entry.request?.raw : entry.response?.raw) : new Uint8Array(0);
  }
  if (forward) {
    if (entry.pairing === "unpaired-response") return new Uint8Array(0);
    if (entry.protocol === "icmp") return rawBytes(entry.request?.raw);
    if (isRedisPush(entry)) return new TextEncoder().encode([entry.request?.summary, entry.response?.summary].filter(Boolean).join(" "));
    return payloadBytes(entry, entry.request);
  }
  if (entry.oneWay || entry.protocol === "icmp" || entry.protocol === "amqp" || entry.pairing === "unpaired-request" ||
      (entry.protocol === "memcached" && entry.request?.memcached?.outcome === "noreply") ||
      isRedisPush(entry)) return new Uint8Array(0);
  return payloadBytes(entry, entry.response);
}

// --- header builders ---------------------------------------------------

function ipv4Header(
  srcIP: Uint8Array,
  dstIP: Uint8Array,
  protocol: number,
  payloadLen: number,
  ttl: number,
  id: number
): Uint8Array {
  const totalLen = IPV4_HEADER_LENGTH + payloadLen;
  const header = concatBytes([
    new Uint8Array([0x45, 0x00]), // version/IHL, TOS
    u16be(totalLen),
    u16be(id & 0xffff),
    new Uint8Array([0x40, 0x00]), // flags=DF, fragment offset 0
    new Uint8Array([ttl & 0xff, protocol & 0xff]),
    new Uint8Array([0, 0]), // checksum placeholder
    srcIP,
    dstIP,
  ]);
  const csum = checksum16(header);
  header[10] = (csum >>> 8) & 0xff;
  header[11] = csum & 0xff;
  return header;
}

// tcpUdpChecksum computes the TCP/UDP checksum over an IPv4 pseudo-header
// (src IP, dst IP, zero, protocol, segment length) followed by the segment
// itself (header with its checksum field zeroed, plus payload).
function tcpUdpChecksum(srcIP: Uint8Array, dstIP: Uint8Array, protocol: number, segment: Uint8Array): number {
  const pseudo = concatBytes([srcIP, dstIP, new Uint8Array([0, protocol]), u16be(segment.length)]);
  return checksum16(concatBytes([pseudo, segment]));
}

function tcpSegment(
  srcIP: Uint8Array,
  dstIP: Uint8Array,
  srcPort: number,
  dstPort: number,
  seq: number,
  ack: number,
  window: number,
  payload: Uint8Array
): Uint8Array {
  const flags = 0x18; // PSH+ACK: a generic "here's some data" segment
  const headerNoChecksum = concatBytes([
    u16be(srcPort),
    u16be(dstPort),
    u32be(seq >>> 0),
    u32be(ack >>> 0),
    new Uint8Array([0x50, flags]), // data offset 5 (no options), flags
    u16be(window & 0xffff),
    new Uint8Array([0, 0]), // checksum placeholder
    new Uint8Array([0, 0]), // urgent pointer
  ]);
  const segment = concatBytes([headerNoChecksum, payload]);
  const csum = tcpUdpChecksum(srcIP, dstIP, PROTO_TCP, segment);
  segment[16] = (csum >>> 8) & 0xff;
  segment[17] = csum & 0xff;
  return segment;
}

function udpSegment(srcIP: Uint8Array, dstIP: Uint8Array, srcPort: number, dstPort: number, payload: Uint8Array): Uint8Array {
  const length = 8 + payload.length;
  const headerNoChecksum = concatBytes([u16be(srcPort), u16be(dstPort), u16be(length), new Uint8Array([0, 0])]);
  const segment = concatBytes([headerNoChecksum, payload]);
  const csum = tcpUdpChecksum(srcIP, dstIP, PROTO_UDP, segment);
  // 0 means "no checksum" for UDP over IPv4 — only overwrite when the
  // computed value isn't the reserved all-zero sentinel.
  if (csum !== 0) {
    segment[6] = (csum >>> 8) & 0xff;
    segment[7] = csum & 0xff;
  }
  return segment;
}

function icmpSegment(info: NonNullable<Entry["icmpv4"]>, payload: Uint8Array): Uint8Array {
  const header = concatBytes([
    new Uint8Array([info.type, info.code]),
    new Uint8Array([0, 0]), // checksum placeholder
    concatBytes([u16be(info.id), u16be(info.seq)]),
  ]);
  const segment = concatBytes([header, payload]);
  const csum = checksum16(segment);
  segment[2] = (csum >>> 8) & 0xff;
  segment[3] = csum & 0xff;
  return segment;
}

function protocolNumber(entry: Entry): number {
  switch (entry.protocol) {
    case "dns": {
      const requestTransport = entry.request?.dns?.transport;
      if (requestTransport === "tcp") return PROTO_TCP;
      if (requestTransport === "udp") return PROTO_UDP;
      return entry.response?.dns?.transport === "tcp" ? PROTO_TCP : PROTO_UDP;
    }
    case "udp":
      return PROTO_UDP;
    case "icmp":
      return PROTO_ICMP;
    default:
      return PROTO_TCP; // http/redis/valkey/postgres/amqp/tcp all ride TCP
  }
}

const FALLBACK_MAC_A = new Uint8Array([0x02, 0, 0, 0, 0, 0x01]);
const FALLBACK_MAC_B = new Uint8Array([0x02, 0, 0, 0, 0, 0x02]);

// buildFrame assembles one Ethernet+IPv4+L4 frame for a single direction
// (client->server or server->client) of an entry's exchange.
// reqLen is the request direction's payload length, which the response frame
// needs for its ack. It is passed in rather than recomputed: the caller already
// decoded the request payload, and re-deriving it here would re-run the base64
// decode (and, for a legacy entry, the whole hexdump parse) once per response
// frame in the export.
function buildFrame(
  entry: Entry,
  direction: "req" | "resp",
  payload: Uint8Array,
  packetId: number,
  reqLen: number
): Uint8Array | null {
  const forward = direction === "req";
  const fromIP = ipv4Bytes(forward ? entry.src.ip : entry.dst.ip);
  const toIP = ipv4Bytes(forward ? entry.dst.ip : entry.src.ip);
  if (!fromIP || !toIP) return null; // IPv6 or unparseable — skip rather than emit garbage

  const srcMac = parseMac(forward ? entry.l4?.srcMac : entry.l4?.dstMac, forward ? FALLBACK_MAC_A : FALLBACK_MAC_B);
  const dstMac = parseMac(forward ? entry.l4?.dstMac : entry.l4?.srcMac, forward ? FALLBACK_MAC_B : FALLBACK_MAC_A);
  const ethernet = concatBytes([dstMac, srcMac, u16be(ETHERTYPE_IPV4)]);

  const protocol = protocolNumber(entry);
  const l4HeaderLength = protocol === PROTO_TCP ? TCP_HEADER_LENGTH : DATAGRAM_HEADER_LENGTH;
  // Trim before building headers so lengths and checksums match the emitted bytes.
  const maxPayload = Math.min(SNAPLEN - ETHERNET_HEADER_LENGTH, IPV4_MAX_LENGTH) -
    IPV4_HEADER_LENGTH - l4HeaderLength;
  payload = payload.subarray(0, maxPayload);
  const fromPort = forward ? entry.src.port : entry.dst.port;
  const toPort = forward ? entry.dst.port : entry.src.port;

  let l4Segment: Uint8Array;
  if (protocol === PROTO_TCP) {
    const seqBase = entry.l4?.seqStart ?? 0;
    const ackBase = entry.l4?.ackStart ?? 0;
    // Best-effort sequence numbers: the response ack advances by the
    // request's payload length. Real per-direction seq/ack tracking isn't
    // available per-entry, so this is an approximation, not a real capture.
    const seq = forward ? seqBase : ackBase;
    const ack = forward ? ackBase : seqBase + Math.min(reqLen, maxPayload);
    l4Segment = tcpSegment(fromIP, toIP, fromPort, toPort, seq, ack, entry.l4?.window ?? 64240, payload);
  } else if (protocol === PROTO_UDP) {
    l4Segment = udpSegment(fromIP, toIP, fromPort, toPort, payload);
  } else {
    if (!entry.icmpv4) return null;
    l4Segment = icmpSegment(entry.icmpv4, payload);
  }

  const ip = ipv4Header(fromIP, toIP, protocol, l4Segment.length, entry.l4?.ttl ?? 64, packetId);
  return concatBytes([ethernet, ip, l4Segment]);
}

// --- pcap container ------------------------------------------------------

function globalHeader(): Uint8Array {
  return concatBytes([
    new Uint8Array([0xd4, 0xc3, 0xb2, 0xa1]), // magic, little-endian byte order
    new Uint8Array([2, 0, 4, 0]), // version 2.4
    new Uint8Array(8), // thiszone, sigfigs
    new Uint8Array([SNAPLEN & 0xff, SNAPLEN >>> 8, 0, 0]), // snaplen (LE)
    new Uint8Array([LINKTYPE_ETHERNET, 0, 0, 0]),
  ]);
}

function recordHeader(tsSec: number, tsUsec: number, len: number): Uint8Array {
  const le32 = (v: number) => new Uint8Array([v & 0xff, (v >>> 8) & 0xff, (v >>> 16) & 0xff, (v >>> 24) & 0xff]);
  return concatBytes([le32(tsSec), le32(tsUsec), le32(len), le32(len)]);
}

// entriesToPcap synthesizes a classic (non-pcapng) .pcap file: one frame per
// request/response side that has a body, in timestamp order. Entries without
// a parseable IPv4 src/dst on the relevant side are silently omitted.
export function entriesToPcap(entries: Entry[]): Uint8Array {
  const chunks: Uint8Array[] = [globalHeader()];
  let packetId = 0;

  const records: { entry: Entry; direction: "req" | "resp"; timestamp: number; order: number }[] = [];
  for (const entry of entries) {
    if (entry.protocol === "cilium" || (entry.protocol === "icmp" && !entry.icmpv4)) continue;
    const baseMs = Date.parse(entry.timestamp);
    if (Number.isNaN(baseMs)) continue;
    records.push({ entry, direction: "req", timestamp: baseMs, order: records.length });
    records.push({ entry, direction: "resp", timestamp: baseMs + Math.max(entry.elapsedMs, 0), order: records.length });
  }
  records.sort((a, b) => a.timestamp - b.timestamp || a.order - b.order);
  for (const record of records) {
    const { entry, direction, timestamp } = record;
    const reqBytes = directionPayload(entry, true);
    const payload = direction === "req" ? reqBytes : directionPayload(entry, false);
    if (payload.length > 0 || (direction === "req" && entry.protocol === "icmp")) {
      const frame = buildFrame(entry, direction, payload, ++packetId, reqBytes.length);
      if (frame) {
        const tsSec = Math.floor(timestamp / 1000);
        const tsUsec = (timestamp % 1000) * 1000;
        chunks.push(recordHeader(tsSec, tsUsec, frame.length), frame);
      }
    }
  }

  return concatBytes(chunks);
}
