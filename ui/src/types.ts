// Mirrors pkg/api/types.go — keep in sync with the Go wire contract.

export type Protocol =
  | "http"
  | "dns"
  | "redis"
  | "valkey"
  | "memcached"
  | "postgres"
  | "mysql"
  | "mongodb"
  | "kafka"
  | "amqp"
  | "ws"
  | "tcp"
  | "udp"
  | "icmp"
  | "cilium";

export interface Endpoint {
  ip: string;
  port: number;
  name?: string;
  namespace?: string;
  workload?: string;
}

// --- richer per-protocol sub-objects (mirrors pkg/api/types.go, all optional) --

export interface TLSInfo {
  sni?: string;
  alpn?: string;
  version?: string;
  cipher?: string;
}

export interface L4Info {
  srcMac?: string;
  dstMac?: string;
  ipVersion?: number;
  ttl?: number;
  ipFlags?: string;
  clientTcpFlags?: string;
  serverTcpFlags?: string;
  seqStart?: number;
  ackStart?: number;
  window?: number;
  mss?: number;
  retransmits?: number;
  rttMs?: number;
  durationMs?: number;
  clientBytes?: number;
  serverBytes?: number;
  clientPackets?: number;
  serverPackets?: number;
  headerHex?: string;
  tls?: TLSInfo;
}

export interface RawView {
  /**
   * Captured bytes, base64-encoded. What current workers send: base64 costs
   * 1.33x the bytes it carries, against 4.94x for the pre-rendered `hex` block
   * below, and the dump is rendered in the browser for the one open entry
   * instead of for every entry on the wire.
   */
  data?: string;
  /**
   * Legacy pre-rendered `hexdump -C` block, still sent by a worker older than
   * its hub. Every consumer reads `data` first and falls back to parsing this.
   */
  hex?: string;
  bytes?: number;
  truncated?: boolean;
}

export type HTTPBodyState = "complete" | "truncated-preview" | "incomplete" | "open";

export interface HTTPDetail {
  version?: string;
  query?: Record<string, string>;
  contentType?: string;
  ttfbMs?: number;
  timingSource?: "capture" | "parser" | "demo";
  uploadMs?: number;
  finalTtfbMs?: number;
  downloadMs?: number;
  uploadOverlapMs?: number;
  bodyState?: HTTPBodyState;
  observedBytes?: number;
  transferEncoding?: string[];
  trailers?: Record<string, string>;
}

export interface HTTP2Detail {
  streamId: number;
  outcome: "complete" | "incomplete" | "reset" | "unknown";
  reason?: string;
  resetCode?: number;
  grpc?: { service?: string; method?: string; status?: number };
}

export interface DNSQuestion {
  name: string;
  type: string;
  class?: string;
}

export interface DNSRecord {
  name: string;
  type: string;
  ttl?: number;
  data: string;
}

export interface DNSDetail {
  id?: number;
  questions?: DNSQuestion[];
  answers?: DNSRecord[];
  authority?: DNSRecord[];
  additional?: DNSRecord[];
  rcode?: string;
  authoritative?: boolean;
  recursionAvailable?: boolean;
  outcome?: "answer" | "nxdomain" | "servfail" | "refused" | "nodata" | "no-reply" | "other";
  transport?: "udp" | "tcp";
  truncated?: boolean;
}

export interface RedisDetail {
  args?: string[];
  reply?: string;
  replyType?: string;
  dbIndex?: number;
  pipelineDepth?: number;
  attributes?: Record<string, string>;
  errorKind?: string;
  slot?: number;
  redirectTarget?: string;
}

export interface MemcachedDetail {
  command?: string;
  outcome?: string;
  keys?: number;
  hits?: number;
  valueBytes?: number;
}

export interface PGColumn {
  name: string;
  typeOid?: number;
  type?: string;
}

export interface PGError {
  severity?: string;
  code?: string;
  message?: string;
  detail?: string;
  hint?: string;
  where?: string;
}

export interface PGDetail {
  operation?: string;
  statementName?: string;
  portal?: string;
  params?: string[];
  columns?: PGColumn[];
  tag?: string;
  error?: PGError;
  txStatus?: string;
  rowsAffected?: number;
  resultCount?: number;
  results?: { tag?: string; rowsReturned?: number; rowsAffected?: number; sqlstate?: string }[];
}

export interface MySQLDetail {
  command?: string;
  errorCode?: number;
  errorMessage?: string;
  sqlstate?: string;
  resultState?: "complete" | "partial" | "error";
  resultCount?: number;
  rowsReturned?: number;
  rowsAffected?: number;
  results?: MySQLResult[];
}

export interface MySQLResult {
  kind: "rows" | "ok" | "error";
  rowsReturned?: number;
  rowsAffected?: number;
  columnCount?: number;
  columns?: { name: string; type: string }[];
}

export interface MongoDetail {
  command?: string;
  collection?: string;
  database?: string;
  ok?: boolean;
  errmsg?: string;
}

export interface KafkaDetail {
  apiKey?: string;
  apiVersion?: number;
  topic?: string;
  clientId?: string;
  groupId?: string;
  errorCode?: number;
  correlationId?: number;
  decodeState?: "decoded" | "partial" | "unknown";
  errorTopic?: string;
  errorPartition?: number;
}

export interface AMQPDetail {
  channel?: number;
  deliveryTag?: string;
  multiple?: boolean;
  requeue?: boolean;
  redelivered?: boolean;
}

export interface Payload {
  summary?: string;
  headers?: Record<string, string>;
  body?: string;
  size?: number;
  method?: string;
  path?: string;
  host?: string;
  statusCode?: number;
  question?: string;
  answer?: string;
  command?: string;
  query?: string;
  rowCount?: number;
  // AMQP
  exchange?: string;
  routingKey?: string;
  queue?: string;
  deliveryTag?: number;
  class?: string;
  amqp?: AMQPDetail;
  // WebSocket (post-101 frames)
  wsOpcode?: string;
  // L4 flows
  packets?: number;
  bytes?: number;
  flags?: string;
  // richer extras
  contentType?: string;
  truncated?: boolean;
  raw?: RawView;
  http?: HTTPDetail;
  dns?: DNSDetail;
  redis?: RedisDetail;
  memcached?: MemcachedDetail;
  postgres?: PGDetail;
  mysql?: MySQLDetail;
  mongo?: MongoDetail;
  kafka?: KafkaDetail;
}

export interface Entry {
  id: string;
  protocol: Protocol;
  timestamp: string;
  elapsedMs: number;
  latencyUnknown?: boolean;
  httpStreamRevision?: boolean;
  node: string;
  nodeIp?: string;
  src: Endpoint;
  dst: Endpoint;
  request: Payload;
  response: Payload;
  status: "success" | "warning" | "error" | "";
  statusCode: number;
  pairing?: "unpaired-request" | "unpaired-response";
  pairingReason?: string;
  oneWay?: boolean;
  directionalRaw?: boolean;
  icmpv4?: { type: number; code: number; id: number; seq: number };
  l4?: L4Info;
  seq?: number;
  // EXT-3: end-to-end correlation id (traceparent trace-id / x-request-id /
  // x-correlation-id), when the request carried one. Filter via trace.id.
  traceId?: string;
  // Cilium policy verdict, on protocol "cilium" entries streamed from Hubble.
  policy?: PolicyVerdict;
  appsec?: AppSecVerdict;
  http2?: HTTP2Detail;
  // A live-stream row: no headers, bodies, raw samples, L4 or protocol
  // sub-objects. See entryDetail.ts for the full entry.
  compact?: boolean;
  // How many late corrections (k8s identity, AppSec verdict) the hub applied;
  // of two copies with the same id and seq, the higher rev is the newer one.
  rev?: number;
}

// One revision of an entry referenced by a live batch retraction.
export interface EntryRef {
  id: string;
  seq?: number;
  rev?: number;
}

export interface AppSecVerdict {
  action: "allow" | "ban" | "captcha" | "challenge" | "other" | "error";
  httpStatus?: number;
  checkedAt: string;
}

export interface PolicyRef {
  kind?: string;
  namespace?: string;
  name: string;
}

export interface PolicyVerdict {
  verdict: string; // FORWARDED | DROPPED | AUDIT | ERROR ...
  direction?: "ingress" | "egress";
  event?: "policy-verdict" | "drop";
  matchType?: string;
  dropReason?: string;
  l4?: string;
  allowedBy?: PolicyRef[];
  deniedBy?: PolicyRef[];
}

export interface Stats {
  totalEntries: number;
  entriesPerSec: number;
  workers: number;
  byProtocol: Record<string, number>;
  byStatus: Record<string, number>;
  broadcastDropped: number;
  hubStartedAt?: string;
}

export interface StatsPoint {
  timestamp: string;
  entriesPerSec: number;
  totalEntries: number;
}

// TimelineBucket is one fixed-width slice of GET /api/timeline.
export interface TimelineBucket {
  start: string;
  entries: number;
  errors: number;
  warnings: number;
}

// GroupSummary is one row of GET /api/summary: the buffered traffic
// aggregated over one value of the group-by key (mirrors hub summary.go).
export interface GroupSummary {
  key: string;
  count: number;
  errors: number;
  warnings: number;
  protocols?: string[];
  latencySamples?: number;
  p50Ms: number;
  p95Ms: number;
  maxMs: number;
  firstSeen: string;
  lastSeen: string;
}

// WorkerInfo is one row of GET /api/workers.
export interface WorkerInfo {
  node: string;
  version?: string;
  connected: boolean;
  connectedAt: string;
  lastSeen: string;
  entries: number;
  dropped: number;
  captureLive: boolean;
  captureTls: boolean;
  capturePaused: boolean;
  ringPackets: number;
  ringDrops: number;
  flowsEvicted: number;
}

export interface Envelope {
  type: "entry" | "entryBatch" | "stats" | "hello" | "filter" | "filterError";
  // entryBatch: a correction made these stop matching this socket's filter.
  retracted?: EntryRef[];
  entry?: Entry;
  // entryBatch: several entries in one frame, oldest first — semantically the
  // same as that many "entry" frames in order (the hub coalesces the live
  // feed and history replay to cut frame count).
  entries?: Entry[];
  removedIds?: string[];
  count?: number; // entries.length, on compact batches
  captures?: number; // non-revision rows, if different from count
  replaySeqs?: number[] | null; // present on compact replay batches
  stats?: Stats;
  filter?: string;
  error?: string;
}

// --- IFL autocomplete (field catalog) ---------------------------------------
// Mirrors GET /api/fields and GET /api/fields/{field}/values.

export interface FieldValue {
  value: string;
  count: number;
}

export type FieldType = "enum" | "number" | "string" | "freetext";

export interface FieldMeta {
  name: string;
  type: FieldType;
  operators: string[];
  values?: FieldValue[];
}

export interface FieldsResponse {
  fields: FieldMeta[];
}

// GET /api/error-clusters (internal/hub/error_clusters.go).
export interface ErrorCluster {
  signature: string;
  signatureVersion: number;
  protocol: Protocol;
  dstNamespace: string;
  dstWorkload: string;
  status: "error" | "warning";
  statusCode: number;
  summary: string;
  count: number;
  baselineCount: number;
  baselineStatus: "seen" | "absent_in_retained_baseline" | "unknown";
  firstSeen: string;
  lastSeen: string;
  exampleIds: string[];
}

export interface ErrorClustersResponse {
  clusters: ErrorCluster[];
  totalClusters: number;
  truncated: boolean;
  scannedEntries: number;
  coverage: { oldestRetained: string | null; newestRetained: string | null };
}

// GET /api/traffic/diff (internal/hub/diff.go).
export interface TrafficDiffWindows {
  baseline: { since: string; until: string };
  current: { since: string; until: string };
}

export type WindowCoverage = "none" | "partial" | "full";

export interface TrafficDiffMetrics {
  count: number;
  errors: number;
  errorRate: number;
  latencySamples?: number;
  p50: number;
  p95: number;
}

export interface TrafficDiffGroup {
  key: string;
  baseline: TrafficDiffMetrics;
  current: TrafficDiffMetrics;
  delta: TrafficDiffMetrics;
  latencyDeltaUnavailable?: boolean;
  novelty: "appeared" | "disappeared" | "unknown" | "both";
}

export interface TrafficDiffResponse {
  windows: TrafficDiffWindows;
  coverage: { baseline: WindowCoverage; current: WindowCoverage };
  groups: TrafficDiffGroup[];
  totalGroups: number;
  truncated: boolean;
}
