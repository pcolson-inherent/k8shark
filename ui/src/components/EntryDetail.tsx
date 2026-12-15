import { hasMeasuredLatency } from "../entryLatency";
import { ExplainError } from "./ExplainError";
import type { KeyboardEvent, PointerEvent as ReactPointerEvent, ReactNode } from "react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { findingText } from "../finding";
import { incidentLink } from "../query";
import { ClipboardButton } from "./ClipboardButton";
import { Modal } from "./Modal";
import { curlCommand } from "../curl";
import { conversationClause, endpointSideClause, iflString, socketPairClause } from "../iflClause";
import { rawBytes, renderHexDump } from "../rawView";
import { useEntryDetail } from "../useEntryDetail";
import type { Entry, KafkaDetail, L4Info, Payload, PGColumn, PolicyRef, PolicyVerdict, RawView } from "../types";
import { policyKey, policyDecision } from "../policy";
import { PROTO_COLORS, UNKNOWN_PROTO_COLOR } from "../constants";
import "./traffic-detail.css";

type TabId = "overview" | "request" | "response" | "headers" | "body" | "raw" | "l4";

// UI-11: the detail panel width is user-resizable and persisted, like the
// column selection (VISIBLE_COLUMNS_KEY). DEFAULT matches the old fixed width.
const DETAIL_WIDTH_KEY = "k8shark.detailWidth";
const DETAIL_WIDTH_DEFAULT = 440;
const DETAIL_WIDTH_MIN = 320;

function detailWidthMax(): number {
  return Math.round((typeof window !== "undefined" ? window.innerWidth : 1200) * 0.7);
}

function clampDetailWidth(w: number): number {
  return Math.max(DETAIL_WIDTH_MIN, Math.min(w, detailWidthMax()));
}

// usePanelWidth holds the persisted, drag-resizable panel width. The returned
// onResizeStart drives a pointer-capture drag on the panel's left edge (drag
// left = wider); onReset restores the default (bound to a double-click).
function usePanelWidth(): {
  width: number;
  onResizeStart: (e: ReactPointerEvent) => void;
  onReset: () => void;
} {
  const [width, setWidth] = useState<number>(() => {
    try {
      const parsed = Number(localStorage.getItem(DETAIL_WIDTH_KEY) ?? NaN);
      if (Number.isFinite(parsed)) return clampDetailWidth(parsed);
    } catch {
      // Storage may be disabled.
    }
    return DETAIL_WIDTH_DEFAULT;
  });

  const persist = useCallback((w: number) => {
    setWidth(w);
    try {
      localStorage.setItem(DETAIL_WIDTH_KEY, String(w));
    } catch {
      // storage unavailable (private mode / quota) — keep the in-memory width
    }
  }, []);

  const onResizeStart = useCallback(
    (e: ReactPointerEvent) => {
      e.preventDefault();
      const startX = e.clientX;
      const startWidth = width;
      const target = e.currentTarget as HTMLElement;
      target.setPointerCapture?.(e.pointerId);
      const onMove = (ev: PointerEvent) => persist(clampDetailWidth(startWidth + (startX - ev.clientX)));
      const onUp = (ev: PointerEvent) => {
        target.releasePointerCapture?.(ev.pointerId);
        target.removeEventListener("pointermove", onMove);
        target.removeEventListener("pointerup", onUp);
      };
      target.addEventListener("pointermove", onMove);
      target.addEventListener("pointerup", onUp);
    },
    [width, persist]
  );

  const onReset = useCallback(() => persist(DETAIL_WIDTH_DEFAULT), [persist]);

  return { width, onResizeStart, onReset };
}

export function EntryDetail({
  entry: listed,
  onClose,
  onApply,
  onOpenTrace,
  focusOnOpen = true,
}: {
  entry: Entry;
  onClose: () => void;
  onApply?: (clause: string) => void;
  onOpenTrace?: (clause: string) => void;
  focusOnOpen?: boolean;
}) {
  // A live row is shown at once; headers, bodies and raw bytes follow.
  const { entry, state, retry } = useEntryDetail(listed);
  const code = entry.response.statusCode || entry.statusCode;
  const explainable = entry.protocol === "http" && entry.pairing !== "unpaired-request" && code >= 500 && code < 600;
  const tabs = useMemo(() => visibleTabs(entry), [entry]);
  const [tab, setTab] = useState<TabId>("overview");
  const [findingId, setFindingId] = useState<string>();
  const tabRefs = useRef<Partial<Record<TabId, HTMLButtonElement | null>>>({});
  const { width, onResizeStart, onReset } = usePanelWidth();
  const closeRef = useRef<HTMLButtonElement>(null);
  useEffect(() => { if (focusOnOpen) closeRef.current?.focus(); }, [focusOnOpen, entry.id]);

  // A new entry starts on Overview. A detail update to the same entry keeps the tab.
  const [previousId, setPreviousId] = useState(entry.id);
  if (entry.id !== previousId) {
    setPreviousId(entry.id);
    setTab("overview");
  }
  const active = tabs.includes(tab) ? tab : "overview";
  const finding = findingId === entry.id ? findingText(entry, incidentLink("", entry.id).href) : "";

  // Standard tablist keyboard behavior: arrow keys move (and activate, since
  // these are simple "select on move" tabs), Home/End jump to the ends.
  const onTabKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    const idx = tabs.indexOf(active);
    let next: number;
    if (e.key === "ArrowRight") next = (idx + 1) % tabs.length;
    else if (e.key === "ArrowLeft") next = (idx - 1 + tabs.length) % tabs.length;
    else if (e.key === "Home") next = 0;
    else if (e.key === "End") next = tabs.length - 1;
    else return;
    e.preventDefault();
    const nextTab = tabs[next];
    setTab(nextTab);
    tabRefs.current[nextTab]?.focus();
  };

  const socketPair = socketPairClause(entry.src, entry.dst);
  const grpc = entry.http2?.grpc;
  return (
    <aside className="detail" style={{ width }}>
      <div
        className="detail-resize"
        onPointerDown={onResizeStart}
        onDoubleClick={onReset}
        role="separator"
        aria-orientation="vertical"
        aria-label="resize detail panel (double-click to reset)"
        title="drag to resize · double-click to reset"
      />
      <div className="detail-head">
        <span
          className="proto-badge big"
          style={{ background: PROTO_COLORS[entry.protocol] ?? UNKNOWN_PROTO_COLOR }}
        >
          {entry.protocol}
        </span>
        {entry.pairing && (
          <span className="pairing-badge" title={entry.pairingReason}>
            {entry.pairing === "unpaired-request" ? "unpaired request" : "unpaired response"}
          </span>
        )}
        {/* Status + latency live in the head as chips (was two .detail-meta
            rows); the amqp broker events carry no meaningful latency. */}
        <span className={`code st-${entry.status}`}>
          {entry.statusCode || entry.status || (entry.protocol === "kafka" ? "unknown" : "—")}
        </span>
        {entry.protocol !== "amqp" && (
          <span className="detail-lat">
            {hasMeasuredLatency(entry) ? `${entry.elapsedMs} ms` : "—"}
          </span>
        )}
        <span className="detail-title mono">
          {entry.pairing === "unpaired-response" ? entry.response.summary : entry.request.summary}
        </span>
        <div className="detail-actions">
          {entry.protocol === "http" && !entry.http2 && entry.pairing !== "unpaired-response" && (
            <CurlButton entry={entry} disabled={!!entry.compact} />
          )}
          <button type="button" className="toggle" disabled={state === "loading"} onClick={() => setFindingId(entry.id)}>
            Copy finding
          </button>
          <button ref={closeRef} type="button" className="icon-btn" onClick={onClose} title="close" aria-label="close">
            ✕
          </button>
        </div>
      </div>

      {state !== "full" && (
        <div className="entry-link-status">
          <span role="status">
            {state === "loading" && "Loading headers and bodies…"}
            {state === "missing" && (entry.compact
              ? "Entry no longer retained by the hub. Showing its summary row; headers, bodies and raw bytes are gone."
              : "Entry no longer retained by the hub. Showing the last loaded detail.")}
            {state === "failed" && (entry.compact
              ? "Could not load the full entry. Showing its summary row."
              : "Could not refresh the entry. Showing the last loaded detail.")}
          </span>
          {state === "failed" && <button type="button" className="toggle" onClick={retry}>Retry</button>}
        </div>
      )}

      {explainable && state !== "missing" && <ExplainError key={entry.id} id={entry.id} />}

      {finding && (
        <Modal titleId="finding-title" className="finding-dialog" onClose={() => setFindingId(undefined)}>
          <div className="compare-head">
            <h2 id="finding-title" className="compare-title">Finding preview</h2>
            <button type="button" className="icon-btn" onClick={() => setFindingId(undefined)} aria-label="Close finding preview">✕</button>
          </div>
          <pre className="mono finding-preview">{finding}</pre>
          <div className="finding-actions">
            <ClipboardButton label="Copy to clipboard" text={finding} />
          </div>
        </Modal>
      )}

      <div className="detail-meta">
        <Meta k="node" v={entry.node} sub={entry.nodeIp} />
        <Meta k="time" v={new Date(entry.timestamp).toLocaleString([], { hour12: false })} />
        {entry.appsec && (
          <Meta
            k="AppSec"
            v={`${entry.appsec.action}${entry.appsec.httpStatus ? ` (HTTP ${entry.appsec.httpStatus})` : ""}`}
            sub={`Detection only · ${new Date(entry.appsec.checkedAt).toLocaleString()}`}
          />
        )}
        {entry.pairingReason && <Meta k="pairing" v={entry.pairingReason} />}
      </div>

      {entry.traceId && (
        <div className="detail-meta detail-trace">
          <Meta k="trace" v={entry.traceId} />
          {onOpenTrace && (
            <button type="button" className="toggle"
              onClick={() => onOpenTrace(`trace.id == ${iflString(entry.traceId!)}`)}
              title="Search the whole retained history for this trace"
            >
              Open whole trace
            </button>
          )}
        </div>
      )}

      {entry.policy && <PolicySection pv={entry.policy} onApply={onApply} />}

      <div className="detail-flow">
        <EndpointCard title="source" ep={entry.src} />
        <span className="arrow" aria-hidden="true">→</span>
        <EndpointCard title="destination" ep={entry.dst} />
      </div>
      {onApply && (
        <div className="detail-pivots" role="group" aria-label="Filter this flow">
          <button type="button" className="toggle" onClick={() => onApply(endpointSideClause("src", entry.src))}>Filter to source</button>
          <button type="button" className="toggle" onClick={() => onApply(endpointSideClause("dst", entry.dst))}>Filter to destination</button>
          <button type="button" className="toggle" onClick={() => onApply(conversationClause(entry.src, entry.dst))}>Follow this pair</button>
          {socketPair && <button type="button" className="toggle" onClick={() => onApply(socketPair)}>Follow IPs and ports</button>}
        </div>
      )}

      {grpc && onApply && (
        <div className="detail-pivots" role="group" aria-label="Filter gRPC calls">
          {grpc.service && <button type="button" className="toggle"
            onClick={() => onApply(`grpc.service == ${iflString(grpc.service!)}`)}>Filter gRPC service</button>}
          {grpc.method && <button type="button" className="toggle"
            onClick={() => onApply(`grpc.method == ${iflString(grpc.method!)}`)}>Filter gRPC method</button>}
          {grpc.status !== undefined && <button type="button" className="toggle"
            onClick={() => onApply(`grpc.status == ${grpc.status}`)}>Filter gRPC status {grpc.status}</button>}
        </div>
      )}

      <div className="tabs" role="tablist" aria-label="entry detail sections" onKeyDown={onTabKeyDown}>
        {tabs.map((t) => (
          <button
            key={t}
            ref={(el) => {
              tabRefs.current[t] = el;
            }}
            id={`tab-${t}`}
            role="tab"
            aria-selected={t === active}
            aria-controls={`tabpanel-${t}`}
            tabIndex={t === active ? 0 : -1}
            className={`tab${t === active ? " active" : ""}`}
            onClick={() => setTab(t)}
          >
            {t}
          </button>
        ))}
      </div>

      <div className="tab-body" role="tabpanel" id={`tabpanel-${active}`} aria-labelledby={`tab-${active}`}>
        {active === "overview" && <OverviewTab entry={entry} />}
        {active === "request" && <MessageTab p={entry.request} protocol={entry.protocol} side="request" />}
        {active === "response" && <MessageTab p={entry.response} protocol={entry.protocol} side="response" />}
        {active === "headers" && <HeadersTab entry={entry} />}
        {active === "body" && <BodyTab entry={entry} />}
        {active === "raw" && <RawTab entry={entry} />}
        {active === "l4" && entry.l4 && <L4Tab l4={entry.l4} />}
      </div>
    </aside>
  );
}

// --- tab visibility ---------------------------------------------------------

function visibleTabs(e: Entry): TabId[] {
  const tabs: TabId[] = ["overview", "request", "response"];
  const isHTTP = e.protocol === "http";
  if (isHTTP && (hasHeaders(e.request) || hasHeaders(e.response))) tabs.push("headers");
  if (hasBodyDetail(e.request) || hasBodyDetail(e.response)) tabs.push("body");
  if (e.request.raw || e.response.raw) tabs.push("raw");
  if (e.l4) tabs.push("l4");
  return tabs;
}

const hasHeaders = (p: Payload) => !!p.headers && Object.keys(p.headers).length > 0;
const hasBodyDetail = (p: Payload) => !!p.body ||
  (p.http?.bodyState !== undefined && (p.http.bodyState !== "complete" || !!p.http.observedBytes));

const httpBodyLabels = {
  complete: "complete",
  "truncated-preview": "preview truncated",
  incomplete: "incomplete",
  open: "open",
} as const;

function HTTPBodyBadge({ p }: { p: Payload }) {
  const state = p.http?.bodyState;
  if (!state) return null;
  return <span className={`chip http-body-${state}`}>{httpBodyLabels[state]}</span>;
}

// --- Overview ---------------------------------------------------------------

function OverviewTab({ entry }: { entry: Entry }) {
  const rows: Row[] = [];
  const { protocol: proto, request: rq, response: rs } = entry;
  if (proto === "http") {
    push(rows, "method", rq.method);
    push(rows, "path", rq.path);
    push(rows, "host", rq.host);
    push(rows, "status", rs.statusCode);
    push(rows, "content-type", rs.contentType);
    if (entry.http2) {
      push(rows, "version", rq.http?.version);
      push(rows, "HTTP/2 stream", entry.http2.streamId);
      push(rows, "outcome", entry.http2.outcome);
      push(rows, "reason", entry.http2.reason);
      push(rows, "reset code", entry.http2.resetCode?.toString());
      const grpc = entry.http2.grpc;
      if (grpc) {
        push(rows, "gRPC service", grpc.service);
        push(rows, "gRPC method", grpc.method);
        push(rows, "gRPC status", grpc.status?.toString() ?? "not known");
      }
    }
  } else if (proto === "dns") {
    const dns = rs.dns ?? rq.dns;
    push(rows, "question", rq.question);
    push(rows, "type", rq.dns?.questions?.[0]?.type);
    push(rows, "answer", rs.answer);
    push(rows, "rcode", rs.dns?.rcode);
    const outcome = dns?.outcome;
    push(rows, "outcome", outcome === "no-reply" ? "no reply observed" : outcome === "nodata" ? "no data" : outcome);
    push(rows, "transport", dns?.transport);
    push(rows, "truncated (TC)", dns?.transport ? (dns.truncated ? "yes" : "no") : undefined);
  } else if (proto === "redis" || proto === "valkey") {
    push(rows, "command", rq.command);
    push(rows, "db", rq.redis?.dbIndex);
    push(rows, "reply", rs.redis?.reply);
    push(rows, "reply type", rs.redis?.replyType);
  } else if (proto === "postgres") {
    push(rows, "query", rq.query);
    push(rows, "statement", rq.postgres?.statementName);
    push(rows, "portal", rq.postgres?.portal);
    push(rows, "tag", rs.postgres?.tag);
    push(rows, "tx", rs.postgres?.txStatus);
    push(rows, "rows returned", rs.rowCount);
    push(rows, "rows affected", rs.postgres?.rowsAffected);
    push(rows, "SQLSTATE", rs.postgres?.error?.code);
  } else if (proto === "mysql") {
    push(rows, "query", rq.query);
    push(rows, "command", rq.mysql?.command);
    mysqlResponseRows(rows, rs);
  } else if (proto === "mongodb") {
    push(rows, "command", rq.mongo?.command);
    push(rows, "collection", rq.mongo?.collection);
    push(rows, "database", rq.mongo?.database);
    push(rows, "ok", rs.mongo?.ok ? "yes" : undefined);
    push(rows, "error", rs.mongo?.errmsg);
  } else if (proto === "kafka") {
    push(rows, "api", rq.kafka?.apiKey);
    push(rows, "version", rq.kafka?.apiVersion);
    push(rows, "topic", rq.kafka?.topic);
    push(rows, "client id", rq.kafka?.clientId);
    push(rows, "group id", rq.kafka?.groupId);
    kafkaResponseRows(rows, rs.kafka);
  } else if (proto === "amqp") {
    push(rows, "direction", `${entry.src.name || entry.src.ip} → ${entry.dst.name || entry.dst.ip}`);
    amqpRows(rows, rq);
  } else if (proto === "ws") {
    push(rows, "opcode", rq.wsOpcode);
    push(rows, "preview", rq.body);
    push(rows, "size", rq.size ? `${rq.size} B` : undefined);
  } else {
    push(rows, "flags", rq.flags);
    push(rows, "packets", rq.packets);
    push(rows, "bytes", rq.bytes);
  }
  return (
    <>
      <Section title="overview">
        <KV rows={rows} />
        {entry.http2 && <p>Metadata only. Headers, query strings, and message bodies are not shown.</p>}
        {rs.http?.bodyState && <div className="subhead">response body <HTTPBodyBadge p={rs} /></div>}
      </Section>
      {proto === "http" && <HTTPTiming entry={entry} />}
    </>
  );
}

function HTTPTiming({ entry }: { entry: Entry }) {
  const upload = entry.request.http?.uploadMs;
  const response = entry.response.http;
  const source = response?.timingSource ?? entry.request.http?.timingSource;
  if (!source) return null;
  if (source === "parser") {
    return <Section title="HTTP timing"><p>Parser-time estimate; packet timing unavailable.</p></Section>;
  }
  const wait = response?.finalTtfbMs;
  const download = response?.downloadMs;
  const overlap = response?.uploadOverlapMs;
  const responseStart = entry.http2 && response?.ttfbMs !== undefined
    ? response.ttfbMs
    : Math.max(0, (upload ?? 0) + (wait ?? 0) - (overlap ?? 0));
  const total = Math.max(1, upload ?? 0, responseStart + (download ?? 0));
  const rows = [
    { label: "Upload", ms: upload, start: 0 },
    { label: "Wait for final response", ms: wait, start: upload ?? 0 },
    { label: "Download", ms: download, start: responseStart },
  ];
  return (
    <Section title={source === "demo" ? "HTTP timing (simulated)" : "HTTP timing (packet capture)"}>
      {rows.map(({ label, ms, start }) => ms !== undefined && (
        <div key={label} className="http-timing-row">
          <span>{label}: {ms} ms</span>
          <div className="http-timing-track" aria-hidden="true">
            <div style={{ left: `${100 * start / total}%`, width: `${100 * ms / total}%` }} />
          </div>
        </div>
      ))}
      {overlap !== undefined && <p>Final response started {overlap} ms before upload ended.</p>}
    </Section>
  );
}

// --- Request / Response -----------------------------------------------------

function MessageTab({
  p,
  protocol,
  side,
}: {
  p: Payload;
  protocol: string;
  side: "request" | "response";
}) {
  const rows: Row[] = [];
  if (protocol === "http") {
    if (side === "request") {
      push(rows, "method", p.method);
      push(rows, "path", p.path);
      push(rows, "host", p.host);
      push(rows, "version", p.http?.version);
    } else {
      push(rows, "status", p.statusCode);
      push(rows, "version", p.http?.version);
      push(rows, "ttfb", p.http?.ttfbMs ? `${p.http.ttfbMs} ms` : undefined);
    }
    push(rows, "content-type", p.contentType);
    push(rows, "transfer encoding", p.http?.transferEncoding?.join(", "));
    if (p.http?.observedBytes !== undefined) {
      push(rows, "body bytes observed", `${p.http.observedBytes} B`);
    } else {
      push(rows, "size", p.size ? `${p.size} B` : undefined);
    }
  } else if (protocol === "postgres") {
    if (side === "request") {
      push(rows, "operation", p.postgres?.operation);
      push(rows, "query", p.query);
      push(rows, "portal", p.postgres?.portal);
    } else {
      push(rows, "tag", p.postgres?.tag);
      push(rows, "tx", p.postgres?.txStatus);
      push(rows, "rows returned", p.rowCount);
      push(rows, "rows affected", p.postgres?.rowsAffected);
    }
  } else if (protocol === "redis" || protocol === "valkey") {
    if (side === "request") {
      push(rows, "command", p.command);
      push(rows, "pipeline depth", p.redis?.pipelineDepth);
    } else {
      push(rows, "reply", p.redis?.reply);
      push(rows, "reply type", p.redis?.replyType);
      push(rows, "error kind", p.redis?.errorKind);
      push(rows, "cluster slot", p.redis?.slot);
      push(rows, "redirect target", p.redis?.redirectTarget);
    }
  } else if (protocol === "memcached") {
    push(rows, "command", p.memcached?.command);
    push(rows, "outcome", p.memcached?.outcome);
    push(rows, "requested keys", p.memcached?.keys);
    push(rows, "hits", p.memcached?.hits);
    push(rows, "value bytes", p.memcached?.valueBytes);
  } else if (protocol === "mysql") {
    if (side === "request") {
      push(rows, "query", p.query);
      push(rows, "command", p.mysql?.command);
    } else {
      mysqlResponseRows(rows, p);
    }
  } else if (protocol === "mongodb") {
    if (side === "request") {
      push(rows, "command", p.mongo?.command);
      push(rows, "collection", p.mongo?.collection);
      push(rows, "database", p.mongo?.database);
    } else {
      push(rows, "ok", p.mongo?.ok ? "yes" : undefined);
      push(rows, "error", p.mongo?.errmsg);
    }
  } else if (protocol === "kafka") {
    if (side === "request") {
      push(rows, "api", p.kafka?.apiKey);
      push(rows, "version", p.kafka?.apiVersion);
      push(rows, "topic", p.kafka?.topic);
      push(rows, "client id", p.kafka?.clientId);
      push(rows, "group id", p.kafka?.groupId);
      push(rows, "correlation id", p.kafka?.correlationId);
    } else {
      kafkaResponseRows(rows, p.kafka);
    }
  } else if (protocol === "dns" && side === "response") {
    push(rows, "rcode", p.dns?.rcode);
    push(rows, "authoritative", p.dns?.authoritative ? "yes" : undefined);
    push(rows, "recursion available", p.dns?.recursionAvailable ? "yes" : undefined);
  } else if (protocol === "amqp" && side === "request") {
    amqpRows(rows, p);
  } else if (protocol === "ws" && side === "request") {
    push(rows, "opcode", p.wsOpcode);
    push(rows, "size", p.size ? `${p.size} B` : undefined);
  }

  return (
    <Section title={side}>
      <KV rows={rows} />
      {p.http?.bodyState && <div className="subhead">body <HTTPBodyBadge p={p} /></div>}

      {p.http?.query && Object.keys(p.http.query).length > 0 && (
        <MapBlock title="query params" m={p.http.query} />
      )}
      {p.http?.trailers && <MapBlock title="trailers" m={p.http.trailers} />}
      {p.redis?.args && p.redis.args.length > 0 && <ListBlock title="args" items={p.redis.args} />}
      {p.redis?.attributes && Object.keys(p.redis.attributes).length > 0 && (
        <MapBlock title="attributes" m={p.redis.attributes} />
      )}
      {p.postgres?.params && p.postgres.params.length > 0 && (
        <ListBlock title="bind params" items={p.postgres.params} />
      )}
      {p.postgres?.columns && p.postgres.columns.length > 0 && (
        <ColumnsTable cols={p.postgres.columns} />
      )}
      {p.postgres?.results && p.postgres.results.length > 1 && (
        <ListBlock
          title={`statement results (${p.postgres.results.length} of ${p.postgres.resultCount ?? p.postgres.results.length})`}
          items={p.postgres.results.map(({ tag, rowsReturned, rowsAffected, sqlstate }) =>
            [tag || (sqlstate ? "ERROR" : "empty query"), `${rowsReturned ?? 0} returned`, `${rowsAffected ?? 0} affected`, sqlstate].filter(Boolean).join(" · ")
          )}
        />
      )}
      {p.postgres?.error && <PGErrorBlock err={p.postgres.error} />}
      {p.mysql?.results && p.mysql.results.length > 0 && (
        <ListBlock
          title={`results (${p.mysql.results.length} of ${p.mysql.resultCount ?? p.mysql.results.length})`}
          items={p.mysql.results.map((result) => {
            if (result.kind === "error") return "Server error";
            if (result.kind === "ok") return `${result.rowsAffected ?? 0} rows affected`;
            const columns = result.columns?.map(({ name, type }) => `${name} (${type})`).join(", ");
            const shown = result.columns?.length ?? 0;
            const total = result.columnCount ?? shown;
            return [
              `${result.rowsReturned ?? 0} rows returned`,
              columns,
              shown < total ? `${shown} of ${total} columns shown` : undefined,
            ].filter(Boolean).join(" · ");
          })}
        />
      )}
      {p.dns?.questions && p.dns.questions.length > 0 && (
        <RecordTable title="questions" recs={p.dns.questions.map((q) => ({ name: q.name, type: q.type, data: q.class || "" }))} />
      )}
      {p.dns?.answers && p.dns.answers.length > 0 && <RecordTable title="answers" recs={p.dns.answers} />}
      {p.dns?.authority && p.dns.authority.length > 0 && (
        <RecordTable title="authority" recs={p.dns.authority} />
      )}
      {p.dns?.additional && p.dns.additional.length > 0 && (
        <RecordTable title="additional" recs={p.dns.additional} />
      )}
    </Section>
  );
}

// --- Headers ----------------------------------------------------------------

function HeadersTab({ entry }: { entry: Entry }) {
  return (
    <Section title="headers">
      {hasHeaders(entry.request) && (
        <MapBlock title="request" m={entry.request.headers!} />
      )}
      {hasHeaders(entry.response) && (
        <MapBlock title="response" m={entry.response.headers!} />
      )}
    </Section>
  );
}

// --- Body -------------------------------------------------------------------

function BodyTab({ entry }: { entry: Entry }) {
  return (
    <Section title="body">
      {hasBodyDetail(entry.request) && <BodyBlock title="request" p={entry.request} />}
      {hasBodyDetail(entry.response) && <BodyBlock title="response" p={entry.response} />}
    </Section>
  );
}

function BodyBlock({ title, p }: { title: string; p: Payload }) {
  const pretty = useMemo(() => tryPrettyJSON(p.body), [p.body]);
  const displayed = pretty ?? p.body;
  return (
    <>
      <div className="subhead">
        {title}
        <HTTPBodyBadge p={p} />
        {p.truncated && !p.http?.bodyState && <span className="chip trunc">truncated</span>}
        {displayed && <CopyButton text={displayed} label={`${title} body`} />}
      </div>
      {pretty ? (
        <pre className="body mono" dangerouslySetInnerHTML={{ __html: highlightJSON(pretty) }} />
      ) : displayed ? (
        <pre className="body mono">{p.body}</pre>
      ) : <p>No body preview available.</p>}
    </>
  );
}

// tryPrettyJSON returns a pretty-printed (2-space indent) rendering of body
// when it parses as JSON, or null otherwise (plain/truncated/non-JSON
// bodies fall back to the raw <pre> text unchanged).
function tryPrettyJSON(body: string | undefined): string | null {
  if (!body) return null;
  const trimmed = body.trim();
  // Cheap pre-filter so we don't try/catch-parse every non-JSON body (HTML,
  // plain text, binary previews, ...).
  if (!/^[[{]|^"|^-?\d|^(true|false|null)\b/.test(trimmed)) return null;
  try {
    return JSON.stringify(JSON.parse(trimmed), null, 2);
  } catch {
    return null;
  }
}

// highlightJSON does a small regex-based tokenize-and-wrap over already
// pretty-printed JSON text — dependency-free, matching the app's existing
// "no charting/highlighting lib" approach (see ServiceMap.tsx). Safe against
// injection: HTML-escapes first, then only ever wraps matched substrings in
// a fixed <span class="..."> — no user-controlled markup is introduced.
function highlightJSON(json: string): string {
  const escaped = json.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  return escaped.replace(
    /("(?:\\u[a-fA-F0-9]{4}|\\[^u]|[^\\"])*"(\s*:)?|\b(?:true|false)\b|\bnull\b|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)/g,
    (match) => {
      let cls = "jn";
      if (match.startsWith('"')) cls = match.endsWith(":") ? "jk" : "js";
      else if (match === "true" || match === "false") cls = "jb";
      else if (match === "null") cls = "jz";
      return `<span class="${cls}">${match}</span>`;
    }
  );
}

// --- Raw --------------------------------------------------------------------

function RawTab({ entry }: { entry: Entry }) {
  return (
    <Section title="raw">
      {entry.request.raw && <RawBlock title="request" raw={entry.request.raw} />}
      {entry.response.raw && <RawBlock title="response" raw={entry.response.raw} />}
    </Section>
  );
}

// RawBlock renders the hexdump for one direction. The dump is built here, in
// the browser, rather than shipped pre-rendered from the worker: the text is
// ~4.94x the size of the bytes it describes, and only the one entry whose
// detail panel is open ever needs it, so rendering it worker-side meant paying
// that cost for every entry on every hop. useMemo keeps it to once per raw
// sample rather than once per re-render of the panel.
//
// raw.hex is still honoured for entries produced by a worker older than this
// hub, which pre-rendered the block and sent no bytes.
function RawBlock({ title, raw }: { title: string; raw: RawView }) {
  const dump = useMemo(() => (raw.data ? renderHexDump(rawBytes(raw)) : (raw.hex ?? "")), [raw]);
  return (
    <>
      <div className="subhead">
        {title} · first {raw.bytes ?? 0} B of stream
        {raw.truncated && <span className="chip trunc">truncated</span>}
        {dump && <CopyButton text={dump} label={`${title} raw hex`} />}
      </div>
      <pre className="hex">{dump}</pre>
    </>
  );
}

// --- L4 ---------------------------------------------------------------------

function L4Tab({ l4 }: { l4: L4Info }) {
  const rows: Row[] = [];
  push(rows, "src mac", l4.srcMac);
  push(rows, "dst mac", l4.dstMac);
  push(rows, "ip version", l4.ipVersion);
  push(rows, "ttl", l4.ttl);
  push(rows, "ip flags", l4.ipFlags);
  push(rows, "client flags", l4.clientTcpFlags);
  push(rows, "server flags", l4.serverTcpFlags);
  push(rows, "seq start", l4.seqStart);
  push(rows, "ack start", l4.ackStart);
  push(rows, "window", l4.window);
  push(rows, "mss", l4.mss);
  push(rows, "rtt", l4.rttMs ? `${l4.rttMs} ms` : undefined);
  push(rows, "retransmits", l4.retransmits);
  push(rows, "duration", l4.durationMs ? `${l4.durationMs} ms` : undefined);
  push(rows, "client bytes", l4.clientBytes);
  push(rows, "server bytes", l4.serverBytes);
  push(rows, "client packets", l4.clientPackets);
  push(rows, "server packets", l4.serverPackets);
  if (l4.tls) {
    push(rows, "tls sni", l4.tls.sni);
    push(rows, "tls alpn", l4.tls.alpn);
    push(rows, "tls version", l4.tls.version);
    push(rows, "tls cipher", l4.tls.cipher);
  }
  return (
    <Section title="l4">
      <KV rows={rows} />
      {l4.headerHex && (
        <>
          <div className="subhead">header</div>
          <pre className="hex">{l4.headerHex}</pre>
        </>
      )}
    </Section>
  );
}

// --- shared building blocks --------------------------------------------------

type Row = [string, string];

function mysqlResponseRows(rows: Row[], payload: Payload) {
  const d = payload.mysql;
  if (d?.resultState) {
    push(rows, "result state", d.resultState === "partial" ? "partial capture" : d.resultState);
    if (d.resultCount) {
      push(rows, "rows returned", String(d.rowsReturned ?? 0));
      push(rows, "rows affected", String(d.rowsAffected ?? 0));
    }
  } else {
    push(rows, "rows", payload.rowCount);
  }
  push(rows, "SQLSTATE", d?.sqlstate);
  push(rows, "error code", d?.errorCode);
  push(rows, "error", d?.errorMessage);
}

function kafkaResponseRows(rows: Row[], k: KafkaDetail | undefined) {
  push(rows, "decode state", k?.decodeState);
  push(rows, "error code", k?.errorCode?.toString() ?? (k?.decodeState === "decoded" ? "0" : undefined));
  push(rows, "error topic", k?.errorTopic);
  push(rows, "error partition", k?.errorPartition?.toString());
}

function amqpRows(rows: Row[], p: Payload) {
  const a = p.amqp;
  push(rows, "class", p.class);
  push(rows, "method", p.method);
  push(rows, "exchange", p.exchange);
  push(rows, "routing key", p.routingKey);
  push(rows, "queue", p.queue);
  push(rows, "channel", a?.channel?.toString());
  push(rows, "delivery tag", a?.deliveryTag ?? p.deliveryTag);
  if (a?.multiple !== undefined || (p.method === "Reject" && a?.requeue !== undefined)) {
    push(rows, "scope", a?.multiple
      ? a.deliveryTag === "0" ? "all outstanding tags" : "all through this tag"
      : "this tag only");
  }
  push(rows, "requeue", a?.requeue?.toString());
  push(rows, "redelivered", a?.redelivered?.toString());
}

function push(rows: Row[], k: string, v: string | number | undefined) {
  if (v === undefined || v === null || v === "" || v === 0) return;
  rows.push([k, String(v)]);
}

function KV({ rows }: { rows: Row[] }) {
  if (rows.length === 0) return <div className="empty-note">no data</div>;
  return (
    <table className="kv">
      <tbody>
        {rows.map(([k, v]) => (
          <tr key={k}>
            <td className="kv-k">{k}</td>
            <td className="kv-v mono">{v}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function MapBlock({ title, m }: { title: string; m: Record<string, string> }) {
  return (
    <>
      <div className="subhead">
        {title}
        <CopyButton text={Object.entries(m).map(([k, v]) => `${k}: ${v}`).join("\n")} label={title} />
      </div>
      <table className="kv">
        <tbody>
          {Object.entries(m).map(([k, v]) => (
            <tr key={k}>
              <td className="kv-k">{k}</td>
              <td className="kv-v mono">{v}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </>
  );
}

function ListBlock({ title, items }: { title: string; items: string[] }) {
  return (
    <>
      <div className="subhead">{title}</div>
      <ol className="arglist mono">
        {items.map((it, i) => (
          <li key={i}>{it}</li>
        ))}
      </ol>
    </>
  );
}

function ColumnsTable({ cols }: { cols: PGColumn[] }) {
  return (
    <>
      <div className="subhead">columns</div>
      <table className="kv">
        <tbody>
          {cols.map((c, i) => (
            <tr key={i}>
              <td className="kv-k">{c.name}</td>
              <td className="kv-v mono">{c.type || (c.typeOid ? `oid ${c.typeOid}` : "")}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </>
  );
}

function RecordTable({ title, recs }: { title: string; recs: Array<{ name: string; type: string; ttl?: number; data: string }> }) {
  return (
    <>
      <div className="subhead">{title}</div>
      <table className="kv rec">
        <tbody>
          {recs.map((r, i) => (
            <tr key={i}>
              <td className="kv-k mono">{r.type}</td>
              <td className="kv-v mono">
                {r.name}
                {r.data ? ` → ${r.data}` : ""}
                {r.type !== "OPT" && r.ttl != null ? ` (ttl ${r.ttl})` : ""}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </>
  );
}

function PGErrorBlock({ err }: { err: NonNullable<Payload["postgres"]>["error"] }) {
  if (!err) return null;
  const rows: Row[] = [];
  push(rows, "severity", err.severity);
  push(rows, "code", err.code);
  push(rows, "message", err.message);
  push(rows, "detail", err.detail);
  push(rows, "hint", err.hint);
  push(rows, "where", err.where);
  return (
    <>
      <div className="subhead">error</div>
      <KV rows={rows} />
    </>
  );
}

// The Cilium verdict of a Hubble event: what Cilium did and which policy
// decided it, each policy a pivot to every flow it decided.
function PolicySection({ pv, onApply }: { pv: PolicyVerdict; onApply?: (clause: string) => void }) {
  const rows: Row[] = [];
  push(rows, "verdict", pv.verdict);
  push(rows, "direction", pv.direction);
  push(rows, "event", pv.event);
  push(rows, "match", pv.matchType);
  push(rows, "drop reason", pv.dropReason);
  push(rows, "transport", pv.l4);
  const refs: [string, PolicyRef][] = [
    ...(pv.allowedBy ?? []).map((r): [string, PolicyRef] => ["allowed by", r]),
    ...(pv.deniedBy ?? []).map((r): [string, PolicyRef] => ["denied by", r]),
  ];
  return (
    <Section title="cilium policy">
      <KV rows={rows} />
      {refs.length === 0 && pv.dropReason === "POLICY_DENIED" && (
        <div className="empty-note">no rule allows this flow (default deny once a policy selects the endpoint)</div>
      )}
      {refs.length > 0 && (
        <ul className="policy-refs">
          {refs.map(([label, r]) => (
            <li key={label + policyKey(r)}>
              <span className="policy-ref-label">{label}</span>{" "}
              <span className="mono">{policyKey(r)}</span>
              {r.kind && <span className="policy-kind"> {r.kind}</span>}
              {onApply && (
                <button
                  type="button"
                  className="toggle"
                  onClick={() => onApply(policyDecision(policyKey(r), r.kind))}
                  title="show every flow this policy decided"
                >
                  flows
                </button>
              )}
            </li>
          ))}
        </ul>
      )}
    </Section>
  );
}

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div className="section">
      <div className="section-title">{title}</div>
      {children}
    </div>
  );
}

function EndpointCard({ title, ep }: { title: string; ep: Entry["src"] }) {
  return (
    <div className="ep-card">
      <div className="ep-title">{title}</div>
      <div className="ep-name mono">{ep.name || ep.ip}</div>
      <div className="ep-sub mono">
        {ep.namespace ? `${ep.namespace} · ` : ""}
        {ep.ip}:{ep.port}
      </div>
    </div>
  );
}

function Meta({ k, v, sub }: { k: string; v: string; sub?: string }) {
  return (
    <div className="meta-item">
      <span className="meta-k">{k}</span>
      <span className="meta-v mono">{v}</span>
      {sub && <span className="meta-v-sub mono">{sub}</span>}
    </div>
  );
}

// curl needs the headers and body, so it stays disabled on a summary row.
function CurlButton({ entry, disabled }: { entry: Entry; disabled: boolean }) {
  const [copied, setCopied] = useState(false);
  const onClick = async () => {
    try {
      await navigator.clipboard.writeText(curlCommand(entry));
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      // Clipboard API unavailable or permission denied — nothing to recover.
    }
  };
  return (
    <button
      type="button"
      className="toggle"
      onClick={onClick}
      disabled={disabled}
      title={disabled ? "copy as curl needs the full entry" : "copy this request as a curl command"}
      aria-label="copy this request as a curl command"
    >
      {copied ? "✓ copied" : "curl"}
      <span className="sr-only" aria-live="polite">
        {copied ? "copied to clipboard" : ""}
      </span>
    </button>
  );
}

function CopyButton({ text, label }: { text: string; label: string }) {
  const [copied, setCopied] = useState(false);
  const onClick = async () => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      // Clipboard API unavailable or permission denied — nothing to recover.
    }
  };
  return (
    <button
      type="button"
      className="icon-btn copy-btn"
      onClick={onClick}
      title={`copy ${label}`}
      aria-label={`copy ${label}`}
    >
      {copied ? "✓" : "⧉"}
      <span className="sr-only" aria-live="polite">
        {copied ? "copied to clipboard" : ""}
      </span>
    </button>
  );
}
