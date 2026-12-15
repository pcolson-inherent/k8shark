import { memo, useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import type { Entry, Endpoint } from "../types";
import { hasMeasuredLatency } from "../entryLatency";
import type { HistoricalRange } from "../query";
import { useGraph, type GraphRank } from "../useGraph";
import { GraphEdges } from "./GraphEdges";
import { EmptyState } from "./ui/EmptyState";
import { LoadingState } from "./ui/LoadingState";
import { Notice } from "./ui/Notice";

interface Node {
  id: string;
  label: string;
  ns: string;
  x: number;
  y: number;
  inCount: number;
  outCount: number;
  errIn: number;
}
interface Edge {
  from: string;
  to: string;
  count: number;
  errors: number;
  totalLatencyMs?: number;
  latencySamples?: number;
  p95Ms?: number;
}

interface Tooltip {
  x: number;
  y: number;
  title: string;
  rows: Array<[string, string]>;
}

const WINDOW_OPTIONS = [200, 500, 800, 1500, 3000] as const;
const VB_DEFAULT = { x: 0, y: 0, w: 960, h: 640 };
const NODE_R = 22;

// How often the graph is re-aggregated from the live buffer. The map is a
// rolling aggregate over the last 200–3000 entries: at live rates its shape
// cannot change meaningfully between animation frames, but `entries` gets a
// brand-new identity on every rAF flush from useHub. Keying the graph memo on
// that array re-walked the whole window and reconciled every SVG element 60
// times a second (~48k entry-iterations/s at the 800-entry default) — enough
// to peg a core with the map view open. Sample the latest committed entries
// on a slow tick and build the graph from that snapshot.
const REBUILD_INTERVAL_MS = 500;

function nodeId(ep: Endpoint): string {
  const label = ep.workload || ep.name || ep.ip;
  return label && ep.namespace ? `${ep.namespace}/${label}` : label;
}

// Keep the overview's rolling window on the client. A nested map avoids
// allocating compound keys in the per-entry loop.
function buildOverview(entries: Entry[], window: number): Edge[] {
  const edgeMap = new Map<string, Map<string, Edge>>();
  const count = Math.min(entries.length, window);
  for (let i = 0; i < count; i++) {
    const e = entries[i];
    const from = nodeId(e.src);
    const to = nodeId(e.dst);
    if (!from || !to) continue;
    let outEdges = edgeMap.get(from);
    if (!outEdges) {
      outEdges = new Map();
      edgeMap.set(from, outEdges);
    }
    let edge = outEdges.get(to);
    if (!edge) {
      edge = { from, to, count: 0, errors: 0, totalLatencyMs: 0, latencySamples: 0 };
      outEdges.set(to, edge);
    }
    edge.count++;
    if (hasMeasuredLatency(e)) {
      edge.totalLatencyMs! += e.elapsedMs;
      edge.latencySamples!++;
    }
    if (e.status === "error") edge.errors++;
  }

  return [...edgeMap.values()].flatMap((edges) => [...edges.values()]);
}

function layoutGraph(edges: Edge[], focus: string) {
  const nodes = new Map<string, Node>();
  const touch = (id: string) => {
    let node = nodes.get(id);
    if (!node) {
      const slash = id.indexOf("/");
      const ns = slash < 0 ? "" : id.slice(0, slash);
      const label = ns && !focus ? `${id.slice(slash + 1)}.${ns}` : id;
      node = { id, label, ns, x: 0, y: 0, inCount: 0, outCount: 0, errIn: 0 };
      nodes.set(id, node);
    }
    return node;
  };
  let maxCount = 1;
  for (const edge of edges) {
    touch(edge.from).outCount += edge.count;
    const dst = touch(edge.to);
    dst.inCount += edge.count;
    dst.errIn += edge.errors;
    maxCount = Math.max(maxCount, edge.count);
  }

  const sorted = [...nodes.values()].sort((a, b) => a.ns.localeCompare(b.ns) || a.id.localeCompare(b.id));
  const neighbors = sorted.filter((n) => n.id !== focus);
  const radius = Math.min(280, 100 + neighbors.length * 14);
  neighbors.forEach((node, i) => {
    const angle = (i / neighbors.length) * Math.PI * 2 - Math.PI / 2;
    node.x = 480 + radius * Math.cos(angle);
    node.y = 320 + radius * Math.sin(angle);
  });
  const center = nodes.get(focus);
  if (center) {
    center.x = 480;
    center.y = 320;
  }
  return { nodes: sorted, pos: nodes, maxCount };
}

// The map keeps namespace identity stable across live updates, but the actual
// hue belongs to the theme so light mode does not inherit a dark-only palette.
const NS_COLORS = [
  "var(--ns-1)",
  "var(--ns-2)",
  "var(--ns-3)",
  "var(--ns-4)",
  "var(--ns-5)",
  "var(--ns-6)",
];
function nsColor(ns: string): string {
  let h = 0;
  for (let i = 0; i < ns.length; i++) h = (h * 31 + ns.charCodeAt(i)) & 0xffff;
  return NS_COLORS[h % NS_COLORS.length];
}

// Self-call loop: a small arc bulging above the node, since a straight line
// from a point to itself renders as nothing.
function loopPath(x: number, y: number): string {
  return `M ${x - NODE_R * 0.7} ${y - NODE_R * 0.7} C ${x - NODE_R * 2.4} ${y - NODE_R * 2.8}, ${
    x + NODE_R * 2.4
  } ${y - NODE_R * 2.8}, ${x + NODE_R * 0.7} ${y - NODE_R * 0.7}`;
}

export function ServiceMap({
  entries,
  filter = "",
  range = null,
  focus = "",
  onFocus,
  onApply,
}: {
  entries: Entry[];
  filter?: string;
  range?: HistoricalRange | null;
  focus?: string;
  onFocus?: (node: string) => void;
  onApply?: (clause: string) => void;
}) {
  const fixedRange = range !== null;
  const [windowSize, setWindowSize] = useState<number>(800);
  const [rank, setRank] = useState<GraphRank>("volume");
  const { result, retry } = useGraph(focus, filter, range, rank);

  const liveOverview = !fixedRange && !focus;
  const [liveEntries, setLiveEntries] = useState(entries);
  const [snapshotScope, setSnapshotScope] = useState({ liveOverview, filter });
  if (liveOverview !== snapshotScope.liveOverview || filter !== snapshotScope.filter ||
      (liveOverview && entries.length === 0 && liveEntries.length !== 0)) {
    setSnapshotScope({ liveOverview, filter });
    if (liveOverview) setLiveEntries(entries);
  }

  const entriesRef = useRef(entries);
  useLayoutEffect(() => { entriesRef.current = entries; }, [entries]);
  useEffect(() => {
    if (!liveOverview) return;
    const id = setInterval(() => setLiveEntries(entriesRef.current), REBUILD_INTERVAL_MS);
    return () => clearInterval(id);
  }, [liveOverview]);

  const overviewEntries = focus ? null : fixedRange ? entries : liveEntries;
  const serverEdges = result?.data?.edges;
  const { nodes, edges, pos, maxCount } = useMemo(() => {
    const edges = overviewEntries
      ? buildOverview(overviewEntries, fixedRange ? overviewEntries.length : windowSize)
      : (serverEdges ?? []).map(({ src, dst, count, errors, p95Ms, latencySamples }) => ({ from: src, to: dst, count, errors, p95Ms, latencySamples }));
    return { edges, ...layoutGraph(edges, focus) };
  }, [overviewEntries, fixedRange, windowSize, focus, serverEdges]);

  const nsList = useMemo(() => [...new Set(nodes.map((n) => n.ns))].sort(), [nodes]);

  const [vb, setVb] = useState(VB_DEFAULT);
  const [hover, setHover] = useState<Tooltip | null>(null);
  const svgRef = useRef<SVGSVGElement>(null);
  const wrapRef = useRef<HTMLDivElement>(null);
  const dragRef = useRef<{ x: number; y: number } | null>(null);
  const rankRef = useRef<HTMLSelectElement>(null);
  const mapRef = useRef<HTMLDivElement>(null);
  const moveFocus = useRef(false);

  useEffect(() => {
    if (!moveFocus.current) return;
    moveFocus.current = false;
    (focus ? rankRef.current : mapRef.current)?.focus();
  }, [focus]);

  const focusNode = useCallback((node: string) => {
    if (!onFocus || node === focus) return;
    moveFocus.current = true;
    setHover(null);
    setVb(VB_DEFAULT);
    onFocus(node);
  }, [focus, onFocus]);

  const hasNodes = nodes.length > 0;

  // Wheel-to-zoom, anchored on the cursor. Attached as a native (non-passive)
  // listener since React's synthetic onWheel is passive by default and can't
  // preventDefault (which we need to stop the page from scrolling too).
  useEffect(() => {
    const el = svgRef.current;
    if (!el) return;
    const onWheelNative = (ev: WheelEvent) => {
      ev.preventDefault();
      const rect = el.getBoundingClientRect();
      const px = (ev.clientX - rect.left) / rect.width;
      const py = (ev.clientY - rect.top) / rect.height;
      const factor = ev.deltaY > 0 ? 1.12 : 1 / 1.12;
      setVb((v) => {
        const w = Math.min(2400, Math.max(200, v.w * factor));
        const h = w * (VB_DEFAULT.h / VB_DEFAULT.w);
        const cx = v.x + px * v.w;
        const cy = v.y + py * v.h;
        return { x: cx - px * w, y: cy - py * h, w, h };
      });
    };
    el.addEventListener("wheel", onWheelNative, { passive: false });
    return () => el.removeEventListener("wheel", onWheelNative);
  }, [hasNodes]);

  const onMouseDown = (e: React.MouseEvent<SVGSVGElement>) => {
    dragRef.current = { x: e.clientX, y: e.clientY };
  };
  const onMouseMoveSvg = (e: React.MouseEvent<SVGSVGElement>) => {
    if (!dragRef.current) return;
    const rect = svgRef.current!.getBoundingClientRect();
    const dx = ((e.clientX - dragRef.current.x) * vb.w) / rect.width;
    const dy = ((e.clientY - dragRef.current.y) * vb.h) / rect.height;
    dragRef.current = { x: e.clientX, y: e.clientY };
    setVb((v) => ({ ...v, x: v.x - dx, y: v.y - dy }));
  };
  const endDrag = () => {
    dragRef.current = null;
  };

  // Stable identities so the memo() on MapEdge/MapNode holds: hovering or
  // panning re-renders this component on every mousemove, and without the memo
  // that reconciled all ~1000 edge/node elements just to move a tooltip div.
  const showTooltip = useCallback((e: React.MouseEvent, title: string, rows: Array<[string, string]>) => {
    const rect = wrapRef.current?.getBoundingClientRect();
    if (!rect) return;
    setHover({ x: e.clientX - rect.left, y: e.clientY - rect.top, title, rows });
  }, []);
  const hideTooltip = useCallback(() => setHover(null), []);

  if (!hasNodes && !focus) {
    return <div className="map-empty"><EmptyState title="No services to map"
      description={fixedRange ? "No retained traffic in this range." : "No traffic yet — the service map builds itself from live flows."} /></div>;
  }

  return (
    <div className="map-wrap" ref={mapRef} tabIndex={-1}>
      <div className="map-toolbar">
        {focus ? <>
          <strong>{focus}</strong>
          <button type="button" className="toggle" onClick={() => focusNode("")}>Clear focus</button>
          <label>
            Rank by{" "}
            <select ref={rankRef} value={rank} onChange={(event) => setRank(event.target.value as GraphRank)}>
              <option value="volume">Calls</option>
              <option value="errors">Errors</option>
              <option value="p95">p95 latency</option>
            </select>
          </label>
          {serverEdges && onApply && (
            <button type="button" className="toggle"
              onClick={() => mapRef.current?.querySelector<HTMLElement>(".map-edges")?.focus()}>
              Jump to edges
            </button>
          )}
        </> : fixedRange ? <span className="label">{entries.length} loaded entries in range</span> : <>
        <span className="label">window</span>
        <div className="view-switch">
          {WINDOW_OPTIONS.map((w) => (
            <button key={w} className={windowSize === w ? "active" : ""} onClick={() => {
              if (w === windowSize) return;
              setWindowSize(w);
              setLiveEntries(entries);
            }}>
              {w}
            </button>
          ))}
        </div>
        </>}
        <span className="map-toolbar-hint">{nodes.length} services · {edges.length} links · scroll to zoom, drag to pan</span>
        <button type="button" className="toggle" onClick={() => setVb(VB_DEFAULT)}>
          reset view
        </button>
      </div>

      {focus && result?.data && (
        <div className="map-coverage" role="status">
          {`Showing ${edges.length} of ${result.data.totalEdges} edges${result.data.truncated ? " (truncated)" : ""}.`}
        </div>
      )}
      {focus && !result && <LoadingState label="Loading dependencies…" />}
      {focus && result?.error && (
        <Notice tone={result.data ? "warn" : "err"} role="alert">
          <div className="analysis-notice-content">
            <span>{result.data ? "Graph refresh failed." : "Could not load dependencies."}</span>
            <button type="button" className="toggle" onClick={retry}>Retry</button>
          </div>
        </Notice>
      )}
      <div className={focus ? "map-content focused" : "map-content"}>
        {hasNodes && <div className="map-svg-area" ref={wrapRef}>
          <svg
            ref={svgRef}
            viewBox={`${vb.x} ${vb.y} ${vb.w} ${vb.h}`}
            className="map-svg"
            preserveAspectRatio="xMidYMid meet"
            onMouseDown={onMouseDown}
            onMouseMove={onMouseMoveSvg}
            onMouseUp={endDrag}
            onMouseLeave={endDrag}
          >
            <defs>
              <marker id="arrow" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto">
                <path d="M0,0 L8,4 L0,8 Z" fill="var(--text-faint)" />
              </marker>
              <marker id="arrow-err" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto">
                <path d="M0,0 L8,4 L0,8 Z" fill="var(--err)" />
              </marker>
            </defs>

            {edges.map((e) => {
              const a = pos.get(e.from);
              const b = pos.get(e.to);
              if (!a || !b) return null;
              return (
                <MapEdge
                  key={`${e.from}-${e.to}`}
                  edge={e}
                  a={a}
                  b={b}
                  maxCount={maxCount}
                  onShowTooltip={showTooltip}
                  onHideTooltip={hideTooltip}
                />
              );
            })}

            {nodes.map((n) => (
              <MapNode
                key={n.id}
                n={n}
                onShowTooltip={showTooltip}
                onHideTooltip={hideTooltip}
                onNodeClick={focusNode}
              />
            ))}
          </svg>

          {hover && (
            <div className="map-tooltip" style={{ left: hover.x + 14, top: hover.y + 14 }}>
              <div className="tt-title">{hover.title}</div>
              {hover.rows.map(([k, v]) => (
                <div className="tt-row" key={k}>
                  <span>{k}</span>
                  <b>{v}</b>
                </div>
              ))}
            </div>
          )}

          {nsList.length > 0 && (
            <div className="map-legend">
              {nsList.map((ns) => (
                <div className="map-legend-item" key={ns || "(none)"}>
                  <span className="map-legend-dot" style={{ background: nsColor(ns) }} />
                  {ns || "(no namespace)"}
                </div>
              ))}
            </div>
          )}
        </div>}
        {serverEdges && onApply && <GraphEdges edges={serverEdges} focus={focus} onApply={onApply} />}
      </div>
    </div>
  );
}

type ShowTooltip = (e: React.MouseEvent, title: string, rows: Array<[string, string]>) => void;

// MapEdge / MapNode are memo()'d for one reason: hovering (tooltip) and
// dragging (viewBox) re-render ServiceMap on every single mousemove, and both
// pieces of state live above the graph. Without the memo each of those
// re-renders re-created and reconciled every element in the SVG — a thousand
// of them on a busy cluster — to move one absolutely-positioned div or change
// one viewBox attribute. Their props all come from the graph memo (node/edge
// objects, both stable between rebuilds) or from useCallback'd handlers, so
// they only re-render when the graph is actually rebuilt.
const MapEdge = memo(function MapEdge({
  edge,
  a,
  b,
  maxCount,
  onShowTooltip,
  onHideTooltip,
}: {
  edge: Edge;
  a: Node;
  b: Node;
  maxCount: number;
  onShowTooltip: ShowTooltip;
  onHideTooltip: () => void;
}) {
  const err = edge.errors > 0;
  const w = 0.6 + (edge.count / maxCount) * 4;
  const latency = edge.latencySamples === 0 ? undefined : edge.p95Ms ??
    (edge.latencySamples ? Math.round((edge.totalLatencyMs ?? 0) / edge.latencySamples) : undefined);
  const rows: Array<[string, string]> = [
    ["calls", String(edge.count)],
    [edge.p95Ms === undefined ? "avg latency" : "p95 latency", latency === undefined ? "—" : `${latency} ms`],
    ["errors", String(edge.errors)],
  ];
  const tt = (ev: React.MouseEvent) => onShowTooltip(ev, `${a.label} → ${b.label}`, rows);

  if (a === b) {
    return (
      <g>
        <path
          d={loopPath(a.x, a.y)}
          fill="none"
          stroke={err ? "var(--err)" : "var(--map-edge-default)"}
          strokeWidth={w}
          strokeOpacity={0.9}
        />
        <path
          d={loopPath(a.x, a.y)}
          fill="none"
          stroke="transparent"
          strokeWidth={14}
          onMouseEnter={tt}
          onMouseMove={tt}
          onMouseLeave={onHideTooltip}
        />
        <text x={a.x} y={a.y - NODE_R * 2.5} textAnchor="middle" className="map-label map-loop-count">
          ×{edge.count}
        </text>
      </g>
    );
  }

  return (
    <g>
      <line
        x1={a.x}
        y1={a.y}
        x2={b.x}
        y2={b.y}
        stroke={err ? "var(--err)" : "var(--map-edge-default)"}
        strokeWidth={w}
        strokeOpacity={err ? 0.9 : 0.55}
        markerEnd={err ? "url(#arrow-err)" : "url(#arrow)"}
      />
      <line
        x1={a.x}
        y1={a.y}
        x2={b.x}
        y2={b.y}
        stroke="transparent"
        strokeWidth={14}
        onMouseEnter={tt}
        onMouseMove={tt}
        onMouseLeave={onHideTooltip}
      />
    </g>
  );
});

const MapNode = memo(function MapNode({
  n,
  onShowTooltip,
  onHideTooltip,
  onNodeClick,
}: {
  n: Node;
  onShowTooltip: ShowTooltip;
  onHideTooltip: () => void;
  onNodeClick: (node: string) => void;
}) {
  const errPct = n.inCount ? Math.round((n.errIn / n.inCount) * 100) : 0;
  const rows: Array<[string, string]> = [
    ["namespace", n.ns || "—"],
    ["in", String(n.inCount)],
    ["out", String(n.outCount)],
    ["errors", `${n.errIn} (${errPct}%)`],
  ];
  const tt = (ev: React.MouseEvent) => onShowTooltip(ev, n.label, rows);
  const activate = () => onNodeClick(n.id);
  // Mouse users get the rich hover tooltip; keyboard/AT users get the same
  // numbers folded into the accessible name instead, since a cursor-anchored
  // tooltip has no meaningful position on focus.
  const a11yLabel = `${n.label}, ${n.ns || "no namespace"}, ${n.inCount} in, ${n.outCount} out, ${errPct}% errors. Activate to focus on this service.`;

  return (
    <g
      className="map-node"
      role="button"
      tabIndex={0}
      aria-label={a11yLabel}
      onMouseEnter={tt}
      onMouseMove={tt}
      onMouseLeave={onHideTooltip}
      onClick={activate}
      onKeyDown={(ev) => {
        if (ev.key === "Enter" || ev.key === " ") {
          ev.preventDefault();
          activate();
        }
      }}
    >
      <circle cx={n.x} cy={n.y} r={NODE_R} fill="var(--map-node-fill)" stroke={nsColor(n.ns)} strokeWidth={2.5} />
      <text x={n.x} y={n.y + 38} textAnchor="middle" className="map-label">
        {n.label}
      </text>
    </g>
  );
});
