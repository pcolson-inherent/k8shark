import { useEffect, useMemo, useState } from "react";
import type { HistoricalRange } from "../query";
import { InvestigationStatus } from "./InvestigationStatus";
import { EmptyState } from "./ui/EmptyState";
import { LoadingState } from "./ui/LoadingState";
import { Notice } from "./ui/Notice";

type Edge = {
  src: string;
  dst: string;
  via: "direct" | "ingress";
  expected: boolean;
  signals: string[];
  count: number;
  lastSeen: string;
  ciliumVerdicts: { forwarded: number; dropped: number; audit: number };
};

type Flows = {
  edges: Edge[];
  namespaces: string[];
  inventory: { ready: boolean; hosts: number; errors: string[] };
  coverage: {
    enabled: boolean;
    captureActive: boolean;
    capturedEntries: number;
    hubbleEntries: number;
    hubbleAlwaysOn: boolean;
    hubble: { enabled: boolean; connected: boolean; error?: string };
    ambiguousIngressEntries: number;
    totalEdges: number;
    retainedSince?: string;
    retainedUntil?: string;
    unexpectedForwarded: number;
    unexpectedAudit: number;
    ingressObservations: number;
  };
};

const matrixLimit = 24;
const edgeKey = (e: Edge) => `${e.src}/${e.dst}/${e.via}`;
const viaLabel = (e: Edge) => e.via === "direct" ? "Direct" : "Via ingress";

const columns = [
  { label: "Source", value: (e: Edge) => e.src },
  { label: "Destination", value: (e: Edge) => e.dst },
  { label: "Path", value: (e: Edge) => e.via },
  { label: "Expected", value: (e: Edge) => Number(e.expected) },
  { label: "Observations", value: (e: Edge) => e.count },
  { label: "Forwarded", value: (e: Edge) => e.ciliumVerdicts.forwarded },
  { label: "Dropped", value: (e: Edge) => e.ciliumVerdicts.dropped },
  { label: "Audit", value: (e: Edge) => e.ciliumVerdicts.audit },
  { label: "Last seen", value: (e: Edge) => Date.parse(e.lastSeen) },
];

type Snapshot = { request: string; data?: Flows; updatedAt?: number; error?: string };

export function NamespacesView({ filter, range, onApply }: {
  filter: string;
  range: HistoricalRange | null;
  onApply: (clause: string, range: HistoricalRange) => void;
}) {
  const [unexpectedOnly, setUnexpectedOnly] = useState(false);
  const [snapshot, setSnapshot] = useState<Snapshot | null>(null);
  const [attempt, setAttempt] = useState(0);
  const [sort, setSort] = useState({ column: 4, descending: true });

  const q = new URLSearchParams({ filter, unexpectedOnly: String(unexpectedOnly) });
  if (range) {
    q.set("since", range.since);
    q.set("until", range.until);
  }
  const request = `/api/namespaces/flows?${q}`;
  useEffect(() => {
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout>;
    const poll = async () => {
      try {
        const response = await fetch(request, { signal: controller.signal });
        if (!response.ok) throw new Error(`Namespace flows: ${await response.text() || response.status}`);
        const data: Flows = await response.json();
        if (!controller.signal.aborted) {
          setSnapshot({ request, data, updatedAt: Date.now() });
        }
      } catch (e) {
        if (!controller.signal.aborted) {
          const error = e instanceof Error ? e.message : "Could not load namespace flows";
          setSnapshot((previous) => previous?.request === request ? { ...previous, error } : { request, error });
        }
      } finally {
        if (!controller.signal.aborted) timer = setTimeout(poll, 5000);
      }
    };
    void poll();
    return () => {
      controller.abort();
      clearTimeout(timer);
    };
  }, [request, attempt]);

  const result = snapshot?.request === request ? snapshot : null;
  const { data, error, updatedAt } = result ?? {};
  const matrix = useMemo(() => {
    const cells = new Map<string, Edge[]>();
    const names = new Set<string>();
    let max = 1;
    for (const e of data?.edges ?? []) {
      names.add(e.src);
      names.add(e.dst);
      const key = `${e.src}/${e.dst}`;
      const cell = cells.get(key) ?? [];
      cell.push(e);
      cells.set(key, cell);
      max = Math.max(max, e.count);
    }
    return { cells, names: [...names].slice(0, matrixLimit).sort(), max };
  }, [data]);

  const edges = useMemo(() => {
    const col = columns[sort.column];
    return [...(data?.edges ?? [])].sort((a, b) => {
      const x = col.value(a), y = col.value(b);
      const cmp = typeof x === "number" && typeof y === "number" ? x - y : String(x).localeCompare(String(y));
      return (sort.descending ? -cmp : cmp) || edgeKey(a).localeCompare(edgeKey(b));
    });
  }, [data, sort]);

  const pivot = (e: Edge) => {
    const coverage = data?.coverage;
    if (!coverage?.retainedSince || !coverage.retainedUntil) return;
    const bounds = range ?? {
      since: coverage.retainedSince,
      until: new Date(Date.parse(coverage.retainedUntil) + 1).toISOString(),
    };
    onApply(`crossing.src == "${e.src}" and crossing.dst == "${e.dst}" and crossing.via == ${e.via} and crossing.expected == ${e.expected}`, bounds);
  };

  const coverage = data?.coverage;
  return (
    <div className="top-view namespaces-view">
      <div className="top-controls">
        {!range && <span>All retained traffic</span>}
        <label><input type="checkbox" checked={unexpectedOnly} onChange={(e) => setUnexpectedOnly(e.target.checked)} /> Unexpected only</label>
        {coverage?.enabled && (
          <span className="top-total" aria-live="polite">
            {edges.length === coverage.totalEdges ? `${edges.length} edges` : `${edges.length} of ${coverage.totalEdges} edges`}
          </span>
        )}
      </div>
      <InvestigationStatus error={!!error} updatedAt={updatedAt} retry={() => {
        // Never loaded: drop the error so the retry shows loading feedback; stale data stays.
        setSnapshot((previous) => previous?.data ? previous : null);
        setAttempt((previous) => previous + 1);
      }}
        message={data && error ? `Stale results · refresh failed. ${error}` : error} />
      {!data && !error && <LoadingState label="Loading namespace flows…" />}
      {data && !data.coverage.enabled && (
        <EmptyState title="Namespace isolation is off"
          description={<>Namespace isolation detection is disabled. Enable <code>isolation.enabled</code> in Helm.</>} />
      )}
      {data?.coverage.enabled && coverage && (
        <>
          <section aria-label="Policy readiness" className="namespace-readiness">
            <h2>Policy readiness</h2>
            <p><strong>{coverage.unexpectedForwarded}</strong> unexpected direct observations forwarded;{" "}
              <strong>{coverage.unexpectedAudit}</strong> audited. These paths may be interrupted by enforcement.</p>
            <p><strong>{coverage.ingressObservations}</strong> possible ingress hairpin observations. Namespace policy does not see the original source-to-backend path.</p>
            <p>
              Hubble {coverage.hubble.connected ? "connected" : coverage.hubble.enabled ? "disconnected" : "not configured"}
              {coverage.hubbleAlwaysOn ? " (always on)" : ""} · {coverage.hubbleEntries} Hubble and {coverage.capturedEntries} captured entries in this selection.{" "}
              {!coverage.captureActive && "No active capture reported; hairpin detection requires capture. "}
              {coverage.ambiguousIngressEntries > 0 && `${coverage.ambiguousIngressEntries} observations had no unambiguous ingress target. `}
            </p>
            {coverage.hubble.error && <Notice tone="warn">{coverage.hubble.error}</Notice>}
            <details>
              <summary>Ingress inventory · {data.inventory.hosts} host rules{data.inventory.errors.length > 0 ? ` · ${data.inventory.errors.length} notices` : ""}</summary>
              {!data.inventory.ready && <p>Ingress inventory is not ready.</p>}
              {data.inventory.errors.length > 0 && <ul>{data.inventory.errors.map((message) => <li key={message}>{message}</li>)}</ul>}
            </details>
          </section>
          {edges.length === 0 ? (
            <EmptyState title="No observed crossings" description="No crossings match this selection." />
          ) : (
            <>
              <div className="namespace-matrix">
                <table className="top-table">
                  <caption>Namespace matrix (rows are sources, columns are destinations)
                    {data.namespaces.length > matrixLimit && ` · ${matrixLimit} of ${data.namespaces.length}; see edge table for the rest`}
                  </caption>
                  <thead><tr><th scope="col">Source / destination</th>{matrix.names.map((ns) => <th key={ns} scope="col">{ns}</th>)}</tr></thead>
                  <tbody>{matrix.names.map((src) => (
                    <tr key={src}><th scope="row">{src}</th>{matrix.names.map((dst) => (
                      <td key={dst}>{matrix.cells.get(`${src}/${dst}`)?.map((e) => (
                        <button key={edgeKey(e)} type="button" onClick={() => pivot(e)}
                          className={`namespace-cell ${e.via} depth-${Math.ceil(3 * Math.log1p(e.count) / Math.log1p(matrix.max))}${e.expected ? "" : " unexpected"}`}
                          aria-label={`${e.src} to ${e.dst}, ${viaLabel(e)}, ${e.count}, ${e.expected ? "expected" : "unexpected"}`}
                        >{viaLabel(e)} {e.count}{!e.expected && " !"}</button>
                      )) ?? "—"}</td>
                    ))}</tr>
                  ))}</tbody>
                </table>
              </div>
              <div className="namespace-matrix">
                <table className="top-table">
                  <caption>Namespace edges (Forwarded, Dropped and Audit are Cilium verdicts)</caption>
                  <thead>
                    <tr>{columns.map((col, column) => (
                      <th key={col.label} scope="col" aria-sort={sort.column === column ? (sort.descending ? "descending" : "ascending") : undefined}>
                        <button type="button" className="toggle" onClick={() => setSort({ column, descending: sort.column === column ? !sort.descending : column >= 4 })}>
                          {col.label}
                        </button>
                      </th>
                    ))}<th scope="col">Evidence</th></tr>
                  </thead>
                  <tbody>{edges.map((e) => (
                    <tr key={edgeKey(e)} className={e.expected ? "" : "namespace-unexpected"}>
                      <td><button type="button" className="toggle" onClick={() => pivot(e)} aria-label={`Show ${viaLabel(e)} entries from ${e.src} to ${e.dst}`}>{e.src}</button></td>
                      <td>{e.dst}</td><td>{viaLabel(e)}</td><td>{e.expected ? "Expected" : "Unexpected"}</td>
                      <td>{e.count}</td><td>{e.ciliumVerdicts.forwarded}</td>
                      <td className={e.ciliumVerdicts.dropped > 0 ? "has-err" : undefined}>{e.ciliumVerdicts.dropped}</td>
                      <td>{e.ciliumVerdicts.audit}</td>
                      <td>{new Date(e.lastSeen).toLocaleString()}</td><td>{e.signals.join(", ")}</td>
                    </tr>
                  ))}</tbody>
                </table>
              </div>
            </>
          )}
        </>
      )}
    </div>
  );
}
