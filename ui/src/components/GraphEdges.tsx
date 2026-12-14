import { graphEdgeClause } from "../iflClause";
import type { GraphEdge } from "../useGraph";

export function GraphEdges({
  edges, focus, onApply,
}: {
  edges: GraphEdge[];
  focus: string;
  onApply: (clause: string) => void;
}) {
  const inbound = edges.filter((edge) => edge.dst === focus);
  // List self-calls once, in Inbound.
  const outbound = edges.filter((edge) => edge.src === focus && edge.dst !== focus);
  return (
    <div className="map-edges" role="region" aria-label="Service dependencies" tabIndex={0}>
      <EdgeTable direction="Inbound" edges={inbound} onApply={onApply} />
      <EdgeTable direction="Outbound" edges={outbound} onApply={onApply} />
    </div>
  );
}

function EdgeTable({ direction, edges, onApply }: {
  direction: "Inbound" | "Outbound";
  edges: GraphEdge[];
  onApply: (clause: string) => void;
}) {
  return (
    <table className="top-table">
      <caption>{direction}</caption>
      <thead>
        <tr>
          <th scope="col">Source → Destination</th>
          {["Calls", "Errors", "Error %", "p50 ms", "p95 ms"].map((label) => (
            <th key={label} scope="col" className="num">{label}</th>
          ))}
          <th scope="col">Actions</th>
        </tr>
      </thead>
      <tbody>
        {edges.length === 0 && <tr><td colSpan={7}>No {direction.toLowerCase()} edges shown.</td></tr>}
        {edges.map((edge) => {
          const pair = `${edge.src} → ${edge.dst}`;
          const clause = graphEdgeClause(edge.src, edge.dst);
          const errorPercent = (edge.errors / edge.count) * 100;
          return (
            <tr key={pair}>
              <th scope="row">{pair}</th>
              <td className="num">{edge.count}</td>
              <td className="num">{edge.errors}</td>
              <td className="num">{errorPercent > 0 && errorPercent < 0.1 ? "<0.1" : errorPercent.toFixed(1)}%</td>
              <td className="num">{edge.latencySamples === 0 ? "—" : edge.p50Ms}</td>
              <td className="num">{edge.latencySamples === 0 ? "—" : edge.p95Ms}</td>
              <td>
                <div className="map-edge-actions">
                  <button type="button" className="toggle" aria-label={`View calls for ${pair}`} onClick={() => onApply(clause)}>View calls</button>
                  <button type="button" className="toggle" aria-label={`View errors for ${pair}`} onClick={() => onApply(`${clause} and status == "error"`)}>View errors</button>
                </div>
              </td>
            </tr>
          );
        })}
      </tbody>
    </table>
  );
}
