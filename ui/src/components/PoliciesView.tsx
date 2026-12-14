import { useMemo, useState } from "react";
import { usePolicies, policyDecision, type PolicyRow } from "../policy";
import { InvestigationStatus } from "./InvestigationStatus";
import { EmptyState } from "./ui/EmptyState";
import { LoadingState } from "./ui/LoadingState";
import { Notice } from "./ui/Notice";

// PoliciesView: every policy Cilium enforces (CiliumNetworkPolicy,
// CiliumClusterwideNetworkPolicy, NetworkPolicy — listed by the hub from the
// k8s API) with live allowed / denied / audit counts from Hubble verdicts.
// Clicking a policy pivots the List view onto the flows it decided.

const KIND_SHORT: Record<string, string> = {
  CiliumNetworkPolicy: "CNP",
  CiliumClusterwideNetworkPolicy: "CCNP",
  NetworkPolicy: "NP",
  implicit: "—",
};

type Show = "all" | "hit" | "denied" | "unused";

function rules(p: PolicyRow): string {
  const parts: string[] = [];
  if (p.ingressRules) parts.push(`${p.ingressRules} in`);
  if (p.egressRules) parts.push(`${p.egressRules} out`);
  if (p.ingressDenyRules) parts.push(`${p.ingressDenyRules} deny-in`);
  if (p.egressDenyRules) parts.push(`${p.egressDenyRules} deny-out`);
  return parts.join(" · ") || "—";
}

function ago(iso?: string): string {
  if (!iso) return "never";
  const s = Math.max(0, Math.round((Date.now() - new Date(iso).getTime()) / 1000));
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.round(s / 60)}m ago`;
  return `${Math.round(s / 3600)}h ago`;
}

export function PoliciesView({ onApply }: { onApply: (clause: string) => void }) {
  const { data, error, updatedAt, retry } = usePolicies();
  const [show, setShow] = useState<Show>("all");

  const rows = useMemo(() => {
    const all = data?.policies ?? [];
    switch (show) {
      case "hit":
        return all.filter((p) => p.allowed + p.denied + p.audit > 0);
      case "denied":
        return all.filter((p) => p.denied > 0);
      case "unused":
        return all.filter((p) => p.inInventory && p.allowed + p.denied + p.audit === 0);
      default:
        return all;
    }
  }, [data, show]);

  const hubble = data?.hubble;
  const pivot = (p: PolicyRow) => {
    const decision = policyDecision(p.key, p.kind);
    onApply(`protocol == cilium and (${decision}${p.includesKindless ? ` or ${policyDecision(p.key)}` : ""})`);
  };

  return (
    <div className="top-view policies-view">
      <div className="top-controls">
        <div className="view-switch" role="group" aria-label="show policies">
          {(["all", "hit", "denied", "unused"] as Show[]).map((s) => (
            <button key={s} className={show === s ? "active" : ""} onClick={() => setShow(s)}>
              {s}
            </button>
          ))}
        </div>
        {data && (
          <span className="top-total" aria-live="polite">
            {rows.length} policies
            {hubble?.enabled ? ` · ${hubble.flows} live verdicts` : ""}
          </span>
        )}
        {hubble && <span
          className={`hubble-state ${!hubble.enabled ? "off" : hubble.connected ? "on" : "err"}`}
          title={hubble.error || hubble.relay || ""}
        >
          {!hubble.enabled
            ? "hubble not configured (cilium.hubble.enabled)"
            : hubble.connected
              ? `hubble live · ${hubble.relay}`
              : hubble.streaming
                ? `hubble disconnected${hubble.error ? `: ${hubble.error}` : ""}`
                : "hubble idle"}
        </span>}
        <button
          type="button"
          className="toggle"
          onClick={() => onApply("protocol == cilium and policy.verdict == DROPPED")}
          title="every flow Cilium dropped"
        >
          show drops
        </button>
      </div>
      <InvestigationStatus error={!!error} updatedAt={updatedAt} retry={retry}
        message={data ? `Stale results · refresh failed. ${error}` : error} />
      {data?.inventoryError && <Notice tone="warn">{data.inventoryError}</Notice>}
      {!data && !error && <LoadingState label="Loading policies…" />}
      {data && rows.length === 0 && (
        <EmptyState title="No matching policies" description="No policy matches this view." />
      )}
      {rows.length > 0 && <table className="top-table">
        <thead>
          <tr>
            <th scope="col">kind</th>
            <th scope="col">policy</th>
            <th scope="col">selects</th>
            <th scope="col">rules</th>
            <th scope="col" className="num">allowed</th>
            <th scope="col" className="num">denied</th>
            <th scope="col" className="num">audit</th>
            <th scope="col">last hit</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((p) => (
            <tr
              key={p.kind + "|" + p.key}
              tabIndex={0}
              className={"top-row" + (p.denied > 0 ? " policy-denied" : "")}
              onClick={() => pivot(p)}
              onKeyDown={(e) => {
                if (e.key === "Enter" || e.key === " ") {
                  e.preventDefault();
                  pivot(p);
                }
              }}
              title={`show the flows ${p.key} decided`}
            >
              <td title={p.kind}>{KIND_SHORT[p.kind] ?? (p.kind || "unattributed")}</td>
              <td className="top-key">
                {p.key}
                {!p.inInventory && p.kind !== "implicit" && (
                  <span className="policy-kind" title="reported by Hubble without a matching inventory attribution"> (not listed)</span>
                )}
              </td>
              <td className="mono policy-selector">{p.selector || "—"}</td>
              <td>{p.inInventory ? rules(p) : "—"}</td>
              <td className="num">{p.allowed}</td>
              <td className={"num" + (p.denied > 0 ? " has-err" : "")}>{p.denied}</td>
              <td className="num">{p.audit}</td>
              <td>{ago(p.lastSeen)}</td>
            </tr>
          ))}
        </tbody>
      </table>}
    </div>
  );
}
