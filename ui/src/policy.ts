import { useEffect, useState } from "react";
import type { PolicyRef } from "./types";

// The "namespace/name" form the hub uses for the policy.name filter field
// (bare name for cluster-wide policies) — mirrors api.PolicyRef.Key.
export function policyKey(r: PolicyRef): string {
  return r.namespace ? `${r.namespace}/${r.name}` : r.name;
}

export interface PolicyRow {
  kind: string;
  namespace?: string;
  name: string;
  key: string;
  selector?: string;
  ingressRules: number;
  egressRules: number;
  ingressDenyRules: number;
  egressDenyRules: number;
  inInventory: boolean;
  includesKindless?: boolean;
  allowed: number;
  denied: number;
  audit: number;
  lastSeen?: string;
}

export interface HubbleStatus {
  enabled: boolean;
  relay?: string;
  connected: boolean;
  streaming: boolean;
  flows: number;
  error?: string;
}

export interface PoliciesResponse {
  hubble: HubbleStatus;
  inventoryError?: string;
  policies: PolicyRow[];
}

const POLL_MS = 5_000;

export function policyDecision(key: string, kind = ""): string {
  return `policy.decision == ${JSON.stringify(`${kind}|${key}`)}`;
}

// usePolicies polls GET /api/policies (inventory + live Hubble counters).
export function usePolicies() {
  const [data, setData] = useState<PoliciesResponse | null>(null);
  const [error, setError] = useState("");
  const [updatedAt, setUpdatedAt] = useState<number | null>(null);
  const [attempt, setAttempt] = useState(0);
  useEffect(() => {
    let alive = true;
    const load = async () => {
      try {
        const r = await fetch("/api/policies");
        if (!r.ok) throw new Error(`${r.status} ${await r.text()}`);
        const body = (await r.json()) as PoliciesResponse;
        if (alive) {
          setData(body);
          setError("");
          setUpdatedAt(Date.now());
        }
      } catch (e) {
        if (alive) setError(e instanceof Error ? e.message : String(e));
      }
    };
    void load();
    const id = setInterval(load, POLL_MS);
    return () => {
      alive = false;
      clearInterval(id);
    };
  }, [attempt]);
  return { data, error, updatedAt, retry: () => setAttempt((previous) => previous + 1) };
}
