import { useCallback, useEffect, useMemo, useState } from "react";

// The hub answers from its last reconcile pass (every 5s), so a settled session
// has nothing newer to say before then. Transitions and errors poll faster, to
// pick up that pass soon after it lands.
const POLL_MS = 2_000;
const SETTLED_POLL_MS = 5_000;

export interface CaptureSession {
  enabled: boolean;
  target?: { namespaces?: string[]; podName?: string; podSelector?: string; eligiblePods?: number };
  state: "stopped" | "starting" | "running" | "stopping" | "unavailable";
  expiresAt?: string;
  desiredWorkers: number;
  readyWorkers: number;
  error?: string;
  defaultDuration: string;
  maxDuration: string;
  idleTimeout?: string;
  observedAt?: string;
}

// A 404 means an older/default hub, where the existing capture-pause control
// remains the correct UI. Other failures are retained as actionable feedback.
export function useCaptureSession() {
  const [session, setSession] = useState<CaptureSession | null>(null);
  const [error, setError] = useState("");
  const load = useCallback(async () => {
    try {
      const r = await fetch("/api/capture/session");
      if (r.status === 404) return;
      const body = await r.text();
      const data = (() => { try { return JSON.parse(body) as CaptureSession; } catch { return null; } })();
      if (!r.ok) {
        setSession(previous => data?.enabled ? { ...data, state: "unavailable" } : previous ? { ...previous, state: "unavailable" } : null);
        setError(data?.error || body); return;
      }
      if (data) { setSession(data); setError(""); }
    } catch { setSession(previous => previous ? { ...previous, state: "unavailable" } : null); setError("Unable to reach the hub while checking capture session."); }
  }, []);
  const settled = !error && (session?.state === "running" || session?.state === "stopped");
  const pollMs = settled ? SETTLED_POLL_MS : POLL_MS;
  // eslint-disable-next-line react-hooks/set-state-in-effect -- Start the hub read on mount; updates report a response or a fetch failure.
  useEffect(() => { void load(); }, [load]);
  useEffect(() => { const id = setInterval(load, pollMs); return () => clearInterval(id); }, [load, pollMs]);
  const mutate = useCallback(async (path: string, duration?: string) => {
    try {
      const r = await fetch(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: duration ? JSON.stringify({ duration }) : undefined });
      if (!r.ok) { setError(await r.text()); return; }
      setSession(await r.json()); setError("");
      void load();
    } catch { setError("Unable to reach the hub while changing capture session."); }
  }, [load]);
  const start = useCallback((duration: string) => mutate("/api/capture/session/start", duration), [mutate]);
  const stop = useCallback(() => mutate("/api/capture/session/stop"), [mutate]);
  return useMemo(() => ({ session, error, start, stop }), [session, error, start, stop]);
}
