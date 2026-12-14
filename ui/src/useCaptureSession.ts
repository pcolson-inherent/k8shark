import { useCallback, useEffect, useMemo, useRef, useState } from "react";

// The hub answers from its last reconcile pass (every 5s), so a settled session
// has nothing newer to say before then. Transitions and errors poll faster, to
// pick up that pass soon after it lands.
const POLL_MS = 2_000;
const SETTLED_POLL_MS = 5_000;

export interface CaptureSession {
  enabled: boolean;
  target?: { namespaces?: string[]; podName?: string; podSelector?: string; eligiblePods?: number };
  state: "stopped" | "starting" | "running" | "stopping";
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
  const generation = useRef(0);
  const activeRead = useRef<number | null>(null);
  const mounted = useRef(false);
  const mutating = useRef(false);
  const load = useCallback(async () => {
    if (!mounted.current || mutating.current || activeRead.current !== null) return;
    const request = ++generation.current;
    activeRead.current = request;
    const current = () => mounted.current && generation.current === request;
    try {
      const r = await fetch("/api/capture/session");
      if (r.status === 404) {
        if (current()) { setSession(null); setError(""); }
        return;
      }
      const body = await r.text();
      const data = (() => { try { return JSON.parse(body) as CaptureSession; } catch { return null; } })();
      if (!current()) return;
      if (data?.enabled) setSession(data);
      if (!r.ok) { setError(data?.error || body); return; }
      if (data) { setSession(data); setError(""); }
    } catch {
      if (current()) setError("Unable to reach the hub while checking capture session.");
    } finally {
      if (activeRead.current === request) activeRead.current = null;
    }
  }, []);
  const settled = !error && (session?.state === "running" || session?.state === "stopped");
  const pollMs = settled ? SETTLED_POLL_MS : POLL_MS;
  useEffect(() => {
    mounted.current = true;
    // eslint-disable-next-line react-hooks/set-state-in-effect -- Start the initial hub read.
    void load();
    return () => { mounted.current = false; generation.current++; activeRead.current = null; mutating.current = false; };
  }, [load]);
  useEffect(() => { const id = setInterval(load, pollMs); return () => clearInterval(id); }, [load, pollMs]);
  const mutate = useCallback(async (path: string, duration?: string) => {
    const request = ++generation.current;
    activeRead.current = null;
    mutating.current = true;
    const current = () => mounted.current && generation.current === request;
    try {
      const r = await fetch(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: duration ? JSON.stringify({ duration }) : undefined });
      if (!r.ok) { const message = await r.text(); if (current()) setError(message); return; }
      const data = await r.json();
      if (!current()) return;
      setSession(data); setError("");
      mutating.current = false;
      void load();
    } catch { if (current()) setError("Unable to reach the hub while changing capture session."); }
    finally { if (current()) mutating.current = false; }
  }, [load]);
  const start = useCallback((duration: string) => mutate("/api/capture/session/start", duration), [mutate]);
  const stop = useCallback(() => mutate("/api/capture/session/stop"), [mutate]);
  return useMemo(() => ({ session, error, start, stop }), [session, error, start, stop]);
}
