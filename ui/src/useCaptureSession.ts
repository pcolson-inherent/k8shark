import { useCallback, useEffect, useMemo, useRef, useState } from "react";

// The hub answers from its last reconcile pass (every 5s), so a settled session
// has nothing newer to say before then. Transitions and errors poll faster, to
// pick up that pass soon after it lands.
const POLL_MS = 2_000;
const SETTLED_POLL_MS = 5_000;
const REQUEST_TIMEOUT_MS = 10_000;

// Race the entire response, including body consumption, against cancellation.
// Some fetch implementations do not reject promptly when their signal aborts.
async function bounded<T>(controller: AbortController, work: () => Promise<T>): Promise<T> {
  const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
  let onAbort: () => void = () => {};
  const cancelled = new Promise<never>((_, reject) => {
    onAbort = () => reject(new Error("Request cancelled"));
    controller.signal.addEventListener("abort", onAbort, { once: true });
    if (controller.signal.aborted) onAbort();
  });
  try { return await Promise.race([work(), cancelled]); }
  finally { clearTimeout(timer); controller.signal.removeEventListener("abort", onAbort); }
}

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
  const generation = useRef(0);
  const activeRead = useRef<number | null>(null);
  const controller = useRef<AbortController | null>(null);
  const mounted = useRef(false);
  const mutating = useRef(false);
  const load = useCallback(async () => {
    if (!mounted.current || mutating.current || activeRead.current !== null) return;
    const request = ++generation.current;
    activeRead.current = request;
    const abort = new AbortController();
    controller.current = abort;
    const current = () => mounted.current && generation.current === request;
    try {
      const { r, body } = await bounded(abort, async () => {
        const r = await fetch("/api/capture/session", { signal: abort.signal });
        return { r, body: r.status === 404 ? "" : await r.text() };
      });
      if (r.status === 404) {
        if (current()) { setSession(null); setError(""); }
        return;
      }
      const data = (() => { try { return JSON.parse(body) as CaptureSession; } catch { return null; } })();
      if (!current()) return;
      if (!r.ok) {
        setSession(previous => data?.enabled ? { ...data, state: "unavailable" } : previous ? { ...previous, state: "unavailable" } : null);
        setError(data?.error || body); return;
      }
      if (data) { setSession(data); setError(""); }
    } catch {
      if (current()) {
        setSession(previous => previous ? { ...previous, state: "unavailable" } : null);
        setError("Unable to reach the hub while checking capture session.");
      }
    } finally {
      if (activeRead.current === request) activeRead.current = null;
      if (controller.current === abort) controller.current = null;
    }
  }, []);
  const settled = !error && (session?.state === "running" || session?.state === "stopped");
  const pollMs = settled ? SETTLED_POLL_MS : POLL_MS;
  useEffect(() => {
    mounted.current = true;
    // eslint-disable-next-line react-hooks/set-state-in-effect -- Start the initial hub read.
    void load();
    return () => { mounted.current = false; generation.current++; controller.current?.abort(); controller.current = null; activeRead.current = null; mutating.current = false; };
  }, [load]);
  useEffect(() => { const id = setInterval(load, pollMs); return () => clearInterval(id); }, [load, pollMs]);
  const mutate = useCallback(async (path: string, duration?: string) => {
    const request = ++generation.current;
    controller.current?.abort();
    const abort = new AbortController();
    controller.current = abort;
    activeRead.current = null;
    mutating.current = true;
    const current = () => mounted.current && generation.current === request;
    let refresh = false;
    try {
      const { r, body } = await bounded(abort, async () => {
        const r = await fetch(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: duration ? JSON.stringify({ duration }) : undefined, signal: abort.signal });
        return { r, body: await r.text() };
      });
      if (!current()) return;
      if (!r.ok) { setError(body); return; }
      const data = JSON.parse(body) as CaptureSession;
      setSession(data); setError("");
      refresh = true;
    } catch {
      if (current()) {
        setError("Capture session change outcome is unknown. Checking the current session state.");
        refresh = true;
      }
    } finally {
      if (current()) {
        mutating.current = false;
        if (controller.current === abort) controller.current = null;
        if (refresh) void load();
      }
    }
  }, [load]);
  const start = useCallback((duration: string) => mutate("/api/capture/session/start", duration), [mutate]);
  const stop = useCallback(() => mutate("/api/capture/session/stop"), [mutate]);
  return useMemo(() => ({ session, error, start, stop }), [session, error, start, stop]);
}
