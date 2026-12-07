import { CaptureTarget } from "./CaptureTarget";
import { memo, useEffect, useRef, useState } from "react";
import type { Stats, StatsPoint } from "../types";
import { PROTO_COLORS, UNKNOWN_PROTO_COLOR } from "../constants";
import { Sparkline } from "./Sparkline";
import { useTheme } from "../useTheme";
import { useWorkers } from "../useWorkers";
import type { useCaptureSession } from "../useCaptureSession";

const STATUS_ORDER = ["success", "warning", "error"] as const;

// memo()'d: everything the header shows changes at most once a second (the
// hub's stats tick), but its parent re-renders with every rAF flush of the
// live entry stream. The memo only holds if the callbacks App passes down are
// themselves stable — see the useCallback()s around onProtoClick/onStatusClick
// there.
export const StatsHeader = memo(function StatsHeader({
  stats,
  statsHistory,
  connected,
  capture,
  onProtoClick,
  activeProto,
  onStatusClick,
  activeStatus,
}: {
  stats: Stats | null;
  statsHistory: StatsPoint[];
  connected: boolean;
  capture: ReturnType<typeof useCaptureSession>;
  onProtoClick?: (proto: string) => void;
  activeProto?: string | null;
  onStatusClick?: (status: string) => void;
  activeStatus?: string | null;
}) {
  const { theme, toggleTheme } = useTheme();
  const { workers, setCapturePaused } = useWorkers();
  const { session, error: captureError, start, stop } = capture;
  const [duration, setDuration] = useState("15m");
  useEffect(() => { if (session?.defaultDuration) setDuration(session.defaultDuration); }, [session?.defaultDuration]);

  // Capture session popover (audit plan L6): the mutations that touch worker
  // pods (start/stop) live one deliberate click away from the passive health
  // readouts. The trigger itself always carries the session state, so
  // "capture off" / "running" stays visible without opening anything.
  const [popOpen, setPopOpen] = useState(false);
  const [confirmStop, setConfirmStop] = useState(false);
  const popRef = useRef<HTMLDivElement>(null);
  const popTriggerRef = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    if (!popOpen) return;
    const onDocMouseDown = (ev: MouseEvent) => {
      if (popRef.current && !popRef.current.contains(ev.target as Node)) setPopOpen(false);
    };
    // preventDefault marks the Escape as consumed: App's window-level
    // shortcut handler skips defaultPrevented keys, so closing the popover
    // doesn't also close the entry detail panel. Focus inside the popover
    // would otherwise fall to <body> once it unmounts — hand it back to the
    // trigger.
    const onKeyDown = (ev: KeyboardEvent) => {
      if (ev.key !== "Escape") return;
      ev.preventDefault();
      if (popRef.current?.contains(document.activeElement)) popTriggerRef.current?.focus();
      setPopOpen(false);
    };
    document.addEventListener("mousedown", onDocMouseDown);
    document.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("mousedown", onDocMouseDown);
      document.removeEventListener("keydown", onKeyDown);
    };
  }, [popOpen]);
  // A half-typed stop confirmation never survives a close or a state change.
  useEffect(() => { setConfirmStop(false); }, [popOpen, session?.state]);

  // The popover countdown is computed from expiresAt at render time; re-render
  // every second while it is on screen so it actually counts down (the hub
  // only restates the session on its ~5s poll). A closed popover shows no
  // countdown, so it doesn't tick the whole header every second.
  const [, setClock] = useState(0);
  useEffect(() => {
    if (!popOpen || !session?.expiresAt) return;
    const id = setInterval(() => setClock((c) => c + 1), 1_000);
    return () => clearInterval(id);
  }, [popOpen, session?.expiresAt]);

  const connectedWorkers = workers.filter((w) => w.connected);
  const capturePaused = connectedWorkers.length > 0 && connectedWorkers.every((w) => w.capturePaused);

  return (
    <header className="header">
      <div className="brand">
        <span className="logo">🦈</span>
        <span className="brand-name">k8shark</span>
      </div>

      {/* Passive health readouts (L6): stats, sparkline, status chips,
          protocol pills, drop warning, connection state. Nothing in here
          mutates anything — the mutations live in .header-capture. */}
      <div className="header-health">
        <div className="stat-group">
          <Stat label="entries" value={stats ? fmt(stats.totalEntries) : "—"} />
          <Stat label="entries/s" value={stats ? stats.entriesPerSec.toFixed(1) : "—"} />
          <Stat label="workers" value={stats ? String(stats.workers) : "—"} />
        </div>

        <Sparkline points={statsHistory} />

        {stats && (
          <div className="status-chips">
            {STATUS_ORDER.filter((s) => stats.byStatus[s]).map((s) => (
              <button
                key={s}
                type="button"
                className={`status-chip st-${s}${activeStatus === s ? " active" : ""}`}
                onClick={() => onStatusClick?.(s)}
                title={`Filter: status == ${s}`}
                aria-pressed={activeStatus === s}
              >
                {fmt(stats.byStatus[s])} {s}
              </button>
            ))}
          </div>
        )}

        <div className="proto-pills">
          {stats &&
            Object.entries(stats.byProtocol)
              .sort((a, b) => b[1] - a[1])
              .map(([p, n]) => (
                <button
                  key={p}
                  type="button"
                  className={`pill${activeProto === p ? " active" : ""}`}
                  style={{ borderColor: PROTO_COLORS[p] ?? UNKNOWN_PROTO_COLOR }}
                  onClick={() => onProtoClick?.(p)}
                  title={`Filter: protocol == ${p}`}
                  aria-pressed={activeProto === p}
                >
                  <span className="dot" style={{ background: PROTO_COLORS[p] ?? UNKNOWN_PROTO_COLOR }} />
                  {p} <b>{fmt(n)}</b>
                </button>
              ))}
        </div>

        {!!stats?.broadcastDropped && (
          <span
            className="health-warn"
            title={`${stats.broadcastDropped} entries dropped from live WebSocket delivery across dashboard clients since the hub started.`}
          >
            ⚠ {fmt(stats.broadcastDropped)} dropped
          </span>
        )}

        <div className={`conn ${connected ? "on" : "off"}`} aria-live="polite">
          <span className="conn-dot" />
          {connected ? "live" : "reconnecting…"}
        </div>
      </div>

      {/* Capture controls (L6): session mutations behind a popover trigger;
          the pause/resume path (hubs without on-demand sessions) stays a
          direct button since it is a single, reversible toggle. */}
      <div className="header-capture">
        {session ? (
          <>
            <div className="capture-pop" ref={popRef}>
              <button
                ref={popTriggerRef}
                type="button"
                className={`toggle${session.state !== "stopped" ? " active" : ""}`}
                onClick={() => setPopOpen((o) => !o)}
                aria-expanded={popOpen}
                aria-haspopup="dialog"
                aria-controls={popOpen ? "capture-session-popover" : undefined}
                title={
                  session.state === "stopped"
                    ? "capture is off: no worker pod is scheduled on any node, and the hub stops re-listing cluster pods — open to start one"
                    : "open the capture session controls"
                }
              >
                <span className={`capture-state ${session.state}`} aria-live="polite">
                  {session.state === "stopped" ? "capture off" : session.state}
                </span>{" "}
                <span aria-hidden="true">▾</span>
              </button>
              {popOpen && (
                <div className="capture-pop-menu" id="capture-session-popover" role="dialog" aria-label="capture session">
                  {session.state === "stopped" ? (
                    <>
                      <div className="capture-pop-row">
                        <CaptureTarget target={session.target} />
                      </div>
                      <div className="capture-pop-row">
                        <select aria-label="capture duration" value={duration} onChange={(e) => setDuration(e.target.value)}>
                          <option value={session.defaultDuration}>{session.defaultDuration}</option>
                          <option value="30m">30m</option>
                          <option value={session.maxDuration}>{session.maxDuration}</option>
                        </select>
                        <button type="button" className="toggle" onClick={() => start(duration)}>start capture</button>
                      </div>
                    </>
                  ) : (
                    <>
                      <span
                        className="capture-detail"
                        title={session.idleTimeout ? `stops on its own after ${session.idleTimeout} with no dashboard, API or MCP client` : undefined}
                      >{session.readyWorkers}/{session.desiredWorkers} workers{session.expiresAt ? ` · ${remaining(session.expiresAt)} left` : ""}{session.idleTimeout ? ` · auto-off after ${session.idleTimeout} idle` : ""}</span>
                      {confirmStop ? (
                        <div className="capture-pop-row">
                          <button
                            type="button"
                            className="toggle confirm-stop"
                            onClick={() => { setConfirmStop(false); stop(); }}
                          >confirm stop</button>
                          <button type="button" className="toggle" onClick={() => setConfirmStop(false)}>cancel</button>
                        </div>
                      ) : (
                        <button
                          type="button"
                          className="toggle active"
                          onClick={() => setConfirmStop(true)}
                          disabled={session.state === "stopping"}
                          title="stop now: removes every worker pod (no CPU or memory used on the nodes)"
                        >⏻ stop capture</button>
                      )}
                    </>
                  )}
                </div>
              )}
            </div>
            {captureError && <span className="capture-error" title={captureError}>⚠ capture unavailable</span>}
          </>
        ) : <button
          type="button"
          className={`toggle capture-toggle${capturePaused ? " active" : ""}`}
          onClick={() => setCapturePaused(!capturePaused)}
          disabled={connectedWorkers.length === 0}
          title={
            connectedWorkers.length === 0
              ? "no workers connected"
              : capturePaused
                ? `resume capture on ${connectedWorkers.length === 1 ? "the connected node" : `all ${connectedWorkers.length} connected nodes`}`
                : `pause capture on ${connectedWorkers.length === 1 ? "the connected node" : `all ${connectedWorkers.length} connected nodes`} — closes the packet socket, but the worker pods keep running; enable capture.onDemand in the Helm chart to remove them entirely`
          }
        >
          {capturePaused ? "▶ resume capture" : "⏸ pause capture"}
        </button>}
      </div>

      <button
        type="button"
        className="icon-btn theme-toggle"
        onClick={toggleTheme}
        aria-pressed={theme === "dark"}
        aria-label="dark mode"
        title={theme === "dark" ? "switch to light mode" : "switch to dark mode"}
      >
        {theme === "dark" ? <SunIcon /> : <MoonIcon />}
      </button>
    </header>
  );
});

function Stat({ label, value }: { label: string; value: string }) {
  return (
    <div className="stat">
      <span className="stat-value">{value}</span>
      <span className="stat-label">{label}</span>
    </div>
  );
}

function fmt(n: number): string {
  if (n >= 1_000_000) return (n / 1_000_000).toFixed(1) + "M";
  if (n >= 1_000) return (n / 1_000).toFixed(1) + "k";
  return String(n);
}

function remaining(expiresAt: string): string {
  const seconds = Math.max(0, Math.ceil((new Date(expiresAt).getTime() - Date.now()) / 1_000));
  return `${Math.floor(seconds / 60)}m ${seconds % 60}s`;
}

function SunIcon() {
  return (
    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" aria-hidden="true">
      <circle cx="12" cy="12" r="4" />
      <path d="M12 2v2m0 16v2M4.93 4.93l1.41 1.41m11.32 11.32 1.41 1.41M2 12h2m16 0h2M4.93 19.07l1.41-1.41m11.32-11.32 1.41-1.41" />
    </svg>
  );
}

function MoonIcon() {
  return (
    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79Z" />
    </svg>
  );
}