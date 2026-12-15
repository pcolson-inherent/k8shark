import { CaptureTarget } from "./CaptureTarget";
import { memo, useEffect, useRef, useState } from "react";
import type { Stats, StatsPoint } from "../types";
import { PROTO_COLORS, UNKNOWN_PROTO_COLOR } from "../constants";
import { Sparkline } from "./Sparkline";
import { useTheme } from "../useTheme";
import { useWorkers } from "../useWorkers";
import { useI18n } from "../i18n";
import { LanguageSwitcher } from "../i18n/LanguageSwitcher";
import type { useCaptureSession } from "../useCaptureSession";

const STATUS_ORDER = ["success", "warning", "error"] as const;

// Durations from the hub use Go's duration syntax (for example 1h30m0s).
function durationSeconds(value: string): number {
  if (typeof value !== "string") return NaN;
  const units: Record<string, number> = { h: 3600, m: 60, s: 1, ms: 0.001, us: 0.000001, "µs": 0.000001, ns: 0.000000001 };
  const parts = [...value.matchAll(/(\d+(?:\.\d+)?)(ms|us|µs|ns|h|m|s)/g)];
  if (!parts.length || parts.map((part) => part[0]).join("") !== value) return NaN;
  return parts.reduce((total, part) => total + Number(part[1]) * units[part[2]], 0);
}

function durationOptions(defaultDuration: string, maxDuration: string): string[] {
  const max = durationSeconds(maxDuration);
  if (!Number.isFinite(max) || max <= 0) return [];
  const seen = new Set<number>();
  return [defaultDuration, "30m", maxDuration].filter((value) => {
    const seconds = durationSeconds(value);
    if (!Number.isFinite(seconds) || seconds <= 0 || seconds > max || seen.has(seconds)) return false;
    seen.add(seconds);
    return true;
  });
}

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
  const { locale, t, fmt } = useI18n();
  const h = t.header;
  const { theme, toggleTheme } = useTheme();
  const { workers, command, setCapturePaused } = useWorkers();
  const { session, error: captureError, start, stop } = capture;
  const defaultDuration = session?.defaultDuration;
  const [duration, setDuration] = useState(defaultDuration || "15m");
  const [previousDefault, setPreviousDefault] = useState(defaultDuration);
  if (defaultDuration !== previousDefault) {
    setPreviousDefault(defaultDuration);
    if (defaultDuration) setDuration(defaultDuration);
  }

  const options = session ? durationOptions(session.defaultDuration, session.maxDuration) : [];
  const selectedDuration = options.includes(duration) ? duration : options[0] ?? "";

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
  const captureState = session?.state;
  const [previousConfirmation, setPreviousConfirmation] = useState({ popOpen, captureState });
  if (popOpen !== previousConfirmation.popOpen || captureState !== previousConfirmation.captureState) {
    setPreviousConfirmation({ popOpen, captureState });
    setConfirmStop(false);
  }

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

  const commandPending = command?.status === "sending" || command?.status === "pending";
  let commandMessage = "";
  switch (command?.status) {
    case "sending": commandMessage = h.workerCommandSending; break;
    case "pending": commandMessage = h.workerCommandPending; break;
    case "partial": commandMessage = h.workerCommandPartial(fmt.number(command.sent), fmt.number(command.expected)); break;
    case "failed":
      commandMessage = command.httpStatus ? h.workerCommandHttpError(String(command.httpStatus)) : h.workerCommandFailed;
      break;
    case "no-delivery": commandMessage = h.workerCommandNoDelivery; break;
    case "unconfirmed": commandMessage = h.workerCommandUnconfirmed; break;
    case "unknown": commandMessage = h.workerCommandUnknown; break;
    case "confirmed": commandMessage = command.paused ? h.workerCommandPaused : h.workerCommandResumed; break;
  }

  const nodes = h.connectedNodes(connectedWorkers.length, fmt.number(connectedWorkers.length));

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
          <Stat label={h.entries} value={stats ? fmt.compact(stats.totalEntries) : "—"} />
          <Stat label={h.entriesPerSecond} value={stats ? (locale === "en" ? stats.entriesPerSec.toFixed(1) : fmt.number(stats.entriesPerSec, 1)) : "—"} />
          <Stat label={h.workers} value={stats ? fmt.number(stats.workers) : "—"} />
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
                title={h.filter(`status == ${s}`)}
                aria-pressed={activeStatus === s}
              >
                {fmt.compact(stats.byStatus[s])} {t.common.status[s] ?? s}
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
                  title={h.filter(`protocol == ${p}`)}
                  aria-pressed={activeProto === p}
                >
                  <span className="dot" style={{ background: PROTO_COLORS[p] ?? UNKNOWN_PROTO_COLOR }} />
                  {p} <b>{fmt.compact(n)}</b>
                </button>
              ))}
        </div>

        {!!stats?.broadcastDropped && (
          <span
            className="health-warn"
            title={h.droppedDetails(fmt.number(stats.broadcastDropped))}
          >
            ⚠ {h.dropped(fmt.compact(stats.broadcastDropped))}
          </span>
        )}

        <div className={`conn ${connected ? "on" : "off"}`} aria-live="polite">
          <span className="conn-dot" />
          {connected ? h.live : h.reconnecting}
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
                className={`toggle${session.state !== "stopped" && session.state !== "unavailable" ? " active" : ""}`}
                onClick={() => setPopOpen((o) => !o)}
                aria-expanded={popOpen}
                aria-haspopup="dialog"
                aria-controls={popOpen ? "capture-session-popover" : undefined}
                title={
                  session.state === "stopped" ? h.captureOffOpenDetails : h.openCaptureControls
                }
              >
                <span className={`capture-state ${session.state}`} aria-live="polite">
                  {h.captureState[session.state] ?? session.state}
                </span>{" "}
                <span aria-hidden="true">▾</span>
              </button>
              {popOpen && (
                <div className="capture-pop-menu" id="capture-session-popover" role="dialog" aria-label={h.captureSession}>
                  {session.state === "unavailable" ? (
                    <span className="capture-detail">{h.captureUnavailable}</span>
                  ) : session.state === "stopped" || session.state === "stopping" ? (
                    <>
                      <div className="capture-pop-row">
                        <CaptureTarget target={session.target} />
                      </div>
                      <div className="capture-pop-row">
                        <select aria-label={h.captureDuration} value={selectedDuration} onChange={(e) => setDuration(e.target.value)}>
                          {options.map((option) => <option key={option} value={option}>{option}</option>)}
                        </select>
                        <button type="button" className="toggle" disabled={!selectedDuration} onClick={() => start(selectedDuration)}>
                          {session.state === "stopping" ? h.restartCapture : h.startCapture}
                        </button>
                      </div>
                    </>
                  ) : (
                    <>
                      <span
                        className="capture-detail"
                        title={session.idleTimeout ? h.idleDetails(session.idleTimeout) : undefined}
                      >{h.captureWorkers(fmt.number(session.readyWorkers), fmt.number(session.desiredWorkers))}{session.expiresAt ? ` · ${h.timeLeft(fmt.durationMinSec(secondsLeft(session.expiresAt)))}` : ""}{session.idleTimeout ? ` · ${h.autoOff(session.idleTimeout)}` : ""}</span>
                      {confirmStop ? (
                        <div className="capture-pop-row">
                          <button
                            type="button"
                            className="toggle confirm-stop"
                            onClick={() => { setConfirmStop(false); stop(); }}
                          >{h.confirmStop}</button>
                          <button type="button" className="toggle" onClick={() => setConfirmStop(false)}>{h.cancel}</button>
                        </div>
                      ) : (
                        <button
                          type="button"
                          className="toggle active"
                          onClick={() => setConfirmStop(true)}
                          title={h.stopDetails}
                        >⏻ {h.stopCapture}</button>
                      )}
                    </>
                  )}
                </div>
              )}
            </div>
            {captureError && <span className="capture-error" title={captureError}>⚠ {h.captureUnavailable}</span>}
          </>
        ) : (
          <>
            <button
              type="button"
              className={`toggle capture-toggle${capturePaused ? " active" : ""}`}
              onClick={() => setCapturePaused(!capturePaused)}
              disabled={connectedWorkers.length === 0 || commandPending}
              title={
                connectedWorkers.length === 0
                  ? h.noWorkers
                  : capturePaused ? h.resumeDetails(nodes) : h.pauseDetails(nodes)
              }
            >
              {capturePaused ? `▶ ${h.resumeCapture}` : `⏸ ${h.pauseCapture}`}
            </button>
            <span role="status">{commandMessage}</span>
          </>
        )}
      </div>

      <LanguageSwitcher />
      <button
        type="button"
        className="icon-btn theme-toggle"
        onClick={toggleTheme}
        aria-pressed={theme === "dark"}
        aria-label={h.darkModeLabel}
        title={theme === "dark" ? h.lightMode : h.darkMode}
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

// Whole seconds left before expiresAt, never negative.
function secondsLeft(expiresAt: string): number {
  return Math.max(0, Math.ceil((new Date(expiresAt).getTime() - Date.now()) / 1_000));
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