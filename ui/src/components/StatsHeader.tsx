import { CaptureTarget } from "./CaptureTarget";
import { memo, useEffect, useState } from "react";
import type { Stats, StatsPoint } from "../types";
import { PROTO_COLORS } from "../constants";
import { Sparkline } from "./Sparkline";
import { useTheme } from "../useTheme";
import { useWorkers } from "../useWorkers";
import { useI18n } from "../i18n";
import { LanguageSwitcher } from "../i18n/LanguageSwitcher";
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
  const { locale, t, fmt } = useI18n();
  const h = t.header;
  const { theme, toggleTheme } = useTheme();
  const { workers, setCapturePaused } = useWorkers();
  const { session, error: captureError, start, stop } = capture;
  const [duration, setDuration] = useState("15m");
  useEffect(() => { if (session?.defaultDuration) setDuration(session.defaultDuration); }, [session?.defaultDuration]);
  const connectedWorkers = workers.filter((w) => w.connected);
  const capturePaused = connectedWorkers.length > 0 && connectedWorkers.every((w) => w.capturePaused);

  const nodes = h.connectedNodes(connectedWorkers.length, fmt.number(connectedWorkers.length));
  const themeAction = theme === "dark" ? h.lightMode : h.darkMode;

  return (
    <header className="header">
      <div className="brand">
        <span className="logo">🦈</span>
        <span className="brand-name">k8shark</span>
      </div>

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
                style={{ borderColor: PROTO_COLORS[p] ?? "#888" }}
                onClick={() => onProtoClick?.(p)}
                title={h.filter(`protocol == ${p}`)}
                aria-pressed={activeProto === p}
              >
                <span className="dot" style={{ background: PROTO_COLORS[p] ?? "#888" }} />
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

      {session ? (
        <div className="capture-session" aria-live="polite">
          <span
            className={`capture-state ${session.state}`}
            title={session.state === "stopped" ? h.captureOffDetails : undefined}
          >{h.captureState[session.state] ?? session.state}</span>
          {session.state === "stopped" ? <>
            <CaptureTarget target={session.target} />
            <select aria-label={h.captureDuration} value={duration} onChange={(e) => setDuration(e.target.value)}>
              <option value={session.defaultDuration}>{session.defaultDuration}</option>
              <option value="30m">30m</option>
              <option value={session.maxDuration}>{session.maxDuration}</option>
            </select>
            <button type="button" className="toggle" onClick={() => start(duration)}>{h.startCapture}</button>
          </> : <>
            <span
              className="capture-detail"
              title={session.idleTimeout ? h.idleDetails(session.idleTimeout) : undefined}
            >{h.captureWorkers(fmt.number(session.readyWorkers), fmt.number(session.desiredWorkers))}{session.expiresAt ? ` · ${h.timeLeft(fmt.durationMinSec((Date.parse(session.expiresAt) - Date.now()) / 1_000))}` : ""}{session.idleTimeout ? ` · ${h.autoOff(session.idleTimeout)}` : ""}</span>
            <button
              type="button"
              className="toggle active"
              onClick={stop}
              disabled={session.state === "stopping"}
              title={h.stopDetails}
            >⏻ {h.stopCapture}</button>
          </>}
          {captureError && <span className="capture-error" title={captureError}>⚠ {h.captureUnavailable}</span>}
        </div>
      ) : <button
        type="button"
        className={`toggle capture-toggle${capturePaused ? " active" : ""}`}
        onClick={() => setCapturePaused(!capturePaused)}
        disabled={connectedWorkers.length === 0}
        title={
          connectedWorkers.length === 0
            ? h.noWorkers
            : capturePaused ? h.resumeDetails(nodes) : h.pauseDetails(nodes)
        }
      >
        {capturePaused ? `▶ ${h.resumeCapture}` : `⏸ ${h.pauseCapture}`}
      </button>}

      <LanguageSwitcher />
      <button
        type="button"
        className="icon-btn theme-toggle"
        onClick={toggleTheme}
        title={themeAction}
        aria-label={themeAction}
      >
        {theme === "dark" ? "☀️" : "🌙"}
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
