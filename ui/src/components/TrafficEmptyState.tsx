import { CaptureTarget } from "./CaptureTarget";
import type { CaptureSession } from "../useCaptureSession";

export function TrafficEmptyState({
  requestError,
  retry,
  loading,
  session,
  startCapture,
  filter,
  filterError,
  clearFilter,
  fixedRange,
  connected,
  paused,
}: {
  requestError: string | null;
  retry: () => void;
  loading: boolean;
  session: CaptureSession | null;
  startCapture: () => void;
  filter: string;
  filterError: string | null;
  clearFilter: () => void;
  fixedRange: boolean;
  connected: boolean;
  paused: boolean;
}) {
  if (requestError) {
    return (
      <div className="traffic-empty">
        <span role="alert">Request failed. {requestError}</span>
        <button type="button" className="toggle" onClick={retry}>Retry</button>
      </div>
    );
  }
  if (loading) return <span role="status">Loading entries…</span>;
  if (!fixedRange && session?.enabled) {
    if (session.state === "unavailable") return <span role="status">Capture session status unavailable</span>;
    if (session.state === "stopped") {
      return (
        <div className="traffic-empty">
          <span role="status">Capture off</span>
          <CaptureTarget target={session.target} />
          <button type="button" className="toggle" onClick={startCapture}>Start capture</button>
        </div>
      );
    }
    if (session.state === "starting" || (session.state === "running" && session.desiredWorkers > 0 && !session.readyWorkers)) {
      return <span role="status">Workers starting</span>;
    }
  }
  if (!fixedRange && !connected) return <span role="status">Connecting to hub…</span>;
  if (!fixedRange && paused) return <span role="status">Live stream paused</span>;
  if (filter) {
    return (
      <div className="traffic-empty">
        <span role="status">{filterError ? "Check the filter expression" : "No matches for this filter"}</span>
        <button type="button" className="toggle" onClick={clearFilter}>Clear filter</button>
      </div>
    );
  }
  return <span role="status">{fixedRange ? "No retained traffic in this time range" : "Waiting for traffic…"}</span>;
}
