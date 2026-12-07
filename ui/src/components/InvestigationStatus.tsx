import { useEffect, useState } from "react";
import { Notice } from "./ui/Notice";
import "./coverage-analysis.css";

export function InvestigationStatus({ error, updatedAt, retry, message }: {
  error?: boolean;
  updatedAt?: number | null;
  retry: () => void;
  message?: string;
}) {
  const [now, setNow] = useState(Date.now);
  useEffect(() => {
    if (updatedAt == null) return;
    const id = setInterval(() => setNow(Date.now()), 1_000);
    return () => clearInterval(id);
  }, [updatedAt]);

  return (
    <>
      {updatedAt != null && (
        <span className="top-total">
          Updated {Math.max(0, Math.floor((now - updatedAt) / 1_000))}s ago
        </span>
      )}
      {error && (
        <Notice tone={updatedAt == null ? "err" : "warn"} role="alert">
          <div className="analysis-notice-content">
            <span>{message ?? (updatedAt == null ? "Request failed." : "Stale results · refresh failed.")}</span>
            <button type="button" className="toggle" onClick={retry}>Retry</button>
          </div>
        </Notice>
      )}
    </>
  );
}
