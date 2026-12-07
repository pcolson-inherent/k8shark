import type { ReactNode } from "react";

/**
 * Shared inline message. `tone` drives the semantic border/background:
 * - "info": neutral accent (default)
 * - "warn": actionable warning (worker starting, stale data…)
 * - "err": failure the user should act on
 *
 * The `.notice` classes are the shared primitive in styles.css; new call
 * sites should prefer this component over hand-rolled message divs.
 */
export function Notice({
  tone = "info",
  role = tone === "err" ? "alert" : undefined,
  children,
}: {
  tone?: "info" | "warn" | "err";
  role?: "status" | "alert";
  children: ReactNode;
}) {
  return (
    <div className={`notice notice--${tone}`} role={role}>
      {children}
    </div>
  );
}
