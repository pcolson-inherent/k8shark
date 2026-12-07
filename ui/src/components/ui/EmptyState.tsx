import type { ReactNode } from "react";

/**
 * Shared empty/explained-state. Every empty view must say WHY it is empty
 * (capture off? filter too narrow? request failed?) — that is why the
 * description is a required prop rather than optional garnish.
 */
export function EmptyState({
  title,
  description,
  action,
}: {
  title: string;
  description: ReactNode;
  action?: ReactNode;
}) {
  return (
    <div className="empty-state" role="status">
      <p className="empty-state-title">{title}</p>
      <p className="empty-state-description">{description}</p>
      {action && <div className="empty-state-action">{action}</div>}
    </div>
  );
}
