import "../coverage-analysis.css";

export function LoadingState({ label }: { label: string }) {
  return (
    <div className="analysis-loading" role="status">
      <span>{label}</span>
      <div className="skeleton-row" aria-hidden="true" />
      <div className="skeleton-row" aria-hidden="true" />
    </div>
  );
}
