import { useEffect, useId, useState } from "react";
import { fetchErrorExplanation, watchDetail, type ErrorExplanation } from "../entryDetail";

export function ExplainError({ id }: { id: string }) {
  const panel = useId();
  const [open, setOpen] = useState(false);
  return (
    <section className="explain-error" aria-label="Error explanation">
      <button type="button" className="toggle" aria-expanded={open} aria-controls={panel}
        onClick={() => setOpen(!open)}>
        Explain this error
      </button>
      <div id={panel} hidden={!open}>
        {open && <ExplanationResult id={id} />}
      </div>
    </section>
  );
}

function ExplanationResult({ id }: { id: string }) {
  const [attempt, setAttempt] = useState(0);
  const [result, setResult] = useState<ErrorExplanation | "failed" | null>();
  useEffect(() => {
    let active: AbortController | undefined;
    const load = () => {
      active?.abort();
      const controller = new AbortController();
      active = controller;
      fetchErrorExplanation(id, controller.signal).then(
        (value) => { if (!controller.signal.aborted) setResult(value); },
        () => { if (!controller.signal.aborted) setResult("failed"); },
      );
    };
    const unwatch = watchDetail(id, () => {
      setResult(undefined);
      load();
    });
    load();
    return () => {
      unwatch();
      active?.abort();
    };
  }, [id, attempt]);

  if (result === undefined) return <p role="status">Loading explanation…</p>;
  if (result === null) return <p role="status">Entry no longer retained by the hub.</p>;
  if (result === "failed") return (
    <>
      <p role="status">Could not load the explanation.</p>
      <button type="button" className="toggle" onClick={() => {
        setResult(undefined);
        setAttempt((previous) => previous + 1);
      }}>Retry explanation</button>
    </>
  );

  return (
    <>
      <h3>Verified observations</h3>
      <p>Observed HTTP {result.statusCode} on the request recorded at <ObservationTime value={result.timestamp} />.</p>
      {result.currentReadiness && (
        <p>Current backend readiness as of <ObservationTime value={result.currentReadiness.observedAt} />:
          {" "}{result.currentReadiness.readyBackends} ready backends.</p>
      )}
      <h3>Candidate correlations</h3>
      <p>{result.backendReset
        ? <>Backend TCP reset on a connection linked by trace and endpoint evidence
          (entry recorded at <ObservationTime value={result.backendReset} />).</>
        : "No defensible correlation was found in the retained evidence window."}</p>
      <h3>Unknowns and missing evidence</h3>
      <p>Cause unknown. Capture coverage and backend readiness at the time of the request are unknown.</p>
      {!result.currentReadiness && <p>Current backend readiness is unavailable.</p>}
    </>
  );
}

function ObservationTime({ value }: { value: string }) {
  return <time dateTime={value}>{new Date(value).toLocaleString()}</time>;
}
