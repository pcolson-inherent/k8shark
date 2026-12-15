import { useRef, useState, type FormEvent } from "react";
import { DEFAULT_LIVE_MINUTES, type HistoricalRange } from "../query";

interface Explanation {
  window: HistoricalRange;
  observed: { at: string; node?: string; kind: string; match: string; detail: string }[];
  current?: { checkedAt: string; detail: string };
  cause: string;
  retainedSpan: string;
  missing: string[];
  truncated: boolean;
}

export function ExplainConnection({ range }: { range: HistoricalRange | null }) {
  const [result, setResult] = useState<Explanation>();
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  // Bumped on every submit and on every input edit. A response only applies
  // while its generation is still current, so a result or error from a lookup
  // whose inputs have since been edited never lingers under the new inputs.
  const generation = useRef(0);

  function invalidate() {
    generation.current += 1;
    setResult(undefined);
    setError("");
    setLoading(false);
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const { since, until } = range ?? { since: `${DEFAULT_LIVE_MINUTES}m`, until: "now" };
    const params = new URLSearchParams({
      source: String(form.get("source")).trim(),
      destination: String(form.get("destination")).trim(),
      since, until,
    });
    const request = ++generation.current;
    setLoading(true);
    setResult(undefined);
    setError("");
    try {
      const response = await fetch(`/api/explain-connection?${params}`);
      if (!response.ok) {
        throw new Error(response.status === 400 ? await response.text() : `Request failed (${response.status})`);
      }
      const explanation = await response.json() as Explanation;
      if (request === generation.current) setResult(explanation);
    } catch (reason) {
      if (request === generation.current) setError(reason instanceof Error ? reason.message : "Request failed");
    } finally {
      if (request === generation.current) setLoading(false);
    }
  }

  return (
    <details>
      <summary>Explain a connection</summary>
      <form className="top-controls" onSubmit={(event) => void submit(event)}>
        <label>Source pod <input name="source" placeholder="namespace/pod" required onChange={invalidate} /></label>
        <label>Destination <input name="destination" placeholder="ip:10.0.0.1:443" required onChange={invalidate} /></label>
        <button type="submit" disabled={loading}>{loading ? "Checking…" : "Explain"}</button>
      </form>
      <p>Use <code>ip:address[:port]</code> (bracket IPv6 with a port), <code>service:namespace/name</code>,
        or <code>dns:name</code> for DNS queries. {range ? "Using the selected range (maximum one hour)." : "Using the last 15 minutes."}</p>
      {error && <p role="alert">{error}</p>}
      {result && (
        <div aria-live="polite">
          <p>Cause · {result.cause}</p>
          <p>{new Date(result.window.since).toLocaleString()} – {new Date(result.window.until).toLocaleString()}</p>
          <h3>Observed evidence</h3>
          {result.observed.length === 0 ? <p>No matching retained evidence.</p> : (
            <ul>{result.observed.map((item, index) => (
              <li key={index}>{new Date(item.at).toLocaleString()} · {item.node && `${item.node} · `}{item.match} · {item.detail}</li>
            ))}</ul>
          )}
          {result.truncated && <p>Evidence is truncated.</p>}
          {result.current && (
            <>
              <h3>Current configuration</h3>
              <p>{new Date(result.current.checkedAt).toLocaleString()} · {result.current.detail}</p>
            </>
          )}
          <h3>Coverage and unknowns</h3>
          <p>Retained traffic span · {result.retainedSpan}</p>
          <ul>{result.missing.map((item) => <li key={item}>{item}</li>)}</ul>
        </div>
      )}
    </details>
  );
}
