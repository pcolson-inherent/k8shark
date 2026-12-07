import { memo, useRef, useState } from "react";
import { localInput, rangeLabel, trailingRange, type HistoricalRange } from "../query";

const PRESETS = [[5, "5m"], [15, "15m"], [60, "1h"]] as const;

export const RangeBar = memo(function RangeBar({ range, onChange, comparisonSwitch }: {
  range: HistoricalRange | null;
  onChange: (range: HistoricalRange | null) => void;
  comparisonSwitch?: { label: string; onClick: () => void };
}) {
  const [custom, setCustom] = useState(false);
  // The preset last clicked and the exact range it produced: a preset reads as
  // active only while that relative "last N" range is still the shared range,
  // so an equally long brush or fixed window shows as Custom instead.
  const [preset, setPreset] = useState<{ minutes: number; range: HistoricalRange } | null>(null);
  const [error, setError] = useState("");
  const customButton = useRef<HTMLButtonElement>(null);
  const { since, until } = range ?? (custom ? trailingRange(15) : { since: "", until: "" });

  const activePreset = range && preset?.range.since === range.since && preset.range.until === range.until
    ? preset.minutes : undefined;
  const customActive = !!range && activePreset === undefined;

  return (
    <div className="range-bar">
      <div className="view-switch" role="group" aria-label="Time range">
        <button type="button" className={range ? "" : "active"} aria-pressed={!range}
          onClick={() => { setCustom(false); onChange(null); }}>
          {range ? "Back to live" : "Live"}
        </button>
        {PRESETS.map(([minutes, label]) => (
          <button type="button" key={minutes} className={activePreset === minutes ? "active" : ""}
            aria-pressed={activePreset === minutes} onClick={() => {
              const next = trailingRange(minutes);
              setCustom(false);
              setPreset({ minutes, range: next });
              onChange(next);
            }}>
            {label}
          </button>
        ))}
        <button type="button" ref={customButton} className={customActive ? "active" : ""}
          aria-label={customActive ? "Custom (active)" : undefined}
          aria-expanded={custom} aria-controls={custom ? "custom-range" : undefined}
          onClick={() => { setError(""); setCustom(!custom); }}>Custom</button>
      </div>
      <span className="label" aria-live="polite" title={range ? `${since} – ${until}` : undefined}>{range ? rangeLabel(range) : "Live traffic"}</span>
      {comparisonSwitch && <button type="button" className="toggle" onClick={comparisonSwitch.onClick}>{comparisonSwitch.label}</button>}
      {custom && (
        <form id="custom-range" key={range ? since + until : "live"} onSubmit={(event) => {
          event.preventDefault();
          const fields = new FormData(event.currentTarget);
          const start = new Date(String(fields.get("start")));
          const end = new Date(String(fields.get("end")));
          if (!(start < end)) {
            setError("Enter an end time after the start.");
            return;
          }
          onChange({
            since: start.getTime() === Date.parse(since) ? since : start.toISOString(),
            until: end.getTime() === Date.parse(until) ? until : end.toISOString(),
          });
          setCustom(false);
          customButton.current?.focus();
        }}>
          <label>Start <input name="start" type="datetime-local" step="0.001" required defaultValue={localInput(since)} /></label>
          <label>End <input name="end" type="datetime-local" step="0.001" required defaultValue={localInput(until)} /></label>
          <button type="submit" className="toggle">Apply range</button>
          {error && <span role="alert">{error}</span>}
        </form>
      )}
    </div>
  );
});
