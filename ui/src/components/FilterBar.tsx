import type { KeyboardEvent } from "react";
import { useEffect, useMemo, useRef, useState } from "react";
import { contextAt } from "../filterParse";
import { useFields } from "../useFields";
import { MAX_ENTRIES } from "../useHub";
import { downloadFile, entriesToCSV, entriesToJSON } from "../export";
import { entriesToPcap } from "../pcap";
import { hydrateEntries } from "../entryDetail";
import { chipClause, trafficParams, type FilterChip, type HistoricalRange } from "../query";
import type { Entry } from "../types";
import { ClipboardButton } from "./ClipboardButton";
import { SavedViews } from "./SavedViews";
import { FilterSuggest, pickInsertion, useSuggestItems } from "./FilterSuggest";

const EXAMPLES = [
  'http.method == "POST"',
  "response.status >= 500",
  'protocol == "postgres"',
  'redis.command contains "SET"',
  'dst.namespace == "shop"',
  'request.path contains "checkout"',
  'dst.ip == "10.0.0.0/8"',
];

// Recently-applied filters, persisted client-side so a returning session (or
// a typo-prone IFL expression) doesn't have to be retyped from scratch.
const RECENT_FILTERS_KEY = "k8shark.recentFilters";
const RECENT_FILTERS_CAP = 10;

function loadRecentFilters(): string[] {
  try {
    const raw = localStorage.getItem(RECENT_FILTERS_KEY);
    if (raw) return JSON.parse(raw);
  } catch {
    // corrupt/inaccessible storage — start fresh
  }
  return [];
}

// Records f as the most recent filter (deduplicated, capped), persisting the
// result. A blank filter (cleared, not "applied") is a no-op.
function saveRecentFilter(filters: string[], f: string): string[] {
  if (!f) return filters;
  const next = [f, ...filters.filter((x) => x !== f)].slice(0, RECENT_FILTERS_CAP);
  try {
    localStorage.setItem(RECENT_FILTERS_KEY, JSON.stringify(next));
  } catch {
    // storage full/disabled — history just won't survive a reload
  }
  return next;
}

interface Props {
  value: string;
  effectiveFilter?: string;
  chips?: FilterChip[];
  onRemoveChip?: (index: number) => void;
  onClearFilter?: () => void;
  onRestoreQuery?: () => void;
  onApply: (f: string) => void;
  paused: boolean;
  pausedCount: number;
  onTogglePause: () => void;
  onClear: () => void;
  view: "list" | "map" | "top" | "policies" | "namespaces" | "failures" | "compare" | "dns";
  onViewChange: (v: "list" | "map" | "top" | "policies" | "namespaces" | "failures" | "compare" | "dns") => void;
  count: number;
  truncated: boolean;
  filterError: string | null;
  entries: Entry[];
  historicalRange: HistoricalRange | null;
  ranked?: boolean;
  savedScope?: string;
  onApplySavedView?: (search: string) => void;
  permalink?: string;
}

export function FilterBar({
  value,
  effectiveFilter = value,
  chips = [],
  onRemoveChip,
  onClearFilter,
  onRestoreQuery,
  onApply,
  paused,
  pausedCount,
  onTogglePause,
  onClear,
  view,
  onViewChange,
  count,
  truncated,
  filterError,
  entries,
  historicalRange,
  ranked = false,
  savedScope,
  onApplySavedView,
  permalink,
}: Props) {
  const [draft, setDraft] = useState(value);
  const [caret, setCaret] = useState(value.length);
  const [focused, setFocused] = useState(false);
  const [open, setOpen] = useState(false);
  // -1 means no suggestion is highlighted: Enter submits the filter as
  // typed instead of picking one (see the reset effect and handleKeyDown's
  // Enter case below — auto-highlighting index 0 made Enter silently pick a
  // suggestion instead of applying an already-complete, valid filter).
  const [highlightIndex, setHighlightIndex] = useState(-1);
  const [recentFilters, setRecentFilters] = useState<string[]>(() => loadRecentFilters());
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    setDraft(value);
    setOpen(false);
  }, [value]);

  const { fields, byName, lazyValues } = useFields();
  const ctx = useMemo(() => contextAt(draft, caret), [draft, caret]);
  const { items, hint } = useSuggestItems(ctx, fields, byName, lazyValues);

  // An empty, focused input offers recent filter history instead of the full
  // (and, empty, unfiltered) field-name list — much more likely to be what's
  // wanted at that exact moment. Falls back to the normal suggestions once
  // there's no history yet (first run) or the user starts typing.
  const showingRecent = draft === "" && recentFilters.length > 0;
  const activeCount = showingRecent ? recentFilters.length : items.length;

  // Applies f (a full IFL expression, not a token) and records it as the most
  // recently used filter — shared by the recent-history list, Enter/Tab on a
  // highlighted history item, and the static EXAMPLES chips below.
  const applyAndRecord = (f: string) => {
    setRecentFilters((prev) => saveRecentFilter(prev, f));
    onApply(f);
  };

  // Reset the highlight whenever the candidate list changes shape, and open
  // the dropdown only while the input is actually focused (avoids it
  // reappearing after a filter is applied and focus has moved elsewhere).
  useEffect(() => {
    setHighlightIndex(-1);
    setOpen(focused && (activeCount > 0 || !!hint));
  }, [focused, activeCount, hint]);

  const updateCaretFrom = (el: HTMLInputElement) => setCaret(el.selectionStart ?? el.value.length);

  // Shared accept path for both mouse (via FilterSuggest's onPick) and
  // keyboard (Enter/Tab below) selection: splice the formatted insertion
  // into `draft` at the current token's span and move the caret to the end
  // of what was inserted.
  const handlePick = (insertText: string, newCaret: number) => {
    setDraft((prev) => prev.slice(0, ctx.tokenStart) + insertText + prev.slice(ctx.tokenEnd));
    setCaret(newCaret);
    setOpen(false);
    requestAnimationFrame(() => {
      const el = inputRef.current;
      if (el) {
        el.focus();
        el.setSelectionRange(newCaret, newCaret);
      }
    });
  };

  const handleKeyDown = (e: KeyboardEvent<HTMLInputElement>) => {
    if (!open || (activeCount === 0 && e.key !== "Escape")) return;
    switch (e.key) {
      case "ArrowDown":
        e.preventDefault();
        setHighlightIndex((i) => (i + 1) % activeCount);
        return;
      case "ArrowUp":
        e.preventDefault();
        setHighlightIndex((i) => (i <= 0 ? activeCount - 1 : i - 1));
        return;
      case "Enter": {
        // Only intercept Enter when the user has actually navigated to a
        // suggestion (highlightIndex >= 0); otherwise let it fall through to
        // the form's onSubmit so a fully-typed, valid filter applies on
        // Enter like any other text input, instead of silently picking
        // whatever suggestion happens to be listed first.
        if (showingRecent) {
          const f = recentFilters[highlightIndex];
          if (f) {
            e.preventDefault();
            setOpen(false);
            applyAndRecord(f);
          }
          return;
        }
        const item = items[highlightIndex];
        if (item) {
          e.preventDefault();
          const { text, caret: c } = pickInsertion(ctx, byName, item);
          handlePick(text, c);
        }
        return;
      }
      case "Tab": {
        if (showingRecent) {
          const f = recentFilters[highlightIndex];
          if (f) {
            setOpen(false);
            applyAndRecord(f);
          }
          return;
        }
        const item = items[highlightIndex];
        if (item) {
          // Don't preventDefault: let focus move on as Tab normally would,
          // after applying the pick synchronously.
          const { text, caret: c } = pickInsertion(ctx, byName, item);
          handlePick(text, c);
        }
        return;
      }
      case "Escape":
        e.preventDefault();
        setOpen(false);
        return;
      default:
        return;
    }
  };

  return (
    <div className="filterbar">
      <form
        className="filter-form"
        onSubmit={(e) => {
          e.preventDefault();
          setOpen(false);
          applyAndRecord(draft.trim());
        }}
      >
        <span className="filter-prompt">ifl›</span>
        <input
          id="filter-input"
          ref={inputRef}
          className="filter-input"
          placeholder='filter, e.g.  response.status >= 500 and dst.name == "checkout"'
          aria-label="IFL filter expression"
          role="combobox"
          aria-autocomplete="list"
          aria-expanded={open}
          aria-controls="filter-suggest-listbox"
          aria-activedescendant={
            open && (showingRecent ? recentFilters[highlightIndex] : items[highlightIndex])
              ? `filter-suggest-opt-${highlightIndex}`
              : undefined
          }
          value={draft}
          spellCheck={false}
          onChange={(e) => {
            setDraft(e.target.value);
            updateCaretFrom(e.target);
          }}
          onKeyUp={(e) => updateCaretFrom(e.currentTarget)}
          onClick={(e) => updateCaretFrom(e.currentTarget)}
          onSelect={(e) => updateCaretFrom(e.currentTarget)}
          onKeyDown={handleKeyDown}
          onFocus={() => setFocused(true)}
          onBlur={() => setFocused(false)}
        />
        {open &&
          (showingRecent ? (
            <div className="suggest" role="listbox" id="filter-suggest-listbox" aria-label="recent filters">
              {recentFilters.map((f, i) => (
                <div
                  key={f}
                  id={`filter-suggest-opt-${i}`}
                  role="option"
                  aria-selected={i === highlightIndex}
                  className={`suggest-item${i === highlightIndex ? " active" : ""}`}
                  onMouseDown={(e) => {
                    // mousedown (not click) fires before the input's blur handler.
                    e.preventDefault();
                    setOpen(false);
                    applyAndRecord(f);
                  }}
                >
                  <span className="suggest-label mono">{f}</span>
                </div>
              ))}
            </div>
          ) : (
            <FilterSuggest
              ctx={ctx}
              byName={byName}
              items={items}
              hint={hint}
              highlightIndex={highlightIndex}
              onPick={handlePick}
            />
          ))}
        {(draft || chips.length > 0) && (
          <button type="button" className="icon-btn" title="clear filter" aria-label="clear filter" onClick={() => {
            setDraft("");
            setOpen(false);
            if (onClearFilter) onClearFilter();
            else onApply("");
          }}>
            ✕
          </button>
        )}
        <button type="submit" className="apply-btn">
          Apply
        </button>
      </form>

      {(chips.length > 0 || onRestoreQuery) && (
        <div className="drilldown-chips" role="group" aria-label="Scope filters">
          {chips.map((chip, index) => {
            const clause = chipClause(chip);
            return (
              <button type="button" className="chip mono" key={`${chip.kind}:${chip.value}:${index}`}
                onClick={() => onRemoveChip?.(index)} aria-label={`Remove filter ${clause}`}>
                {clause} <span aria-hidden="true">×</span>
              </button>
            );
          })}
          {onRestoreQuery && <button type="button" className="toggle" onClick={onRestoreQuery}>Restore previous scope</button>}
        </div>
      )}

      {filterError && (
        <div className="filter-error" role="alert">
          invalid filter: {filterError}
        </div>
      )}

      <div className="filter-actions">
        <span className="count" aria-live="polite">
          {count} shown{truncated ? ` · showing latest ${MAX_ENTRIES}` : ""}
        </span>
        {!historicalRange && !ranked && (
          <button className={`toggle ${paused ? "active" : ""}`} onClick={onTogglePause}>
            {paused ? `▶ Resume${pausedCount > 0 ? ` (${pausedCount} new)` : ""}` : "⏸ Pause"}
          </button>
        )}
        <button className="toggle" onClick={onClear}>
          Clear
        </button>
        <div className="view-switch">
          <button className={view === "list" ? "active" : ""} onClick={() => onViewChange("list")}>
            List
          </button>
          <button className={view === "map" ? "active" : ""} onClick={() => onViewChange("map")}>
            Map
          </button>
          <button className={view === "top" ? "active" : ""} onClick={() => onViewChange("top")}>
            Top
          </button>
          <button type="button" className={view === "compare" ? "active" : ""} aria-pressed={view === "compare"}
            onClick={() => onViewChange("compare")} title="Compare traffic windows">
            Compare
          </button>
          <button type="button" className={view === "failures" ? "active" : ""} aria-pressed={view === "failures"}
            onClick={() => onViewChange("failures")}>
            Failures
          </button>
          <button type="button" className={view === "dns" ? "active" : ""} aria-pressed={view === "dns"}
            onClick={() => onViewChange("dns")} title="DNS queries and replies with inferred retry sequences">
            DNS
          </button>
          <button
            className={view === "policies" ? "active" : ""}
            onClick={() => onViewChange("policies")}
            title="Cilium network policies with live allowed/denied counts (Hubble)"
          >
            Policies
          </button>
          <button
            className={view === "namespaces" ? "active" : ""}
            onClick={() => onViewChange("namespaces")}
            title="Namespace crossings and suspected ingress hairpins"
          >
            Namespaces
          </button>
        </div>
        {savedScope !== undefined && onApplySavedView && <SavedViews search={savedScope} onApply={onApplySavedView} />}
        {permalink && <ClipboardButton label="Copy link" text={permalink} />}
        <ExportMenu entries={entries} filter={effectiveFilter} historicalRange={historicalRange} />
      </div>

      <div className="examples">
        {EXAMPLES.map((ex) => (
          <button key={ex} className="chip" onClick={() => applyAndRecord(ex)}>
            {ex}
          </button>
        ))}
      </div>
    </div>
  );
}

// ExportMenu downloads what the table is showing as JSON, CSV, or a
// synthesized PCAP. JSON/CSV are purely local — a Blob built from the entries
// already in the page, no server round trip. PCAP goes through the hub (see
// exportPcap) because it can cover far more than the browser happens to hold.
function ExportMenu({
  entries,
  filter,
  historicalRange,
}: {
  entries: Entry[];
  filter: string;
  historicalRange: HistoricalRange | null;
}) {
  const [open, setOpen] = useState(false);
  const [note, setNote] = useState("");
  const ref = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
    const onDocMouseDown = (ev: MouseEvent) => {
      if (ref.current && !ref.current.contains(ev.target as Node)) setOpen(false);
    };
    document.addEventListener("mousedown", onDocMouseDown);
    return () => document.removeEventListener("mousedown", onDocMouseDown);
  }, [open]);

  // Live rows carry no bodies; exports that need them fetch the full entries.
  const hydrate = () => hydrateEntries(entries, trafficParams(filter, historicalRange));

  // The hub synthesizes the same pcap server-side (internal/hub/pcap.go) from
  // its whole ring buffer, so exporting through GET /api/pcap isn't bounded by
  // the last MAX_ENTRIES this browser happened to receive — and it doesn't
  // make the tab build a multi-megabyte file byte by byte. The query mirrors
  // what's on screen: the active filter and, in historical mode, the brushed
  // window. A hub too old to serve the endpoint answers 404 (or the fetch
  // fails outright) — fall back to the local synthesis so a mismatched
  // deployment degrades instead of breaking the button.
  const exportPcap = async (): Promise<Uint8Array | Blob> => {
    const q = new URLSearchParams();
    if (filter) q.set("filter", filter);
    if (historicalRange) {
      q.set("since", historicalRange.since);
      q.set("until", historicalRange.until);
    }
    const qs = q.toString();
    try {
      const res = await fetch(`/api/pcap${qs ? `?${qs}` : ""}`);
      if (!res.ok) throw new Error(`pcap export: HTTP ${res.status}`);
      return await res.blob();
    } catch (err) {
      console.warn("hub pcap export unavailable, falling back to the local buffer", err);
      // A summary row has no payload bytes to synthesize a packet from.
      const full = await hydrate().then((r) => r.entries, () => entries);
      const kept = full.filter((e) => !e.compact);
      if (kept.length < full.length) {
        setNote(`Hub PCAP unavailable: ${full.length - kept.length} of ${full.length} entries could not be fetched and are not in the file.`);
      }
      return entriesToPcap(kept);
    }
  };

  // Closes the menu up front rather than after the work: the pcap path now
  // awaits the hub, and leaving the menu hanging open for the round trip
  // would read as an unresponsive click.
  const doExport = async (format: "json" | "csv" | "pcap") => {
    setOpen(false);
    const stamp = new Date().toISOString().replace(/[:.]/g, "-");
    setNote("");
    if (format === "json") {
      setNote("Fetching full entries…");
      // With the hub unreachable, the rows on screen are still worth saving.
      const { entries: full, missing } = await hydrate().catch(() => ({
        entries,
        missing: entries.filter((e) => e.compact).length,
      }));
      const suffix = missing ? "-partial" : "";
      downloadFile(entriesToJSON(full), `k8shark-entries-${stamp}${suffix}.json`, "application/json");
      setNote(missing
        ? `${missing} of ${full.length} could not be fetched (usually no longer retained): exported as summary rows ("compact": true).`
        : "");
    } else if (format === "csv") {
      downloadFile(entriesToCSV(entries), `k8shark-entries-${stamp}.csv`, "text/csv");
    } else {
      downloadFile(await exportPcap(), `k8shark-entries-${stamp}.pcap`, "application/vnd.tcpdump.pcap");
    }
  };

  return (
    <div className="col-picker" ref={ref}>
      <button
        type="button"
        className="toggle"
        onClick={() => {
          setNote("");
          setOpen((o) => !o);
        }}
        disabled={entries.length === 0}
        aria-expanded={open}
        aria-haspopup="true"
        title={entries.length === 0 ? "no entries to export yet" : `export ${entries.length} shown entries`}
      >
        export ▾
      </button>
      {open && (
        <div className="col-picker-menu" role="menu">
          <button type="button" className="col-picker-item" onClick={() => void doExport("json")}>
            as JSON (full entries)
          </button>
          <button type="button" className="col-picker-item" onClick={() => void doExport("csv")}>
            as CSV (summary columns)
          </button>
          <button
            type="button"
            className="col-picker-item"
            onClick={() => void doExport("pcap")}
            title="Synthesized by the hub from already-captured payload bytes and L4 metadata — not a live packet capture. Covers the hub's whole buffer for the current filter, not just the entries loaded here."
          >
            as PCAP
          </button>
        </div>
      )}
      {!open && note && <div className="col-picker-menu export-note" role="status">{note}</div>}
    </div>
  );
}
