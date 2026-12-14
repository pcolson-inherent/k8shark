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

// The eight dashboard views, in tab order. "compare" is labelled "Window
// diff" so it no longer collides with the pinned-entry "compare pinned"
// dialog (audit plan L4). Every tab renders with aria-pressed, not just
// three of them, and the group is a real <nav> landmark.
const VIEW_TABS: { view: Props["view"]; label: string; title?: string }[] = [
  { view: "list", label: "List" },
  { view: "map", label: "Map" },
  { view: "top", label: "Top" },
  { view: "compare", label: "Window diff", title: "Compare traffic windows" },
  { view: "failures", label: "Failures" },
  { view: "dns", label: "DNS", title: "DNS queries and replies with inferred retry sequences" },
  { view: "policies", label: "Policies", title: "Cilium network policies with live allowed/denied counts (Hubble)" },
  { view: "namespaces", label: "Namespaces", title: "Namespace crossings and suspected ingress hairpins" },
];

const RECENT_FILTERS_CAP = 10;

function rememberFilter(filters: string[], f: string): string[] {
  if (!f) return filters;
  return [f, ...filters.filter((x) => x !== f)].slice(0, RECENT_FILTERS_CAP);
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
  const [editedDraft, setDraft] = useState(value);
  const [previousValue, setPreviousValue] = useState(value);
  const draft = value === previousValue ? editedDraft : value;
  const [caret, setCaret] = useState(value.length);
  const [focused, setFocused] = useState(false);
  const [open, setOpen] = useState(false);
  // -1 means no suggestion is highlighted: Enter submits the filter as
  // typed instead of picking one (see the candidate reset and handleKeyDown's
  // Enter case below — auto-highlighting index 0 made Enter silently pick a
  // suggestion instead of applying an already-complete, valid filter).
  const [highlightIndex, setHighlightIndex] = useState(-1);
  const [recentFilters, setRecentFilters] = useState<string[]>([]);
  useEffect(() => {
    try {
      localStorage.removeItem("k8shark.recentFilters");
    } catch {
      // Storage may be disabled; recent filters are kept only in memory.
    }
  }, []);
  const inputRef = useRef<HTMLInputElement>(null);

  if (value !== previousValue) {
    setPreviousValue(value);
    setDraft(value);
    setOpen(false);
  }

  const { fields, byName, lazyValues } = useFields();
  const ctx = useMemo(() => contextAt(draft, caret), [draft, caret]);
  const { items, hint } = useSuggestItems(ctx, fields, byName, lazyValues);

  // An empty, focused input opens the dropdown with the recent filter history
  // plus the static EXAMPLES (audit plan L4 moved them out of a permanent
  // chip row under the filter bar) instead of the full (and, empty,
  // unfiltered) field-name list. Typing switches back to the normal
  // suggestions for whatever is being typed.
  const examplesMode = draft === "";
  const showingRecent = examplesMode && recentFilters.length > 0;
  // Recent filters then EXAMPLES form one keyboard-navigable option list, so
  // the examples are reachable with ArrowDown/Enter like any suggestion.
  const examplesList = useMemo(
    () => (examplesMode ? [...recentFilters, ...EXAMPLES] : []),
    [examplesMode, recentFilters],
  );
  const activeCount = examplesMode ? examplesList.length : items.length;

  // Applies f (a full IFL expression, not a token) and records it as the most
  // recently used filter — shared by the recent-history list, Enter/Tab on a
  // highlighted history item, and the EXAMPLES list in the dropdown.
  const applyAndRecord = (f: string) => {
    setRecentFilters((prev) => rememberFilter(prev, f));
    onApply(f);
  };

  // Reset the highlight whenever the candidate list changes shape, and open
  // the dropdown only while the input is actually focused (avoids it
  // reappearing after a filter is applied and focus has moved elsewhere).
  // Examples mode always has something to offer, so an empty focused input
  // opens it even before the field list has loaded.
  const [previousOptions, setPreviousOptions] = useState({ focused, examplesMode, activeCount, hint });
  if (focused !== previousOptions.focused || examplesMode !== previousOptions.examplesMode ||
      activeCount !== previousOptions.activeCount || hint !== previousOptions.hint) {
    setPreviousOptions({ focused, examplesMode, activeCount, hint });
    setHighlightIndex(-1);
    setOpen(focused && (examplesMode || activeCount > 0 || !!hint));
  }

  const renderExampleOption = (f: string, i: number, example: boolean) => (
    <div
      key={`${example ? "ex" : "recent"}-${f}`}
      id={`filter-suggest-opt-${i}`}
      role="option"
      aria-selected={i === highlightIndex}
      className={`suggest-item${example ? " suggest-example" : ""}${i === highlightIndex ? " active" : ""}`}
      onMouseDown={(e) => {
        // mousedown (not click) fires before the input's blur handler, and
        // preventDefault keeps the input focused.
        e.preventDefault();
        applyAndRecord(f);
      }}
    >
      {example ? f : <span className="suggest-label mono">{f}</span>}
    </div>
  );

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
        if (examplesMode) {
          const f = examplesList[highlightIndex];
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
        if (examplesMode) {
          const f = examplesList[highlightIndex];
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
          aria-controls={open ? "filter-suggest-listbox" : undefined}
          aria-activedescendant={
            open && (examplesMode ? examplesList[highlightIndex] : items[highlightIndex])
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
        {open && examplesMode && (
          // Empty-input dropdown (audit plan L4): recent filter history on top,
          // then the static examples that used to live in a permanent chip row
          // under the filter bar. Both are options of one listbox, navigated
          // from the input via aria-activedescendant (never focusable, so Tab
          // out of the input doesn't land on a node that blur then removes).
          <div
            className="suggest"
            role="listbox"
            id="filter-suggest-listbox"
            aria-label={showingRecent ? "recent filters and examples" : "examples"}
          >
            {showingRecent && (
              <div role="group" aria-label="recent filters">
                {recentFilters.map((f, i) => renderExampleOption(f, i, false))}
              </div>
            )}
            <div role="group" aria-labelledby="filter-suggest-examples-heading">
              <div className="suggest-heading" id="filter-suggest-examples-heading" role="presentation">
                Examples
              </div>
              {EXAMPLES.map((ex, j) => renderExampleOption(ex, recentFilters.length + j, true))}
            </div>
          </div>
        )}
        {open && !examplesMode && (
          <FilterSuggest
            ctx={ctx}
            byName={byName}
            items={items}
            hint={hint}
            highlightIndex={highlightIndex}
            onPick={handlePick}
          />
        )}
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
        <div className="actions-left">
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
        </div>
        {/* View navigation is a real nav landmark (audit plan L4): every tab
            carries aria-pressed, so the current view is exposed to assistive
            tech like any other toggle, not just styled as "active". */}
        <nav className="view-switch view-nav" aria-label="Views">
          {VIEW_TABS.map((t) => (
            <button
              key={t.view}
              type="button"
              className={view === t.view ? "active" : ""}
              aria-pressed={view === t.view}
              onClick={() => onViewChange(t.view)}
              title={t.title}
            >
              {t.label}
            </button>
          ))}
        </nav>
        <div className="actions-right">
          {savedScope !== undefined && onApplySavedView && <SavedViews search={savedScope} onApply={onApplySavedView} />}
          {permalink && <ClipboardButton label="Copy link" text={permalink} />}
          <ExportMenu entries={entries} filter={effectiveFilter} historicalRange={historicalRange} />
        </div>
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
  const [pcapFailed, setPcapFailed] = useState(false);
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

  // The hub export covers the retained buffer, which can exceed the local rows.
  const exportPcap = async (): Promise<Blob> => {
    const q = new URLSearchParams();
    if (filter) q.set("filter", filter);
    if (historicalRange) {
      q.set("since", historicalRange.since);
      q.set("until", historicalRange.until);
    }
    const qs = q.toString();
    const res = await fetch(`/api/pcap${qs ? `?${qs}` : ""}`);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return await res.blob();
  };

  const exportLocalPcap = async () => {
    setPcapFailed(false);
    setNote("Fetching visible rows…");
    const full = await hydrate().then((r) => r.entries, () => entries);
    const kept = full.filter((e) => !e.compact);
    const stamp = new Date().toISOString().replace(/[:.]/g, "-");
    downloadFile(entriesToPcap(kept), `k8shark-entries-${stamp}-partial.pcap`, "application/vnd.tcpdump.pcap");
    setNote(`Partial PCAP exported from ${kept.length} of ${full.length} visible rows. Other retained entries are not included.`);
  };

  // Closes the menu up front rather than after the work: the pcap path now
  // awaits the hub, and leaving the menu hanging open for the round trip
  // would read as an unresponsive click.
  const doExport = async (format: "json" | "csv" | "pcap") => {
    setOpen(false);
    const stamp = new Date().toISOString().replace(/[:.]/g, "-");
    setNote("");
    setPcapFailed(false);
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
      try {
        downloadFile(await exportPcap(), `k8shark-entries-${stamp}.pcap`, "application/vnd.tcpdump.pcap");
      } catch (err) {
        const detail = err instanceof Error ? err.message : "Network error";
        setNote(`Hub PCAP export failed (${detail}). No file was downloaded.`);
        setPcapFailed(true);
      }
    }
  };

  return (
    <div className="col-picker" ref={ref}>
      <button
        type="button"
        className="toggle"
        onClick={() => {
          setNote("");
          setPcapFailed(false);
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
      {!open && note && <div className="col-picker-menu export-note" role="status">
        {note}
        {pcapFailed && <>
          <button type="button" className="col-picker-item" onClick={() => void doExport("pcap")}>Retry hub PCAP</button>
          <button type="button" className="col-picker-item" onClick={() => void exportLocalPcap()}>Export visible rows as partial PCAP</button>
        </>}
      </div>}
    </div>
  );
}
