import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { effectiveFilter, incidentLink, incidentParams, readIncidentQuery, type HistoricalRange, type IncidentQuery } from "./query";
import { RangeBar } from "./components/RangeBar";
import { useHub } from "./useHub";
import { useCaptureSession } from "./useCaptureSession";
import { fetchDetail } from "./entryDetail";
import { StatsHeader } from "./components/StatsHeader";
import { FilterBar } from "./components/FilterBar";
import { ErrorBoundary } from "./components/ErrorBoundary";
import { Timeline } from "./components/Timeline";
import { TrafficTable } from "./components/TrafficTable";
import { TrafficEmptyState } from "./components/TrafficEmptyState";
import { EntryDetail } from "./components/EntryDetail";
import { ServiceMap } from "./components/ServiceMap";
import { InvestigationStatus } from "./components/InvestigationStatus";
import { LoadingState } from "./components/ui/LoadingState";
import { FailuresView } from "./components/FailuresView";
import { DnsView } from "./components/DnsView";
import { TrafficDiffView } from "./components/TrafficDiffView";
import { TopView } from "./components/TopView";
import { CompareView } from "./components/CompareView";
import { PoliciesView } from "./components/PoliciesView";
import { NamespacesView } from "./components/NamespacesView";
import { KonamiShark } from "./components/KonamiShark";
import { isTypingTarget } from "./dom";
import type { Entry, TrafficDiffWindows } from "./types";

type View = "list" | "map" | "top" | "policies" | "namespaces" | "failures" | "compare" | "dns";

// parseView maps the ?view= query param to a View, defaulting to the list.
function parseView(search: string): View {
  const params = new URLSearchParams(search);
  const v = params.get("view");
  if (v === null && params.get("focus")) return "map";
  return v === "map" || v === "top" || v === "policies" || v === "namespaces" || v === "failures" || v === "compare" || v === "dns" ? v : "list";
}

function focusFilter() {
  document.getElementById("filter-input")?.focus();
}

export function App() {
  const [query, setQuery] = useState(() => readIncidentQuery(new URLSearchParams(location.search)));
  const { base, chips, range } = query;
  const [previousQuery, setPreviousQuery] = useState<IncidentQuery | null>(null);
  const filter = useMemo(() => effectiveFilter(base, chips), [base, chips]);
  const [view, setView] = useState<View>(() => parseView(location.search));
  const [mapFocus, setMapFocus] = useState(() => new URLSearchParams(location.search).get("focus") ?? "");
  const [slowest, setSlowest] = useState(() => new URLSearchParams(location.search).get("sort") === "elapsedMs");
  const ranked = view === "list" && slowest;
  const hub = useHub(filter, range, ranked);
  const capture = useCaptureSession();
  const { paused, setPaused } = hub;
  const [pendingEntry, setPendingEntry] = useState(() => new URLSearchParams(location.search).get("entry"));
  const [entryError, setEntryError] = useState<"missing" | "failed" | null>(null);
  const [selected, setSelected] = useState<Entry | null>(null);
  const [keepListFocus, setKeepListFocus] = useState(false);
  const [pinned, setPinned] = useState<Entry[]>([]);
  const [showCompare, setShowCompare] = useState(false);
  const compareTrigger = useRef<(() => void) | null>(null);

  // Selecting a row to read its detail auto-pauses the live stream (unless
  // already paused), so the table doesn't keep scrolling out from under
  // whatever you're analyzing; closing the panel resumes it. autoPausedRef
  // tracks whether the *current* pause came from that auto-pause rather than
  // an explicit user choice, so closing the panel only resumes what selecting
  // it paused — a pause the user set manually (button, spacebar) before or
  // during selection is left alone.
  const autoPausedRef = useRef(false);
  const rowPressPausedRef = useRef(false);
  const detailTriggerRef = useRef<HTMLElement | null>(null);
  const focusListOnOpen = useRef(false);

  useLayoutEffect(() => {
    if (view === "list" && focusListOnOpen.current) {
      focusListOnOpen.current = false;
      document.getElementById("traffic-list")?.focus();
    }
  }, [view]);

  // Freeze a mouse press before a virtualized row can move away. A cancelled
  // press releases only the pause it acquired; touch remains scrollable.
  const beginRowPress = useCallback(() => {
    if (!range && !ranked && !paused) {
      autoPausedRef.current = true;
      rowPressPausedRef.current = true;
      setPaused(true);
    }
  }, [range, ranked, paused, setPaused]);

  const cancelRowPress = useCallback(() => {
    if (rowPressPausedRef.current) {
      rowPressPausedRef.current = false;
      autoPausedRef.current = false;
      setPaused(false);
    }
  }, [setPaused]);

  const selectEntry = useCallback(
    (e: Entry, keepFocus = false) => {
      rowPressPausedRef.current = false;
      setKeepListFocus(keepFocus);
      if (document.activeElement instanceof HTMLElement) detailTriggerRef.current = document.activeElement;
      if (!range && !ranked && !paused) {
        autoPausedRef.current = true;
        setPaused(true);
      }
      setPendingEntry(null);
      setEntryError(null);
      setSelected(e);
    },
    [paused, range, ranked, setPaused]
  );

  const closeSelection = useCallback(() => {
    setPendingEntry(null);
    setEntryError(null);
    setSelected(null);
    if (autoPausedRef.current) {
      autoPausedRef.current = false;
      setPaused(false);
    }
  }, [setPaused]);

  const closeDetail = useCallback(() => {
    closeSelection();
    const trigger = detailTriggerRef.current;
    if (trigger?.isConnected && trigger !== document.body) trigger.focus();
    else focusFilter();
  }, [closeSelection]);

  // Any explicit pause/resume (button or spacebar) takes ownership away from
  // the auto-pause bookkeeping above, so closing the detail panel afterward
  // won't override what the user just chose.
  const togglePauseManual = useCallback(() => {
    autoPausedRef.current = false;
    rowPressPausedRef.current = false;
    setPaused(!paused);
  }, [paused, setPaused]);

  // Pin up to two entries for the compare view; pinning a third drops the
  // oldest pin. Pinning holds a snapshot of the entry, not just its id, so a
  // pin survives the entry aging out of the live buffer. A live row is
  // upgraded to the full entry right away, while the hub still retains it.
  //
  // Every callback handed down from here is a useCallback with no (or only
  // rarely-changing) dependencies. App re-renders on every rAF flush of the
  // live stream, so a fresh closure per render would change a prop identity
  // 60x/s and defeat the memo() on TrafficTable — and, through onTogglePin,
  // the memo() on every single Row inside it.
  const togglePin = useCallback((e: Entry) => {
    setPinned((prev) => {
      if (prev.some((p) => p.id === e.id)) return prev.filter((p) => p.id !== e.id);
      if (prev.length >= 2) return [prev[1], e];
      return [...prev, e];
    });
    if (!e.compact) return;
    fetchDetail(e.id).then(
      (full) => {
        if (full) setPinned((prev) => prev.map((p) => (p === e ? full : p)));
      },
      () => {} // CompareView retries and reports it
    );
  }, []);

  const openCompare = useCallback((restoreFocus: () => void) => {
    compareTrigger.current = restoreFocus;
    setShowCompare(true);
  }, []);
  const restoreCompareFocus = useCallback(() => compareTrigger.current?.(), []);
  const closeCompare = useCallback(() => setShowCompare(false), []);

  const onApply = useCallback(
    (f: string) => {
      setQuery((current) => ({ ...current, base: f }));
      closeSelection();
    },
    [closeSelection]
  );

  const resetSelectionAndPause = useCallback(() => {
    closeSelection();
    setPaused(false);
  }, [closeSelection, setPaused]);

  const applySavedView = useCallback((search: string) => {
    const params = new URLSearchParams(search);
    resetSelectionAndPause();
    setPreviousQuery(null);
    setQuery(readIncidentQuery(params));
    setView(parseView(search));
    setMapFocus(params.get("focus") ?? "");
    setSlowest(params.get("sort") === "elapsedMs");
  }, [resetSelectionAndPause]);

  const changeRange = useCallback((next: HistoricalRange | null) => {
    resetSelectionAndPause();
    setQuery((current) => ({ ...current, range: next }));
    if (!next) setSlowest(false);
  }, [resetSelectionAndPause]);
  const selectRange = useCallback((since: string, until: string) => changeRange({ since, until }), [changeRange]);

  // Resolve a ?entry=<id> permalink on first load. Not necessarily in the
  // live/replayed buffer yet (or ever, if it aged out) — fetch it directly.
  useEffect(() => {
    if (!pendingEntry) return;
    const controller = new AbortController();
    fetch(`/api/entry/${encodeURIComponent(pendingEntry)}`, { signal: controller.signal })
      .then((r) => {
        if (controller.signal.aborted) return;
        if (r.status === 404) setEntryError("missing");
        else if (!r.ok) setEntryError("failed");
        else return r.json();
      })
      .then((entry) => {
        if (!controller.signal.aborted && entry) selectEntry(entry);
      })
      .catch(() => {
        if (!controller.signal.aborted) setEntryError("failed");
      });
    return () => controller.abort();
    // Only fetch when resolving the permalink; selecting can change pause state.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [pendingEntry]);

  const scopeSearch = useMemo(() => {
    const params = incidentParams(query);
    if (view !== "list" || mapFocus) params.set("view", view);
    if (mapFocus) params.set("focus", mapFocus);
    if (ranked) {
      params.set("sort", "elapsedMs");
      params.set("order", "desc");
    }
    return params.toString();
  }, [query, view, mapFocus, ranked]);
  const entryId = selected?.id ?? pendingEntry;
  const permalink = useMemo(() => incidentLink(scopeSearch, entryId).href, [scopeSearch, entryId]);

  // Share the same URL state with the address bar and clipboard.
  useEffect(() => {
    history.replaceState(null, "", permalink);
  }, [permalink]);

  const activeProto = chips.find((chip) => chip.kind === "protocol")?.value;
  const activeStatus = chips.find((chip) => chip.kind === "status")?.value;

  const toggleHeaderChip = useCallback((kind: "protocol" | "status", value: string) => {
    setQuery((current) => {
      const active = current.chips.find((chip) => chip.kind === kind);
      const rest = current.chips.filter((chip) => chip.kind !== kind);
      return { ...current, chips: active?.value === value ? rest : [...rest, { kind, value }] };
    });
    closeSelection();
  }, [closeSelection]);
  const onProtoClick = useCallback((value: string) => toggleHeaderChip("protocol", value), [toggleHeaderChip]);
  const onStatusClick = useCallback((value: string) => toggleHeaderChip("status", value), [toggleHeaderChip]);

  const removeChip = useCallback((index: number) => {
    setQuery((current) => ({ ...current, chips: current.chips.filter((_, i) => i !== index) }));
    closeSelection();
    focusFilter();
  }, [closeSelection]);

  const clearFilter = useCallback(() => {
    setQuery((current) => ({ ...current, base: "", chips: [] }));
    closeSelection();
    focusFilter();
  }, [closeSelection]);

  const openTrace = useCallback((clause: string) => {
    setPreviousQuery((previous) => previous ?? query);
    resetSelectionAndPause();
    setQuery({ base: clause, chips: [], range: null });
    setSlowest(false);
    focusFilter();
  }, [resetSelectionAndPause, query]);

  const restoreQuery = useCallback(() => {
    if (!previousQuery) return;
    resetSelectionAndPause();
    setQuery(previousQuery);
    setPreviousQuery(null);
    focusFilter();
  }, [resetSelectionAndPause, previousQuery]);

  // Global shortcuts: "/" focuses the filter (unless already typing
  // somewhere), space toggles pause (only when nothing specific has focus,
  // so it doesn't fight a focused row/button's own Space handling), Escape
  // closes the detail panel.
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.defaultPrevented || document.activeElement?.closest("dialog[open]")) return;
      if (e.key === "/" && !isTypingTarget(e.target)) {
        e.preventDefault();
        focusFilter();
      } else if (e.key === " " && !range && !ranked && document.activeElement === document.body) {
        e.preventDefault();
        autoPausedRef.current = false;
        rowPressPausedRef.current = false;
        setPaused(!paused);
      } else if (e.key === "Escape" && selected) {
        closeDetail();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [paused, range, ranked, setPaused, selected, closeDetail]);

  // Keep the selected entry object in sync with the freshest list reference.
  //
  // Deliberately a plain find(), gated on there being a selection at all: this
  // used to build an id→entry Map over the whole buffer (UI-8), which re-indexed
  // 2k–10k entries on every rAF flush — hub.entries gets a fresh identity each
  // frame — purely to resolve the single id we already hold. Don't re-add the
  // Map: one linear scan of a fresh array is strictly cheaper than building an
  // index over it, and with nothing selected we do no work at all. The
  // `?? selected` fallback is load-bearing: a ?entry= permalink resolves an
  // entry that may never be in the live buffer (see the fetch effect above).
  const selectedLive = useMemo(
    () => (selected ? hub.entries.find((e) => e.id === selected.id) ?? selected : null),
    [selected, hub.entries]
  );

  const pinnedIds = useMemo(() => new Set(pinned.map((p) => p.id)), [pinned]);

  // Applying a clause from the map/top views also switches back to the list.
  // Memoised for the same reason as the callbacks above: ServiceMap memoises
  // its node subcomponents on this identity.
  const applyClauseAndShowList = useCallback(
    (clause: string, focusList = false) => {
      setQuery((current) => current.chips.some((chip) => chip.kind === "clause" && chip.value === clause)
        ? current : { ...current, chips: [...current.chips, { kind: "clause", value: clause }] });
      closeSelection();
      setView("list");
      if (focusList) focusListOnOpen.current = true;
      else focusFilter();
    },
    [closeSelection]
  );
  const openGraphCalls = useCallback((clause: string) => applyClauseAndShowList(clause, true), [applyClauseAndShowList]);

  const openFailureExamples = useCallback((clause: string, id?: string) => {
    setSlowest(false);
    applyClauseAndShowList(clause);
    if (id) setPendingEntry(id);
  }, [applyClauseAndShowList]);

  const [comparison, setComparison] = useState<(TrafficDiffWindows & { clause: string }) | null>(null);
  const openComparisonEntries = useCallback((clause: string, windows: TrafficDiffWindows) => {
    // Capture the bounds used by the hub when pivoting out of a rolling window.
    const current = range ?? windows.current;
    setComparison({ ...windows, current, clause });
    setSlowest(false);
    changeRange(current);
    applyClauseAndShowList(clause);
  }, [range, changeRange, applyClauseAndShowList]);

  const otherComparisonRange = comparison && view === "list" &&
    chips.some((chip) => chip.kind === "clause" && chip.value === comparison.clause)
    ? range === comparison.current ? comparison.baseline : range === comparison.baseline ? comparison.current : null
    : null;

  const openSlowest = useCallback(() => {
    resetSelectionAndPause();
    setSlowest(true);
    setView("list");
    focusFilter();
  }, [resetSelectionAndPause]);

  const returnToRecent = useCallback(() => {
    closeSelection();
    setSlowest(false);
    focusFilter();
  }, [closeSelection]);

  const historyUnavailable = range
    ? Date.parse(range.since) < Date.parse(hub.stats?.hubStartedAt ?? "")
    : hub.hubRestarted;
  const historyKey = hub.hubRestarted ? hub.stats?.hubStartedAt : undefined;
  const emptyState = hub.entries.length === 0 && (
    <TrafficEmptyState
      requestError={hub.requestError}
      retry={hub.refreshSnapshot}
      loading={hub.loadingRange}
      session={capture.session}
      startCapture={() => { if (capture.session) void capture.start(capture.session.defaultDuration); }}
      filter={filter}
      filterError={hub.filterError}
      clearFilter={clearFilter}
      fixedRange={!!range}
      connected={hub.connected}
      paused={hub.paused}
    />
  );
  const showNamespaceEntries = useCallback(
    (clause: string, bounds: HistoricalRange) => {
      changeRange(bounds);
      setSlowest(false);
      applyClauseAndShowList(clause);
    },
    [applyClauseAndShowList, changeRange]
  );

  return (
    <div className="app">
      <KonamiShark />
      <StatsHeader
        stats={hub.stats}
        statsHistory={hub.statsHistory}
        connected={hub.connected}
        capture={capture}
        onProtoClick={onProtoClick}
        activeProto={activeProto}
        onStatusClick={onStatusClick}
        activeStatus={activeStatus}
      />
      <FilterBar
        value={base}
        effectiveFilter={filter}
        chips={chips}
        onRemoveChip={removeChip}
        onClearFilter={clearFilter}
        onRestoreQuery={previousQuery ? restoreQuery : undefined}
        onApply={onApply}
        paused={hub.paused}
        pausedCount={hub.pausedCount}
        onTogglePause={togglePauseManual}
        onClear={hub.clear}
        view={view}
        onViewChange={setView}
        count={hub.entries.length}
        truncated={hub.truncated}
        filterError={hub.filterError}
        entries={hub.entries}
        historicalRange={range}
        ranked={ranked}
        savedScope={scopeSearch}
        onApplySavedView={applySavedView}
        permalink={permalink}
      />
      <RangeBar range={range} onChange={changeRange}
        comparisonSwitch={otherComparisonRange ? {
          label: range === comparison?.current ? "Switch to baseline window" : "Switch to current window",
          onClick: () => changeRange(otherComparisonRange),
        } : undefined} />
      {historyUnavailable && (
        <div className="history-notice" role="status">
          <strong>{range ? "Observation history unavailable for part or all of this range." : "Hub restarted."}</strong>{" "}
          {range ? "The selected range includes time before this hub instance started." :
            "Pre-restart observation history is no longer available from the hub."}{" "}
          Missing history does not mean there was no traffic.
        </div>
      )}
      <Timeline key={JSON.stringify([historyKey, range?.since, range?.until])} filter={filter} range={range} onRangeSelect={selectRange} />
      {entryError && (
        <div className="entry-link-status">
          <span role="status">{entryError === "missing" ? "Entry no longer retained." : "Could not load the linked entry."}</span>
          <button type="button" className="toggle" onClick={closeDetail}>Dismiss</button>
        </div>
      )}
      <div className="main split">
        {/* Per-view error boundary (L9): a render exception inside one view
            shows a notice with a reload action instead of blanking the whole
            page. Keyed by view, so switching views remounts it and clears a
            previous error. */}
        <ErrorBoundary key={view} label={view}>
          {view === "list" ? (
            <TrafficTable
              entries={hub.entries}
              selectedId={selectedLive?.id ?? null}
              onSelect={selectEntry}
              onRowPress={beginRowPress}
              onRowPressCancel={cancelRowPress}
              onLoadOlder={hub.loadOlder}
              loadingOlder={hub.loadingOlder}
              noMoreHistory={hub.noMoreHistory}
              pinnedIds={pinnedIds}
              onTogglePin={togglePin}
              onCompare={openCompare}
              onReturnToRecent={ranked ? returnToRecent : undefined}
              onRefreshRanking={ranked ? hub.refreshSnapshot : undefined}
              emptyState={emptyState}
              olderError={hub.olderError}
            />
          ) : view === "map" ? (
            !mapFocus && range && (hub.loadingRange || hub.requestError)
              ? <div className="map-empty">
                  {hub.requestError
                    ? <InvestigationStatus error message={`Request failed. ${hub.requestError}`} retry={hub.refreshSnapshot} />
                    : <LoadingState label="Loading entries…" />}
                </div>
              : <ServiceMap key={historyKey} entries={hub.entries} filter={filter} range={range} focus={mapFocus}
                  onFocus={setMapFocus} onApply={openGraphCalls} />
          ) : view === "policies" ? (
            <PoliciesView key={historyKey} onApply={applyClauseAndShowList} />
          ) : view === "compare" ? (
            <TrafficDiffView key={historyKey} filter={filter} range={range} onPivot={openComparisonEntries} />
          ) : view === "failures" ? (
            <FailuresView key={historyKey} filter={filter} range={range} onExamples={openFailureExamples} />
          ) : view === "dns" ? (
            <DnsView key={historyKey} filter={filter} range={range} onOpenEntry={openFailureExamples} />
          ) : view === "namespaces" ? (
            <NamespacesView key={historyKey} filter={filter} range={range} onApply={showNamespaceEntries} />
          ) : (
            <TopView key={historyKey} filter={filter} range={range} onApply={applyClauseAndShowList} onSlowestRequests={openSlowest} />
          )}
        </ErrorBoundary>
        {selectedLive && (
          <EntryDetail entry={selectedLive} onClose={closeDetail} onApply={applyClauseAndShowList} onOpenTrace={openTrace}
            focusOnOpen={!keepListFocus} />
        )}
        {view === "list" && showCompare && pinned.length === 2 && (
          <CompareView a={pinned[0]} b={pinned[1]} onClose={closeCompare} restoreFocus={restoreCompareFocus} />
        )}
      </div>
    </div>
  );
}
