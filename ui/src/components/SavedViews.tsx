import { useRef, useState } from "react";

const STORAGE_KEY = "k8shark.savedViews";

interface SavedView {
  name: string;
  search: string;
}

function readSavedViews(): SavedView[] {
  try {
    const saved: unknown = JSON.parse(localStorage.getItem(STORAGE_KEY) ?? "[]");
    if (Array.isArray(saved)) {
      return saved.filter((view): view is SavedView =>
        !!view && typeof view.name === "string" && !!view.name.trim() && typeof view.search === "string");
    }
  } catch {
    // Views still work in memory when storage is disabled.
  }
  return [];
}

export function SavedViews({ search, onApply }: { search: string; onApply: (search: string) => void }) {
  const [views, setViews] = useState(readSavedViews);
  const [selected, setSelected] = useState("");
  const [editing, setEditing] = useState<"save" | "rename" | null>(null);
  const [name, setName] = useState("");
  const [error, setError] = useState("");
  const [storageFailed, setStorageFailed] = useState(false);
  const summaryRef = useRef<HTMLElement>(null);
  const saveRef = useRef<HTMLButtonElement>(null);
  const renameRef = useRef<HTMLButtonElement>(null);
  const current = views.find((view) => view.name === selected);

  const updateViews = (next: SavedView[]) => {
    setViews(next);
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(next));
      setStorageFailed(false);
    } catch {
      setStorageFailed(true);
    }
  };

  const startEditing = (mode: "save" | "rename") => {
    setName(mode === "rename" ? selected : "");
    setError("");
    setEditing(mode);
  };

  const finishEditing = () => {
    setEditing(null);
    (editing === "rename" ? renameRef.current : saveRef.current)?.focus();
  };

  const submit = () => {
    const label = name.trim();
    if (!label) {
      setError("Enter a view name.");
      return;
    }
    const rename = editing === "rename" && current;
    if (views.some((view) => view.name === label && view !== rename)) {
      setError("A view with that name already exists.");
      return;
    }
    updateViews(rename
      ? views.map((view) => view === current ? { ...view, name: label } : view)
      : [...views, { name: label, search }]);
    setSelected(label);
    finishEditing();
  };

  return (
    <details className="saved-views" onKeyDown={(event) => {
      if (event.key !== "Escape" || !event.currentTarget.open) return;
      event.preventDefault();
      if (editing) finishEditing();
      else {
        event.currentTarget.open = false;
        summaryRef.current?.focus();
      }
    }}>
      <summary ref={summaryRef} className="toggle">Saved views</summary>
      <div className="saved-views-menu">
        <p>Saving a view stores its filters on this device. Avoid saving secrets.</p>
        <label>
          Saved view{" "}
          <select value={selected} onChange={(event) => {
            setSelected(event.target.value);
            setEditing(null);
          }}>
            <option value="">Select a view</option>
            {views.map((view) => <option key={view.name}>{view.name}</option>)}
          </select>
        </label>
        <div className="saved-views-actions">
          <button ref={saveRef} type="button" className="toggle" onClick={() => startEditing("save")}>Save view</button>
          <button type="button" className="toggle" disabled={!current} onClick={(event) => {
            if (!current) return;
            onApply(current.search);
            const details = event.currentTarget.closest("details");
            if (details) details.open = false;
            setEditing(null);
            summaryRef.current?.focus();
          }}>Apply view</button>
          <button ref={renameRef} type="button" className="toggle" disabled={!current} onClick={() => startEditing("rename")}>Rename view</button>
          <button type="button" className="toggle" disabled={!current} onClick={() => {
            updateViews(views.filter((view) => view !== current));
            setSelected("");
            setEditing(null);
            saveRef.current?.focus();
          }}>Delete view</button>
        </div>
        {editing && (
          <form onSubmit={(event) => { event.preventDefault(); submit(); }}>
            <label>View name <input autoFocus value={name} onChange={(event) => setName(event.target.value)} /></label>
            <div className="saved-views-actions">
              <button type="submit" className="toggle">{editing === "save" ? "Save" : "Rename"}</button>
              <button type="button" className="toggle" onClick={finishEditing}>Cancel</button>
            </div>
            {error && <span role="alert">{error}</span>}
          </form>
        )}
        {storageFailed && <span role="status">Saved views are available until this page is reloaded.</span>}
      </div>
    </details>
  );
}
