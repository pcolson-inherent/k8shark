import { useRef, useState } from "react";
import { useI18n } from "../i18n";
import { savedViewsMessages } from "../i18n/messages/savedViews";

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
  const { locale } = useI18n();
  const messages = savedViewsMessages[locale];
  const [views, setViews] = useState(readSavedViews);
  const [selected, setSelected] = useState("");
  const [editing, setEditing] = useState<"save" | "rename" | null>(null);
  const [name, setName] = useState("");
  const [error, setError] = useState<"missingName" | "duplicateName" | null>(null);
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
    setError(null);
    setEditing(mode);
  };

  const finishEditing = () => {
    setEditing(null);
    (editing === "rename" ? renameRef.current : saveRef.current)?.focus();
  };

  const submit = () => {
    const label = name.trim();
    if (!label) {
      setError("missingName");
      return;
    }
    const rename = editing === "rename" && current;
    if (views.some((view) => view.name === label && view !== rename)) {
      setError("duplicateName");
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
      <summary ref={summaryRef} className="toggle">{messages.title}</summary>
      <div className="saved-views-menu">
        <p>{messages.storageHint}</p>
        <label>
          {messages.selectLabel}{" "}
          <select value={selected} onChange={(event) => {
            setSelected(event.target.value);
            setEditing(null);
          }}>
            <option value="">{messages.selectPlaceholder}</option>
            {views.map((view) => <option key={view.name}>{view.name}</option>)}
          </select>
        </label>
        <div className="saved-views-actions">
          <button ref={saveRef} type="button" className="toggle" onClick={() => startEditing("save")}>{messages.saveView}</button>
          <button type="button" className="toggle" disabled={!current} onClick={(event) => {
            if (!current) return;
            onApply(current.search);
            const details = event.currentTarget.closest("details");
            if (details) details.open = false;
            setEditing(null);
            summaryRef.current?.focus();
          }}>{messages.applyView}</button>
          <button ref={renameRef} type="button" className="toggle" disabled={!current} onClick={() => startEditing("rename")}>{messages.renameView}</button>
          <button type="button" className="toggle" disabled={!current} onClick={() => {
            updateViews(views.filter((view) => view !== current));
            setSelected("");
            setEditing(null);
            saveRef.current?.focus();
          }}>{messages.deleteView}</button>
        </div>
        {editing && (
          <form onSubmit={(event) => { event.preventDefault(); submit(); }}>
            <label>{messages.nameLabel} <input autoFocus value={name} onChange={(event) => setName(event.target.value)} /></label>
            <div className="saved-views-actions">
              <button type="submit" className="toggle">{editing === "save" ? messages.save : messages.rename}</button>
              <button type="button" className="toggle" onClick={finishEditing}>{messages.cancel}</button>
            </div>
            {error && <span role="alert">{messages[error]}</span>}
          </form>
        )}
        {storageFailed && <span role="status">{messages.temporaryStorage}</span>}
      </div>
    </details>
  );
}
