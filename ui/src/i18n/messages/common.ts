// Strings shared by every namespace: generic buttons, the template that wraps
// raw hub error text, and the display labels for wire status values. EN must
// stay byte-identical to what the UI renders today — the existing text
// assertions in the component tests must keep passing unchanged.

export const en = {
  retry: "Retry",
  close: "Close",
  copy: "Copy",
  copied: "Copied",
  loading: "Loading…",
  // Raw hub error text is displayed verbatim inside this translated template;
  // the template itself is the only localized part.
  requestFailed: (detail: string) => `Request failed. ${detail}`,
  // Wire values ("success" | "warning" | "error") render as-is; only the words
  // that differ from the wire value get translated. Unknown values fall back
  // to the raw value: `t.common.status[value] ?? value`. Hence the Record type
  // (string indexing must stay legal for arbitrary wire values).
  status: { success: "success", warning: "warning", error: "error" } as Record<string, string>,
};
export type CommonMessages = typeof en;

export const fr: CommonMessages = {
  retry: "Réessayer",
  close: "Fermer",
  copy: "Copier",
  copied: "Copié",
  loading: "Chargement…",
  requestFailed: (detail: string) => `Échec de la requête. ${detail}`,
  status: { success: "succès", warning: "avertissement", error: "erreur" },
};
