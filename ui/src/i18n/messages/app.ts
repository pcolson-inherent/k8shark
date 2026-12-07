// App-shell namespace: view tabs, entry errors, shortcut help and theme-toggle
// labels. Lot 0 only seeds the accessible name of the language switcher; later
// i18n lots add the rest (en first, then fr typed against `typeof en` so tsc
// fails on any missing or mis-typed key).

export const en = {
  languageLabel: "Language",
};
export type AppMessages = typeof en;

export const fr: AppMessages = {
  languageLabel: "Langue",
};
