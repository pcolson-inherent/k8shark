import { LOCALES, setLocale, useI18n } from "./index";
import type { Locale } from "./index";

// Option labels are endonyms: "English" and "Français" are never translated,
// whatever the current locale is — the language choice is explicit, so the
// switcher must read the same in every language.
const ENDONYMS: Record<Locale, string> = { en: "English", fr: "Français" };

// Standalone language select: no props, no dependency on any view lane — the
// header lane drops <LanguageSwitcher /> next to the theme toggle (one JSX
// line). Deliberately no keyboard shortcut: it would collide with the
// existing isTypingTarget/shortcut handling.
export function LanguageSwitcher() {
  const { t, locale } = useI18n();
  return (
    <select
      id="language-select"
      aria-label={t.app.languageLabel}
      value={locale}
      onChange={(event) => {
        const next = event.target.value;
        if (next === "en" || next === "fr") setLocale(next);
      }}
    >
      {LOCALES.map((code) => (
        <option key={code} value={code} lang={code}>
          {ENDONYMS[code]}
        </option>
      ))}
    </select>
  );
}
