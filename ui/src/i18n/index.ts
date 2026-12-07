// Minimal i18n store: two locales, static catalogs, zero runtime dependencies.
// The locale choice is explicit — English is the default and is never derived
// from navigator.language — persisted in localStorage, and exposed to React
// through useSyncExternalStore, so no Provider is needed and memo()ized
// components re-render on language change. Formatting rides on native Intl;
// message catalogs in ./messages are type-checked for en/fr parity by tsc
// (fr is typed against `typeof en`, so a missing or mis-typed key fails the
// build — no runtime parity check needed for that direction).

import { useMemo, useSyncExternalStore } from "react";
import { en as analysisEn, fr as analysisFr, type AnalysisMessages } from "./messages/analysis";
import { en as commonEn, fr as commonFr, type CommonMessages } from "./messages/common";
import { en as detailEn, fr as detailFr, type DetailMessages } from "./messages/detail";
import { en as filterEn, fr as filterFr, type FilterMessages } from "./messages/filter";
import { en as headerEn, fr as headerFr, type HeaderMessages } from "./messages/header";
import { en as timelineEn, fr as timelineFr, type TimelineMessages } from "./messages/timeline";
import { en as trafficEn, fr as trafficFr, type TrafficMessages } from "./messages/traffic";
import { en as appEn, fr as appFr, type AppMessages } from "./messages/app";

export type Locale = "en" | "fr";
export const LOCALES: readonly Locale[] = ["en", "fr"];
export const LOCALE_STORAGE_KEY = "k8shark.locale";

export function isLocale(value: unknown): value is Locale {
  return LOCALES.some((locale) => locale === value);
}

export interface Messages {
  common: CommonMessages;
  header: HeaderMessages;
  filter: FilterMessages;
  traffic: TrafficMessages;
  detail: DetailMessages;
  timeline: TimelineMessages;
  analysis: AnalysisMessages;
  app: AppMessages;
}

export interface Formatters {
  /** Short date + medium time, 24-hour clock, in the active locale. */
  dateTime(iso: string): string;
  /** Alias of dateTime kept distinct because call sites differ today
   *  (toLocaleString() vs toLocaleString([], {hour12:false})). */
  dateTime24(iso: string): string;
  /** Numeric clock time with seconds, 24-hour. */
  time(iso: string): string;
  /** Compact counts, preserving the existing English k/M notation. */
  compact(n: number): string;
  /** Fixed-decimal number (replaces toFixed); digits defaults to 0. */
  number(n: number, digits?: number): string;
  /** Ratio (0.25) rendered as a localized percent ("25 %" in fr). */
  percent(ratio: number): string;
  /** Milliseconds with the shared " ms" unit (same in both locales). */
  ms(n: number): string;
  /** Byte size; units are B/KB/MB in en, o/Ko/Mo in fr. */
  bytes(n: number): string;
  /** Countdown rounded up to seconds ("4m 6s" / "4 min 6 s"). */
  durationMinSec(totalSeconds: number): string;
}

// Composed once; messagesFor/useI18n hand out these stable references.
const CATALOG: Record<Locale, Messages> = {
  en: {
    common: commonEn,
    header: headerEn,
    filter: filterEn,
    traffic: trafficEn,
    detail: detailEn,
    timeline: timelineEn,
    analysis: analysisEn,
    app: appEn,
  },
  fr: {
    common: commonFr,
    header: headerFr,
    filter: filterFr,
    traffic: trafficFr,
    detail: detailFr,
    timeline: timelineFr,
    analysis: analysisFr,
    app: appFr,
  },
};

/** The message catalog for a locale — for non-React code and tests. */
export function messagesFor(locale: Locale): Messages {
  return CATALOG[locale];
}

// ---- plurals ------------------------------------------------------------

const pluralRules = new Map<Locale, Intl.PluralRules>();

/** CLDR plural selection with two forms. English: 1 → "one", 0 → "other".
 *  French: 0 AND 1 → "one" (Intl.PluralRules already encodes that). */
export function plural(locale: Locale, count: number, forms: { one: string; other: string }): string {
  let rules = pluralRules.get(locale);
  if (!rules) {
    rules = new Intl.PluralRules(locale);
    pluralRules.set(locale, rules);
  }
  return rules.select(count) === "one" ? forms.one : forms.other;
}

// ---- formatters ---------------------------------------------------------

const formatterCache = new Map<Locale, Formatters>();

/** Locale-bound formatters, built once per locale and cached: rendering code
 *  (e.g. ~1000 table cells/s in TrafficTable) must never construct Intl
 *  objects per cell. */
export function formattersFor(locale: Locale): Formatters {
  const cached = formatterCache.get(locale);
  if (cached) return cached;
  const built = buildFormatters(locale);
  formatterCache.set(locale, built);
  return built;
}

function buildFormatters(locale: Locale): Formatters {
  const dateTimeFormat = new Intl.DateTimeFormat(locale, { dateStyle: "short", timeStyle: "medium", hour12: false });
  const timeFormat = new Intl.DateTimeFormat(locale, { hour: "numeric", minute: "numeric", second: "numeric", hour12: false });
  const compactFormat = new Intl.NumberFormat(locale, { notation: "compact", maximumFractionDigits: 1 });
  const percentFormat = new Intl.NumberFormat(locale, { style: "percent", maximumFractionDigits: 2 });
  const unitsFormat = new Intl.NumberFormat(locale);
  const byteUnits = locale === "fr" ? { b: "o", kb: "Ko", mb: "Mo" } : { b: "B", kb: "KB", mb: "MB" };

  // toFixed replacement: locale decimal separator, no grouping — keeps the
  // current EN output byte-identical for values below the grouping threshold
  // and matches toFixed exactly above it.
  const decimalFormats = new Map<number, Intl.NumberFormat>();
  const decimal = (digits: number): Intl.NumberFormat => {
    let format = decimalFormats.get(digits);
    if (!format) {
      format = new Intl.NumberFormat(locale, { minimumFractionDigits: digits, maximumFractionDigits: digits, useGrouping: false });
      decimalFormats.set(digits, format);
    }
    return format;
  };

  // Milliseconds: plain integers, no grouping — the table renders `${n} ms`
  // today and EN must stay byte-identical.
  const msFormat = new Intl.NumberFormat(locale, { useGrouping: false, maximumFractionDigits: 20 });

  const fromDateTimeFormat = (format: Intl.DateTimeFormat) => (iso: string) => {
    const date = new Date(iso);
    // Mirror the documented TrafficTable degradation: an unparseable timestamp
    // renders as the raw input. Intl.DateTimeFormat.format() would throw a
    // RangeError on an Invalid Date (ECMA-402) and there is no error boundary
    // above the table.
    if (Number.isNaN(date.getTime())) return iso;
    return format.format(date);
  };

  return {
    dateTime: fromDateTimeFormat(dateTimeFormat),
    dateTime24: fromDateTimeFormat(dateTimeFormat),
    time: fromDateTimeFormat(timeFormat),
    compact: (n) => {
      if (locale === "fr") return compactFormat.format(n);
      if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)}M`;
      if (n >= 1_000) return `${(n / 1_000).toFixed(1)}k`;
      return String(n);
    },
    number: (n, digits = 0) => decimal(digits).format(n),
    percent: (ratio) => percentFormat.format(ratio),
    ms: (n) => `${locale === "en" ? n : msFormat.format(n)} ms`,
    bytes: (n) => {
      if (n >= 1_000_000) return `${decimal(1).format(n / 1_000_000)} ${byteUnits.mb}`;
      if (n >= 1_000) return `${decimal(1).format(n / 1_000)} ${byteUnits.kb}`;
      return `${unitsFormat.format(n)} ${byteUnits.b}`;
    },
    durationMinSec: (totalSeconds) => {
      const seconds = Number.isFinite(totalSeconds) ? Math.max(0, Math.ceil(totalSeconds)) : 0;
      const minutes = Math.floor(seconds / 60);
      const rest = seconds % 60;
      return locale === "fr" ? `${minutes} min ${rest} s` : `${minutes}m ${rest}s`;
    },
  };
}

// ---- store --------------------------------------------------------------

function readStoredLocale(): Locale {
  try {
    const stored = localStorage.getItem(LOCALE_STORAGE_KEY);
    if (isLocale(stored)) return stored;
  } catch {
    // Storage blocked (private mode, policy): fall through to the default.
  }
  // Explicit choice only — never navigator.language. English is the default.
  return "en";
}

let current: Locale = readStoredLocale();
const listeners = new Set<() => void>();

export function getLocale(): Locale {
  return current;
}

function updateLocale(locale: Locale): void {
  if (locale === current) return;
  current = locale;
  document.documentElement.lang = locale;
  for (const listener of listeners) listener();
}

export function setLocale(locale: Locale): void {
  try {
    localStorage.setItem(LOCALE_STORAGE_KEY, locale);
  } catch {
    // Storage blocked: keep the choice in memory for this session only.
  }
  updateLocale(locale);
}

function subscribe(listener: () => void): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

// Keep multiple tabs in sync (a few lines, no library): another tab writing
// the key fires a StorageEvent here.
window.addEventListener("storage", (event) => {
  if (event.key !== LOCALE_STORAGE_KEY) return;
  const next = event.newValue;
  if (isLocale(next)) updateLocale(next);
});

// Apply the resolved locale to <html lang> before the first React frame
// renders. index.html keeps its static lang="en"; the Theme lane's inline
// script is untouched.
document.documentElement.lang = current;

// ---- React binding ------------------------------------------------------

/** Subscribe the calling component to locale changes. `t` and `fmt` are stable
 *  per locale (catalog identity + formatter cache), so the memo dependencies
 *  are cheap. */
export function useI18n(): { locale: Locale; t: Messages; fmt: Formatters } {
  const locale = useSyncExternalStore(subscribe, getLocale);
  return useMemo(() => ({ locale, t: CATALOG[locale], fmt: formattersFor(locale) }), [locale]);
}

/** Test hook: back to the English default and remove the saved choice. */
export function __resetLocaleForTests(): void {
  current = "en";
  document.documentElement.lang = "en";
  try {
    localStorage.removeItem(LOCALE_STORAGE_KEY);
  } catch {
    // Tests also exercise blocked storage.
  }
}
