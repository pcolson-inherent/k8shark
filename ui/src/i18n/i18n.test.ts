import { act, renderHook } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import {
  formattersFor,
  getLocale,
  LOCALES,
  LOCALE_STORAGE_KEY,
  messagesFor,
  plural,
  setLocale,
  useI18n,
} from "./index";

// The global afterEach(__resetLocaleForTests) in test-setup.ts keeps the
// module-level store on the English default between tests. Tests that need a
// fresh module load (initial storage read) use vi.resetModules + import.

describe("constants", () => {
  it("expose the locale set and storage key", () => {
    expect(LOCALES).toEqual(["en", "fr"]);
    expect(LOCALE_STORAGE_KEY).toBe("k8shark.locale");
  });
});

describe("locale store", () => {
  it("accepts valid cross-tab changes and ignores unrelated or invalid events", () => {
    const dispatch = (key: string, newValue: string | null) =>
      window.dispatchEvent(new StorageEvent("storage", { key, newValue }));
    dispatch("unrelated", "fr");
    dispatch(LOCALE_STORAGE_KEY, "de");
    expect(getLocale()).toBe("en");
    dispatch(LOCALE_STORAGE_KEY, "fr");
    expect(getLocale()).toBe("fr");
    expect(document.documentElement.lang).toBe("fr");
    expect(localStorage.getItem(LOCALE_STORAGE_KEY)).toBeNull();
    dispatch(LOCALE_STORAGE_KEY, null);
    expect(getLocale()).toBe("fr");
  });

  it("defaults to English even when navigator.language is French", async () => {
    localStorage.removeItem(LOCALE_STORAGE_KEY);
    const originalNavigatorLanguage = navigator.language;
    Object.defineProperty(navigator, "language", { configurable: true, value: "fr-FR" });
    try {
      vi.resetModules();
      const fresh = await import("./index");
      expect(fresh.getLocale()).toBe("en");
    } finally {
      Object.defineProperty(navigator, "language", { configurable: true, value: originalNavigatorLanguage });
    }
  });

  it("reads a persisted valid locale on module load", async () => {
    localStorage.setItem(LOCALE_STORAGE_KEY, "fr");
    try {
      vi.resetModules();
      const fresh = await import("./index");
      expect(fresh.getLocale()).toBe("fr");
    } finally {
      localStorage.removeItem(LOCALE_STORAGE_KEY);
    }
  });

  it("falls back to English on an invalid persisted value", async () => {
    localStorage.setItem(LOCALE_STORAGE_KEY, "de");
    try {
      vi.resetModules();
      const fresh = await import("./index");
      expect(fresh.getLocale()).toBe("en");
    } finally {
      localStorage.removeItem(LOCALE_STORAGE_KEY);
    }
  });

  it("setLocale persists, updates <html lang> and notifies subscribers", () => {
    const { result } = renderHook(() => useI18n());
    expect(result.current.locale).toBe("en");
    act(() => {
      setLocale("fr");
    });
    expect(getLocale()).toBe("fr");
    expect(localStorage.getItem(LOCALE_STORAGE_KEY)).toBe("fr");
    expect(document.documentElement.lang).toBe("fr");
    // The subscribed hook re-rendered with the fr catalog and its formatters.
    expect(result.current.locale).toBe("fr");
    expect(result.current.t.app.languageLabel).toBe("Langue");
    expect(result.current.fmt).toBe(formattersFor("fr"));
    localStorage.removeItem(LOCALE_STORAGE_KEY);
  });

  it("survives a localStorage that throws (in-memory only)", async () => {
    const real = globalThis.localStorage;
    const blocked = {
      getItem() {
        throw new Error("storage blocked");
      },
      setItem() {
        throw new Error("storage blocked");
      },
    } as unknown as Storage;
    try {
      Object.defineProperty(globalThis, "localStorage", { configurable: true, value: blocked });
      expect(() => setLocale("fr")).not.toThrow();
      expect(getLocale()).toBe("fr"); // the in-memory change survived
      vi.resetModules();
      const fresh = await import("./index");
      expect(fresh.getLocale()).toBe("en"); // blocked initial read falls back to the default
    } finally {
      Object.defineProperty(globalThis, "localStorage", { configurable: true, value: real });
    }
  });
});

describe("formatters", () => {
  const ISO = "2026-12-06T14:03:05.000Z";

  it("are cached per locale (no Intl object per render)", () => {
    expect(formattersFor("en")).toBe(formattersFor("en"));
    expect(formattersFor("fr")).toBe(formattersFor("fr"));
    expect(formattersFor("en")).not.toBe(formattersFor("fr"));
  });

  it("match Intl computed with the same options (no literals: fr uses NBSP)", () => {
    for (const locale of LOCALES) {
      const fmt = formattersFor(locale);
      const date = new Date(ISO);
      const expectedDateTime = new Intl.DateTimeFormat(locale, {
        dateStyle: "short",
        timeStyle: "medium",
        hour12: false,
      }).format(date);
      const expectedTime = new Intl.DateTimeFormat(locale, {
        hour: "numeric",
        minute: "numeric",
        second: "numeric",
        hour12: false,
      }).format(date);
      expect(fmt.dateTime(ISO)).toBe(expectedDateTime);
      expect(fmt.dateTime24(ISO)).toBe(expectedDateTime);
      expect(fmt.time(ISO)).toBe(expectedTime);
      expect(fmt.number(1234.56, 1)).toBe(
        new Intl.NumberFormat(locale, { minimumFractionDigits: 1, maximumFractionDigits: 1, useGrouping: false }).format(1234.56),
      );
      expect(fmt.number(42)).toBe(
        new Intl.NumberFormat(locale, { minimumFractionDigits: 0, maximumFractionDigits: 0, useGrouping: false }).format(42),
      );
      expect(fmt.percent(0.2535)).toBe(
        new Intl.NumberFormat(locale, { style: "percent", maximumFractionDigits: 2 }).format(0.2535),
      );
      expect(fmt.ms(1234)).toBe(`${new Intl.NumberFormat(locale, { useGrouping: false }).format(1234)} ms`);
    }
  });

  it("render clock times as 24-hour strings in EN", () => {
    const time = formattersFor("en").time(ISO);
    expect(time).toMatch(/^\d{2}:\d{2}:\d{2}$/);
    expect(time).not.toMatch(/AM|PM/i);
  });

  it("format byte sizes with locale units", () => {
    expect(formattersFor("en").bytes(512)).toBe("512 B");
    expect(formattersFor("en").bytes(1536)).toBe("1.5 KB");
    expect(formattersFor("en").bytes(2_500_000)).toBe("2.5 MB");
    expect(formattersFor("fr").bytes(512)).toBe("512 o");
    expect(formattersFor("fr").bytes(1536)).toBe("1,5 Ko");
    expect(formattersFor("fr").bytes(2_500_000)).toBe("2,5 Mo");
  });

  it("preserves existing English compact counts and localizes French counts", () => {
    const en = formattersFor("en");
    expect([999, 1000, 1234, 999999, 1000000].map(en.compact)).toEqual(["999", "1.0k", "1.2k", "1000.0k", "1.0M"]);
    expect(formattersFor("fr").compact(1234)).toBe(
      new Intl.NumberFormat("fr", { notation: "compact", maximumFractionDigits: 1 }).format(1234),
    );
  });

  it("rounds the countdown up without padding seconds", () => {
    expect(formattersFor("en").durationMinSec(245.2)).toBe("4m 6s");
    expect(formattersFor("fr").durationMinSec(245.2)).toBe("4 min 6 s");
    expect(formattersFor("en").durationMinSec(59.9)).toBe("1m 0s");
    expect(formattersFor("en").durationMinSec(-3)).toBe("0m 0s");
  });

  it("degrade Invalid Date to the raw input (never throw)", () => {
    for (const locale of LOCALES) {
      const fmt = formattersFor(locale);
      expect(fmt.dateTime("not-a-timestamp")).toBe("not-a-timestamp");
      expect(fmt.time("")).toBe("");
      expect(() => fmt.dateTime("nope")).not.toThrow();
    }
  });
});

describe("plural", () => {
  it("uses CLDR rules: fr singular for 0 and 1, en plural for 0", () => {
    expect(plural("fr", 0, { one: "une requête", other: "des requêtes" })).toBe("une requête");
    expect(plural("fr", 1, { one: "une requête", other: "des requêtes" })).toBe("une requête");
    expect(plural("fr", 2, { one: "une requête", other: "des requêtes" })).toBe("des requêtes");
    expect(plural("en", 1, { one: "entry", other: "entries" })).toBe("entry");
    expect(plural("en", 0, { one: "entry", other: "entries" })).toBe("entries");
    expect(plural("en", 2, { one: "entry", other: "entries" })).toBe("entries");
  });
});

describe("catalog parity", () => {
  // Collect every string leaf (function values — parameterized messages —
  // carry no comparable text and are type-checked by tsc instead).
  function stringLeaves(value: unknown, path = ""): Array<[string, string]> {
    if (typeof value === "string") return [[path, value]];
    if (value && typeof value === "object") {
      return Object.entries(value).flatMap(([key, child]) => stringLeaves(child, path ? `${path}.${key}` : key));
    }
    return [];
  }

  it("en and fr expose the same keys, and no fr string is empty", () => {
    const en = stringLeaves(messagesFor("en"));
    const fr = stringLeaves(messagesFor("fr"));
    const enPaths = en.map(([path]) => path).sort();
    const frPaths = fr.map(([path]) => path).sort();
    expect(frPaths).toEqual(enPaths);
    for (const [path, value] of fr) {
      expect(value.trim(), `fr catalog: "${path}" is empty`).not.toBe("");
    }
    // Spot-check the lot-0 seeds so an accidental removal fails loudly.
    expect(enPaths).toContain("common.retry");
    expect(enPaths).toContain("app.languageLabel");
  });

  it("messagesFor hands out stable catalog references", () => {
    expect(messagesFor("en")).toBe(messagesFor("en"));
    expect(messagesFor("fr")).toBe(messagesFor("fr"));
  });
});
