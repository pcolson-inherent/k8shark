import { act, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { getLocale, LOCALE_STORAGE_KEY, setLocale } from "./index";
import { LanguageSwitcher } from "./LanguageSwitcher";

describe("LanguageSwitcher", () => {
  it("renders an accessible select with untranslated endonym options", () => {
    render(<LanguageSwitcher />);
    expect(screen.getByLabelText("Language")).toHaveValue("en");
    const english = screen.getByRole("option", { name: "English" });
    const french = screen.getByRole("option", { name: "Français" });
    expect(english.textContent).toBe("English");
    expect(french.textContent).toBe("Français");
    // Each option declares its own language for screen readers.
    expect(english).toHaveAttribute("lang", "en");
    expect(french).toHaveAttribute("lang", "fr");
  });

  it("selecting Français switches, persists and relabels the control", async () => {
    const user = userEvent.setup();
    render(<LanguageSwitcher />);
    await user.selectOptions(screen.getByLabelText("Language"), "fr");
    expect(getLocale()).toBe("fr");
    expect(localStorage.getItem(LOCALE_STORAGE_KEY)).toBe("fr");
    expect(document.documentElement.lang).toBe("fr");
    // The subscribed component re-rendered with the fr catalog.
    expect(screen.getByLabelText("Langue")).toHaveValue("fr");
    // Endonyms are never translated.
    expect(screen.getByRole("option", { name: "English" })).toBeInTheDocument();
    expect(screen.getByRole("option", { name: "Français" })).toBeInTheDocument();
  });

  it("re-renders on a locale change made anywhere in the app", () => {
    render(<LanguageSwitcher />);
    act(() => {
      setLocale("fr");
    });
    expect(screen.getByLabelText("Langue")).toHaveValue("fr");
    act(() => {
      setLocale("en");
    });
    expect(screen.getByLabelText("Language")).toHaveValue("en");
  });
});
