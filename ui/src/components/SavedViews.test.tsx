import { act, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, it, vi } from "vitest";
import { setLocale } from "../i18n";
import { SavedViews } from "./SavedViews";

it("translates the active validation message and preserves the saved name and query", async () => {
  const user = userEvent.setup();
  const search = "?filter=protocol%20%3D%3D%20http";
  const onApply = vi.fn();
  render(<SavedViews search={search} onApply={onApply} />);

  await user.click(screen.getByText("Saved views"));
  await user.click(screen.getByRole("button", { name: "Save view" }));
  await user.click(screen.getByRole("button", { name: /^Save$/ }));
  expect(screen.getByRole("alert")).toHaveTextContent("Enter a view name.");

  act(() => setLocale("fr"));
  expect(screen.getByRole("alert")).toHaveTextContent("Saisissez un nom de vue.");
  await user.type(screen.getByRole("textbox", { name: "Nom de la vue" }), "HTTP traffic");
  await user.click(screen.getByRole("button", { name: /^Enregistrer$/ }));

  expect(screen.getByRole("combobox", { name: "Vue enregistrée" })).toHaveValue("HTTP traffic");
  expect(JSON.parse(localStorage.getItem("k8shark.savedViews") ?? "[]")).toEqual([{ name: "HTTP traffic", search }]);
  await user.click(screen.getByRole("button", { name: "Appliquer la vue" }));
  expect(onApply).toHaveBeenCalledWith(search);
  expect(screen.getByText("Vues enregistrées")).toHaveFocus();
});
