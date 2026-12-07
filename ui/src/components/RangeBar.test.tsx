import { fireEvent, render, screen } from "@testing-library/react";
import { expect, it, vi } from "vitest";
import { localInput } from "../query";
import { RangeBar } from "./RangeBar";

it("applies a keyboard-editable custom range and offers a return to live", () => {
  const onChange = vi.fn();
  const { rerender } = render(<RangeBar range={null} onChange={onChange} />);
  fireEvent.click(screen.getByRole("button", { name: "Custom" }));
  fireEvent.change(screen.getByLabelText("Start"), { target: { value: "2026-01-01T10:00" } });
  fireEvent.change(screen.getByLabelText("End"), { target: { value: "2026-01-01T10:05" } });
  fireEvent.click(screen.getByRole("button", { name: "Apply range" }));
  const range = {
    since: new Date("2026-01-01T10:00").toISOString(),
    until: new Date("2026-01-01T10:05").toISOString(),
  };
  expect(onChange).toHaveBeenLastCalledWith(range);
  expect(screen.getByRole("button", { name: "Custom" })).toHaveFocus();
  rerender(<RangeBar range={range} onChange={onChange} />);
  expect(screen.getByText(/end exclusive/)).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Back to live" }));
  expect(onChange).toHaveBeenLastCalledWith(null);
});

it("derives the active preset from the shared range and marks other fixed windows as custom", () => {
  const onChange = vi.fn();
  const since = "2026-01-01T10:00:00Z";
  const { rerender } = render(<RangeBar range={null} onChange={onChange} />);
  const checked = () => screen.getAllByRole("button", { pressed: true }).map((button) => button.textContent);
  expect(checked()).toEqual(["Live"]);

  fireEvent.click(screen.getByRole("button", { name: "15m" }));
  rerender(<RangeBar range={onChange.mock.lastCall?.[0]} onChange={onChange} />);
  expect(checked()).toEqual(["15m"]);
  expect(screen.getByText(/end exclusive/)).toBeVisible();

  rerender(<RangeBar range={{ since, until: "2026-01-01T10:15:00.000000001Z" }} onChange={onChange} />);
  expect(checked()).toEqual(["Custom"]);

  rerender(<RangeBar range={{ since, until: "2026-01-01T10:05:00Z" }} onChange={onChange} />);
  expect(checked()).toEqual(["5m"]);
});

it("preserves the exact fixed bound when editing the other endpoint", () => {
  const range = {
    since: "2026-01-01T10:00:00.123456789Z",
    until: "2026-01-01T10:15:00Z",
  };
  const onChange = vi.fn();
  render(<RangeBar range={range} onChange={onChange} />);
  fireEvent.click(screen.getByRole("button", { name: "Custom" }));
  const until = "2026-01-01T11:00:00.000Z";
  fireEvent.change(screen.getByLabelText("End"), { target: { value: localInput(until) } });
  fireEvent.click(screen.getByRole("button", { name: "Apply range" }));
  expect(onChange).toHaveBeenCalledExactlyOnceWith({
    since: range.since,
    until,
  });
});
