import { expect, it } from "vitest";
import { timestampNs } from "./timelineTime";

it("keeps nanosecond precision from hub timestamps", () => {
  expect(timestampNs("2026-01-01T10:00:00.123456789Z")).toBe(1767261600123456789n);
  expect(timestampNs("2026-01-01T10:00:00Z")).toBe(1767261600000000000n);
});

it("returns undefined for unparsable input instead of throwing", () => {
  expect(timestampNs("")).toBeUndefined();
  expect(timestampNs("not a timestamp")).toBeUndefined();
});
