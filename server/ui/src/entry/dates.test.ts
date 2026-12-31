import { expect, it } from "vitest";
import { daysAgo } from "./dates";

it.each([
  ["a minute before midnight", new Date(2026, 11, 30, 23, 59), 1],
  ["midnight", new Date(2026, 11, 31), 0],
  // The clock of the server can be ahead.
  ["later today", new Date(2026, 11, 31, 23), 0],
  ["a day in summer", new Date(2026, 5, 30, 1), 184],
])("counts midnights since %s", (_, date, days) => {
  expect(daysAgo(date, new Date(2026, 11, 31, 0, 1))).toBe(days);
});
