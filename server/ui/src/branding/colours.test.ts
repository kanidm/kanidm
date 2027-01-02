import { describe, expect, it } from "vitest";
import { contrast, isColour, isReadable } from "./colours";

const TEAL = { panel: "#052C36", lettering: "#FFF7E3", accent: "#F6CE80" };

describe("contrast", () => {
  it.each([
    ["#000000", "#FFFFFF", 21],
    ["#777777", "#777777", 1],
    ["#FFF7E3", "#052C36", 13.85],
    ["#052C36", "#F6CE80", 9.9],
    ["#F6CE80", "#FFF7E3", 1.4],
  ])("is known between %s and %s", (one, other, expected) => {
    expect(contrast(one, other)).toBeCloseTo(expected, 1);
    expect(contrast(other, one)).toBe(contrast(one, other));
  });
});

describe("a palette", () => {
  it("needs contrast between the panel and both other colours", () => {
    expect(isReadable(TEAL)).toBe(true);
    expect(isReadable({ ...TEAL, lettering: "#4A6A72" })).toBe(false);
    expect(isReadable({ ...TEAL, accent: "#4A6A72" })).toBe(false);
  });

  it("is not rounded at the limit", () => {
    // 4.54 and 4.48 on white.
    const white = { panel: "#FFFFFF", lettering: "#000000" };
    expect(isReadable({ ...white, accent: "#767676" })).toBe(true);
    expect(isReadable({ ...white, accent: "#777777" })).toBe(false);
  });

  it.each(["#FFF", "FFF7E3", "#FFF7E3 ", "#FFF7E3FF", "red", "#GGGGGG", "", "var(--x)"])(
    "does not take %j",
    (colour) => {
      expect(isColour(colour)).toBe(false);
      expect(isReadable({ ...TEAL, lettering: colour })).toBe(false);
    },
  );
});
