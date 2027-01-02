import { expect, it } from "vitest";
import { scrollDistance } from "./keepInView";

const SCREEN = { top: 0, bottom: 400 };
const FIELD = { top: 200, bottom: 240 };

it.each([
  ["everything is visible", SCREEN, { top: 100, bottom: 300 }, 0],
  ["the error is below the screen", SCREEN, { top: 200, bottom: 500 }, 112],
  ["the label is above the screen", SCREEN, { top: -30, bottom: 240 }, -42],
  ["a keyboard covers the error", { top: 0, bottom: 260 }, { top: 170, bottom: 300 }, 52],
  ["the keyboard has moved the page", { top: 250, bottom: 450 }, { top: 170, bottom: 300 }, -92],
  ["only the field fits", { top: 0, bottom: 220 }, { top: 20, bottom: 300 }, 32],
  ["not even the field fits", { top: 0, bottom: 40 }, { top: 20, bottom: 300 }, 188],
])("when %s", (_, visible, all, distance) => {
  expect(scrollDistance(visible, all, FIELD)).toBe(distance);
});
