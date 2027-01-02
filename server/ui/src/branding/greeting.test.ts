import { expect, it } from "vitest";
import { greetingProblem } from "./greeting";

it.each([
  "Welcome",
  "Hello, all (still here)!",
  "Grüß’ Gott & welcome: 2-gether?",
  "नमस्ते",
  "مرحبا",
  "a".repeat(64),
  "漢".repeat(64),
  // Letters of Unicode 17. Only the server can say whether it knows these.
  "\u{16EA0}",
  "\u{11DB0}",
])("accepts %s", (text) => {
  expect(greetingProblem(text)).toBeNull();
});

it.each([
  ["", "missing"],
  ["...", "characters"],
  [" Welcome", "characters"],
  ["Welcome ", "characters"],
  ["Hi <b>you</b>", "characters"],
  ["Hi {{name}}", "characters"],
  ["two\nlines", "characters"],
  ["Hi \u202Eyou", "characters"],
  ["Hi \u2068you\u2069", "characters"],
  ["see example.com/login", "characters"],
  ["👋 hello", "characters"],
  ["½", "characters"],
  ["Hi\u00A0you", "characters"],
  ["\uE000", "characters"],
  ["a\u200Db", "characters"],
  // The letter of a Hangul syllable that is missing, and a mark that joins. Nobody can see them.
  ["\u3164", "characters"],
  ["Hel\u034Flo", "characters"],
  ["a".repeat(65), "tooLong"],
  // 64 characters of 4 bytes are the most, so a combining mark can't add to them.
  [`${"𝒜".repeat(64)}a`, "tooLong"],
] as const)("does not accept %j", (text, problem) => {
  expect(greetingProblem(text)).toBe(problem);
});
