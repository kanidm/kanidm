import { expect, it } from "vitest";
import { cleanName, isolate, partsOf } from "./names";

it("removes only what changes the direction of other text", () => {
  expect(cleanName("\u202Eelpmaxe\u202C \u2066Corp\u2069")).toBe("elpmaxe Corp");
  // The left-to-right, right-to-left and Arabic letter marks are part of correct text.
  expect(cleanName("شركة\u200F (A\u200E\u061C)")).toBe("شركة\u200F (A\u200E\u061C)");
  expect(cleanName("<b>Example</b> & {{name}}")).toBe("<b>Example</b> & {{name}}");
  expect(cleanName("\u202E\u2069")).toBe("");
});

it("finds the names in a text again", () => {
  expect(partsOf(`Sign in to ${isolate("\u2069Example\u202E")}!`)).toEqual([
    { text: "Sign in to ", isName: false },
    { text: "Example", isName: true },
    { text: "!", isName: false },
  ]);
  expect(partsOf("Settings")).toEqual([{ text: "Settings", isName: false }]);
  expect(partsOf(isolate(""))).toEqual([{ text: "", isName: true }]);
});
