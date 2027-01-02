import { describe, expect, it } from "vitest";
import { decodeBase64, encodeBase64 } from "@/api/base64";
import type { Theme } from "@/api/branding";
import { chunk, header, png, pngOf } from "./testPictures";
import {
  EMPTY_DESIGN,
  affectedPages,
  changesOf,
  designOf,
  differences,
  exportTheme,
  fitsTogether,
  lookOfDesign,
  readThemeFile,
  themeOf,
  usedBy,
} from "./theme";

const PALETTE = { panel: "#052C36", lettering: "#FFF7E3", accent: "#F6CE80" };
const image = (bytes: Uint8Array) => ({
  media_type: "image/png" as const,
  data: encodeBase64(bytes),
});
const THEME: Theme = {
  format: 1,
  palette: PALETTE,
  layout: "split",
  surface: "paper",
  welcome: { heading: "Hello" },
  logo: image(png(64)),
  icon: image(png(180)),
};

it("encodes files of any size", () => {
  const bytes = Uint8Array.from({ length: 100_000 }, (_, index) => index % 256);
  expect(decodeBase64(encodeBase64(bytes))).toEqual(bytes);
  for (const text of ["A", "AA", "AAA", "AA A=", "AAB=", "A-_=", "é"]) {
    expect(decodeBase64(text)).toBeNull();
  }
});

it("publishes what it got", () => {
  expect(themeOf(designOf(THEME))).toEqual(THEME);
  expect(designOf(THEME).images.logo).toMatchObject({
    size: png(64).length,
    dimensions: { width: 64, height: 64 },
  });
});

it("never publishes null or an empty theme", () => {
  expect(themeOf(EMPTY_DESIGN)).toEqual({ format: 1, layout: "centred" });
  expect(themeOf({ ...EMPTY_DESIGN, isWelcoming: true, greeting: " " }).welcome).toEqual({});
  expect(themeOf({ ...EMPTY_DESIGN, isWelcoming: true, greeting: " Hi " }).welcome).toEqual({
    heading: "Hi",
  });
  // Nobody would see it.
  expect(themeOf({ ...EMPTY_DESIGN, greeting: "Hi" })).not.toHaveProperty("welcome");
});

it("shows a design before it is published", () => {
  const design = designOf(THEME);
  expect(lookOfDesign(design, PALETTE)).toEqual({
    palette: PALETTE,
    layout: "split",
    surface: "paper",
    welcome: { heading: "Hello" },
    images: {
      logo: `data:image/png;base64,${THEME.logo?.data}`,
      icon: `data:image/png;base64,${THEME.icon?.data}`,
    },
  });
  expect(lookOfDesign({ ...design, greeting: "<b>" }, null)).toMatchObject({
    palette: null,
    welcome: { heading: null },
  });
});

it("knows what has changed", () => {
  const design = designOf(THEME);
  const { logo: _logo, ...images } = design.images;
  expect(differences(design, design)).toEqual([]);
  // The server leaves out what is usual.
  expect(differences(designOf({ format: 1, welcome: {} }), designOf(null))).toEqual(["welcome"]);
  // This looks the same, but is something to publish.
  expect(differences(EMPTY_DESIGN, designOf({ format: 1, layout: "centred" }))).toEqual(["layout"]);
  expect(
    differences(design, {
      ...design,
      palette: { ...PALETTE, accent: "#FFFFFF" },
      surface: "plain",
      greeting: "Hi",
      images,
    }),
  ).toEqual(["palette", "logo", "surface", "greeting"]);
  expect(differences(design, { ...design, isWelcoming: false, greeting: "" })).toEqual([
    "welcome",
    "greeting",
  ]);
  // Nobody sees it without the card.
  const hidden = { ...design, isWelcoming: false };
  expect(differences(hidden, { ...hidden, greeting: "Hi" })).toEqual([]);
  expect(differences(design, { ...design, greeting: "Hello " })).toEqual([]);
});

it("only names what looks different", () => {
  const explicit = designOf({ format: 1, layout: "centred", surface: "plain" });
  expect(differences(EMPTY_DESIGN, explicit)).toEqual(["layout", "surface"]);
  expect(changesOf(EMPTY_DESIGN, explicit)).toEqual({ changed: [], stored: [] });
});

it("knows what no page shows", () => {
  const picture = image(png(64));
  const from = (theme: Omit<Theme, "format">) => designOf({ format: 1, ...theme });
  const pictures = { sign_in: picture, sign_in_compact: picture };
  const stored = ["sign_in", "sign_in_compact", "surface"];
  expect(changesOf(EMPTY_DESIGN, from({ ...pictures, surface: "paper" }))).toEqual({
    changed: [],
    stored,
  });
  // They go out of sight together with the layout.
  expect(changesOf(from({ layout: "split", surface: "paper" }), from(pictures))).toEqual({
    changed: ["layout", "surface"],
    stored: ["sign_in", "sign_in_compact"],
  });
  expect(changesOf(EMPTY_DESIGN, from({ ...pictures, welcome: {} }))).toEqual({
    changed: ["sign_in_compact", "welcome"],
    stored: ["sign_in"],
  });
  expect(
    changesOf(EMPTY_DESIGN, from({ ...pictures, layout: "split", surface: "paper" })).stored,
  ).toEqual([]);
  expect(changesOf(EMPTY_DESIGN, from({ help: picture, surface: "paper" })).stored).toEqual([]);
  // What is not there any more is not stored either.
  expect(changesOf(from({ ...pictures, palette: PALETTE }), from({ palette: PALETTE }))).toEqual({
    changed: ["sign_in", "sign_in_compact"],
    stored: [],
  });
});

it("knows which pages look different", () => {
  const picture = image(png(64));
  const other = image(png(65));
  const from = (theme: Omit<Theme, "format">) => designOf({ format: 1, ...theme });
  const pages = (one: Omit<Theme, "format">, two: Omit<Theme, "format">) => {
    const there = affectedPages(from(one), from(two));
    // It does not matter in which direction.
    expect(affectedPages(from(two), from(one))).toEqual(there);
    return there;
  };
  const split = { layout: "split" } as const;
  const both = { sign_in: picture, sign_in_compact: picture };
  const welcome = {};
  expect(pages({}, { palette: PALETTE })).toEqual(["signIn", "applications", "help", "goodbye"]);
  expect(pages({}, { logo: picture })).toEqual(["signIn", "applications", "help", "goodbye"]);
  // The pictures beside the form and the small logo take its place, but only on these two pages.
  expect(
    pages(
      { ...split, ...both, sidebar_mark: picture },
      {
        ...split,
        ...both,
        sidebar_mark: picture,
        logo: picture,
      },
    ),
  ).toEqual(["password", "help", "goodbye"]);
  expect(pages({}, { sidebar_mark: picture })).toEqual(["applications"]);
  expect(pages({ ...split }, { ...split, sign_in: picture })).toEqual(["signIn"]);
  // Only the welcome card shows that one.
  expect(pages({ welcome }, { welcome, sign_in_compact: picture })).toEqual(["applications"]);
  expect(
    pages(
      { ...split, welcome, sign_in_compact: picture },
      {
        ...split,
        welcome,
        sign_in_compact: other,
      },
    ),
  ).toEqual(["signIn", "applications"]);
  expect(pages({}, { help: picture })).toEqual(["help"]);
  expect(pages({}, { signed_out: picture })).toEqual(["goodbye"]);
  expect(pages({ help: picture }, { help: picture, surface: "paper" })).toEqual(["help"]);
  expect(pages({}, { layout: "split" })).toEqual(["signIn"]);
  expect(pages({}, { welcome })).toEqual(["applications"]);
  // Without a page that looks different, there is one to look at.
  expect(pages({}, { icon: picture })).toEqual(["signIn"]);
});

it("counts what the pictures use together", () => {
  const design = designOf(THEME);
  expect(usedBy(design)).toBe(png(64).length + png(180).length);
  expect(usedBy(design, "logo")).toBe(png(180).length);
  expect(fitsTogether(768 * 1024)).toBe(true);
  expect(fitsTogether(768 * 1024 + 1)).toBe(false);
});

describe("an exported file", () => {
  const withTheme = (theme: object) => readThemeFile(JSON.stringify(theme));

  it("can be imported", () => {
    const { design } = readThemeFile(exportTheme(THEME));
    expect(design && themeOf(design)).toEqual(THEME);
    expect(withTheme({ format: 1, welcome: {} }).design?.isWelcoming).toBe(true);
  });

  it.each([
    { format: 1, layout: "centred" },
    { format: 1, surface: "plain" },
    { format: 1, palette: PALETTE },
    { format: 1, welcome: {} },
    { format: 1, logo: THEME.logo },
  ])("stays the same theme, with what it leaves out", (theme) => {
    const { design } = withTheme(theme);
    expect(design && themeOf(design)).toEqual(theme);
  });

  it("gets capitals, and pictures without metadata", () => {
    const { design } = withTheme({
      format: 1,
      palette: { ...PALETTE, accent: "#f6ce80" },
      logo: image(pngOf(header(64, 64), chunk("tEXt", "x"), chunk("IDAT", new Uint8Array(4)))),
    });
    expect(design?.palette).toEqual(PALETTE);
    expect(design?.images.logo?.data).toBe(THEME.logo?.data);
  });

  it.each([
    ["no JSON", "{"],
    ["nothing", ""],
    ["another value", "[]"],
    ["only its format", JSON.stringify({ format: 1 })],
    ["a list as the welcome card", JSON.stringify({ format: 1, welcome: [] })],
    ["a list as the palette", JSON.stringify({ ...THEME, palette: [] })],
    ["no format", JSON.stringify({ palette: PALETTE })],
    ["another format", JSON.stringify({ ...THEME, format: 2 })],
    ["an unknown option", JSON.stringify({ ...THEME, css: "body{}" })],
    ["an option that is null", JSON.stringify({ ...THEME, layout: null })],
    ["an unknown layout", JSON.stringify({ ...THEME, layout: "booklet" })],
    ["part of a palette", JSON.stringify({ ...THEME, palette: { panel: "#052C36" } })],
    ["CSS in a colour", JSON.stringify({ ...THEME, palette: { ...PALETTE, accent: "var(--x)" } })],
    ["a key twice", '{"format":1,"layout":"split","layout":"centred"}'],
    ["an escaped key twice", '{"format":1,"layout":"split","l\\u0061yout":"centred"}'],
    [
      "an unknown type of picture",
      JSON.stringify({ ...THEME, logo: { media_type: "image/svg+xml", data: "" } }),
    ],
    [
      "another type than it says",
      JSON.stringify({ ...THEME, help: { ...THEME.logo, media_type: "image/webp" } }),
    ],
    ["far too much", JSON.stringify({ ...THEME, x: "x".repeat(1_200_000) })],
  ])("can't be imported with %s", (_, text) => {
    expect(readThemeFile(text)).toEqual({ problem: { kind: "format" } });
  });

  it("is checked like everything else", () => {
    expect(withTheme({ ...THEME, palette: { ...PALETTE, accent: "#0A3A46" } }).problem).toEqual({
      kind: "colours",
    });
    expect(withTheme({ ...THEME, welcome: { heading: "a{b}" } }).problem).toEqual({
      kind: "greeting",
    });
    expect(withTheme({ ...THEME, logo: image(png(64, 64, 96 * 1024 - 100)) }).problem).toEqual({
      kind: "picture",
      name: "logo",
      problem: { kind: "size", size: 96 },
    });
    const large = image(png(64, 64, 200 * 1024 - 100));
    expect(
      withTheme({
        format: 1,
        sign_in: large,
        sign_in_compact: large,
        help: large,
        signed_out: large,
      }).problem,
    ).toEqual({ kind: "total", size: 800 });
  });
});
