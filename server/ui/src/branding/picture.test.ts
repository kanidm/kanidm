import { describe, expect, it } from "vitest";
import { readPicture } from "./picture";
import { SIGNATURE, canvas, chunk, frame, header, join, png, pngOf, riff } from "./testPictures";

const IDAT = chunk("IDAT", "pixels");
const problemOf = (...args: Parameters<typeof readPicture>) => readPicture(...args).problem;

describe("a PNG", () => {
  it("is kept without its metadata", () => {
    const palette = chunk("PLTE", "\0\0\0\xff\xff\xff");
    const clear = chunk("tRNS", "\0");
    const { picture } = readPicture(
      "logo",
      pngOf(
        header(64, 32, 3),
        chunk("iCCP", "profile"),
        palette,
        clear,
        chunk("pHYs", "123456789"),
        IDAT,
        IDAT,
        chunk("tEXt", "Author"),
        chunk("caBX", "provenance"),
      ),
    );
    expect(picture).toEqual({
      type: "image/png",
      width: 64,
      height: 32,
      bytes: pngOf(header(64, 32, 3), palette, clear, IDAT, IDAT),
    });
  });

  it.each([
    ["nothing after the signature", join(SIGNATURE)],
    ["no pixels", pngOf(header(64, 64))],
    ["no end", join(SIGNATURE, header(64, 64), IDAT)],
    ["something after the end", join(png(64), "x")],
    ["half of a chunk", png(64).slice(0, 50)],
    ["a wrong checksum", png(64).map((byte, index) => (index === 20 ? byte ^ 1 : byte))],
    ["another beginning", pngOf(IDAT, header(64, 64))],
    ["two headers", pngOf(header(64, 64), header(64, 64), IDAT)],
    ["no width", png(0, 64)],
    ["pixels in two places", pngOf(header(64, 64), IDAT, chunk("tEXt"), IDAT)],
    ["an unknown chunk that matters", pngOf(header(64, 64), chunk("NEWS"), IDAT)],
    ["no palette", pngOf(header(64, 64, 3), IDAT)],
    ["a palette for greys", pngOf(header(64, 64, 0), chunk("PLTE", "\0\0\0"), IDAT)],
    ["an unknown depth", pngOf(header(64, 64, 6, 4), IDAT)],
  ])("is damaged with %s", (_, bytes) => {
    expect(problemOf("logo", bytes)).toEqual({ kind: "damaged" });
  });

  it("can't be animated", () => {
    const bytes = pngOf(header(64, 64), chunk("acTL", "\0\0\0\x02\0\0\0\0"), IDAT);
    expect(problemOf("logo", bytes)).toEqual({ kind: "animated" });
  });
});

describe("a WebP", () => {
  const alpha = Uint8Array.of(1, 2, 3);

  it.each([
    ["opaque", riff(["VP8 ", frame(800, 600)])],
    ["transparent", riff(["VP8X", canvas(800, 600)], ["ALPH", alpha], ["VP8 ", frame(800, 600)])],
  ])("can be %s", (_, bytes) => {
    expect(readPicture("help", bytes)).toEqual({
      picture: { type: "image/webp", bytes, width: 800, height: 600 },
    });
  });

  it.each([
    ["lossless", riff(["VP8L", Uint8Array.of(0x2f, 0, 0, 0, 0)]), "webp"],
    [
      "with metadata",
      riff(
        ["VP8X", canvas(9, 9, 0x18)],
        ["ALPH", alpha],
        ["VP8 ", frame(9)],
        ["EXIF", Uint8Array.of(1, 2)],
      ),
      "webp",
    ],
    [
      "animated",
      riff(["VP8X", canvas(9, 9, 0x02)], ["ANIM", new Uint8Array(6)], ["ANMF", frame(9)]),
      "animated",
    ],
    ["of two sizes", riff(["VP8X", canvas(9)], ["ALPH", alpha], ["VP8 ", frame(10)]), "damaged"],
    ["with something after it", join(riff(["VP8 ", frame(9)]), "xx"), "damaged"],
    ["half of it", riff(["VP8 ", frame(9)]).slice(0, 24), "damaged"],
  ])("can't be %s", (_, bytes, kind) => {
    expect(problemOf("help", bytes)).toEqual({ kind });
  });

  it("is only for the large pictures", () => {
    expect(problemOf("logo", riff(["VP8 ", frame(64)]))).toEqual({ kind: "type", type: "WebP" });
  });
});

it.each([
  ["JPEG", "\xff\xd8\xff\xe0"],
  ["GIF", "GIF89a"],
  ["SVG", '<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg">'],
  ["ICO", "\0\0\x01\0"],
  ["AVIF", "\0\0\0\x20ftypavif"],
  [null, "hello"],
  [null, ""],
])("says that a file is of the type %s", (type, text) => {
  expect(problemOf("help", join(text))).toEqual({ kind: "type", type });
});

it.each([
  ["logo", 512, 512, true],
  ["logo", 513, 100, false],
  ["sidebar_mark", 32, 32, true],
  ["sidebar_mark", 256, 256, true],
  ["sidebar_mark", 31, 31, false],
  ["sidebar_mark", 257, 257, false],
  ["sidebar_mark", 64, 63, false],
  ["icon", 180, 180, true],
  ["icon", 181, 180, false],
  ["sign_in", 1024, 1024, true],
  ["help", 1, 1025, false],
] as const)("checks the sides of %s: %d by %d", (name, width, height, isAllowed) => {
  const { picture, problem } = readPicture(name, png(width, height));
  expect(problem).toEqual(isAllowed ? undefined : { kind: "dimensions", width, height });
  expect(picture === undefined).toBe(!isAllowed);
});

it("checks the size of the file, with its metadata", () => {
  const most = 32 * 1024;
  const rest = png(180, 180, 0).length;
  expect(problemOf("icon", png(180, 180, most - rest))).toBeUndefined();
  expect(problemOf("icon", png(180, 180, most - rest + 1))).toEqual({ kind: "size", size: 33 });
  const bytes = pngOf(header(180, 180), chunk("tEXt", new Uint8Array(most)), IDAT);
  expect(problemOf("icon", bytes)).toEqual({ kind: "size", size: 33 });
});
