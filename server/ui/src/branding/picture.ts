import type { ImageName, MediaType } from "@/api/branding";

/** A picture that the server accepts, in the form that it keeps. */
export interface Picture {
  type: MediaType;
  bytes: Uint8Array<ArrayBuffer>;
  width: number;
  height: number;
}

interface Rule {
  types: readonly MediaType[];
  /** In KiB. */
  size: number;
  isAllowed: (width: number, height: number) => boolean;
}

const isWithin = (most: number) => (width: number, height: number) =>
  width <= most && height <= most;
const ILLUSTRATION: Rule = {
  types: ["image/png", "image/webp"],
  size: 256,
  isAllowed: isWithin(1024),
};

/** What the server accepts for each picture. */
export const RULES: Record<ImageName, Rule> = {
  logo: { types: ["image/png"], size: 64, isAllowed: isWithin(512) },
  sidebar_mark: {
    types: ["image/png"],
    size: 32,
    isAllowed: (width, height) => width === height && width >= 32 && width <= 256,
  },
  icon: {
    types: ["image/png"],
    size: 32,
    isAllowed: (width, height) => width === 180 && height === 180,
  },
  sign_in: ILLUSTRATION,
  sign_in_compact: ILLUSTRATION,
  help: ILLUSTRATION,
  signed_out: ILLUSTRATION,
};

/** The most that all pictures of a theme can use together, in KiB. */
export const TOTAL_SIZE = 768;

/** Why a file can't be used. */
export type PictureProblem =
  | { kind: "size"; size: number }
  | { kind: "dimensions"; width: number; height: number }
  /** The name of the format, if it is known. */
  | { kind: "type"; type: string | null }
  | { kind: "animated" | "damaged" | "webp" };

export type PictureResult =
  { picture: Picture; problem?: never } | { picture?: never; problem: PictureProblem };

class PictureError extends Error {
  readonly problem: PictureProblem;

  constructor(problem: PictureProblem) {
    super(`The picture can't be used: ${problem.kind}`);
    this.problem = problem;
  }
}

const fail = (problem: PictureProblem): never => {
  throw new PictureError(problem);
};
const damaged = () => fail({ kind: "damaged" });

/** In KiB, never less than it is. */
export const sizeOf = (bytes: number): number => Math.ceil(bytes / 1024);

const startsWith = (bytes: Uint8Array, text: string, at = 0) =>
  Array.from(text).every((character, index) => bytes[at + index] === character.charCodeAt(0));

const PNG = "\x89PNG\r\n\x1a\n";

/** The name of a format that can't be used, for somebody who chose the wrong file. */
function otherType(bytes: Uint8Array): string | null {
  const beginning = new TextDecoder().decode(bytes.subarray(0, 1024));
  const types = [
    ["JPEG", startsWith(bytes, "\xff\xd8\xff")],
    ["GIF", startsWith(bytes, "GIF8")],
    ["ICO", startsWith(bytes, "\0\0\x01\0")],
    ["AVIF", startsWith(bytes, "ftypavif", 4)],
    ["HEIC", startsWith(bytes, "ftyphei", 4)],
    ["PDF", startsWith(bytes, "%PDF")],
    ["SVG", /<svg[\s>]/i.test(beginning)],
  ] as const;
  return types.find(([, isType]) => isType)?.[0] ?? null;
}

const CRC_TABLE = Uint32Array.from({ length: 256 }, (_, index) => {
  let value = index;
  for (let bit = 0; bit < 8; bit += 1) {
    value = value & 1 ? (value >>> 1) ^ 0xedb88320 : value >>> 1;
  }
  return value;
});

function crc32(bytes: Uint8Array): number {
  let value = 0xffffffff;
  for (const byte of bytes) {
    value = (value >>> 8) ^ (CRC_TABLE[(value ^ byte) & 0xff] ?? 0);
  }
  return (value ^ 0xffffffff) >>> 0;
}

/** The chunks that change how a picture looks. Everything else is metadata, and is left out. */
const KEPT = ["IHDR", "PLTE", "tRNS", "IDAT", "IEND"];
const ANIMATION = ["acTL", "fcTL", "fdAT"];
/** The bit depths of each colour type. */
const DEPTHS: Record<number, number[]> = {
  0: [1, 2, 4, 8, 16],
  2: [8, 16],
  3: [1, 2, 4, 8],
  4: [8, 16],
  6: [8, 16],
};

function joined(parts: Uint8Array[]): Uint8Array<ArrayBuffer> {
  const bytes = new Uint8Array(parts.reduce((length, part) => length + part.length, 0));
  let at = 0;
  for (const part of parts) {
    bytes.set(part, at);
    at += part.length;
  }
  return bytes;
}

/**
 * Check the structure of a PNG, and remove its metadata. The server does the same and also reads the
 * pixels, so this only has to find what people can correct.
 */
function readPng(bytes: Uint8Array): Picture {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const kept = [bytes.subarray(0, PNG.length)];
  const names: string[] = [];
  let [width, height, colour] = [0, 0, 0];
  let at = PNG.length;
  while (names.at(-1) !== "IEND") {
    if (at + 12 > bytes.length) {
      damaged();
    }
    const length = view.getUint32(at);
    const end = at + 12 + length;
    if (end > bytes.length || crc32(bytes.subarray(at + 4, end - 4)) !== view.getUint32(end - 4)) {
      damaged();
    }
    const name = String.fromCharCode(...bytes.subarray(at + 4, at + 8));
    if (ANIMATION.includes(name)) {
      fail({ kind: "animated" });
    }
    const last = names.at(-1);
    const isInOrder =
      (name === "IHDR") === (names.length === 0) &&
      (name !== "IDAT" || last === "IDAT" || !names.includes("IDAT")) &&
      (name !== "PLTE" || !["PLTE", "tRNS", "IDAT"].some((other) => names.includes(other))) &&
      (name !== "tRNS" || !["tRNS", "IDAT"].some((other) => names.includes(other))) &&
      (name !== "IEND" || (length === 0 && names.includes("IDAT")));
    // A name whose first letter is small is not necessary to show the picture.
    if (!isInOrder || (!KEPT.includes(name) && !/^[a-z][A-Za-z][A-Z][A-Za-z]$/.test(name))) {
      damaged();
    }
    if (name === "IHDR") {
      if (length !== 13) {
        damaged();
      }
      [width, height] = [view.getUint32(at + 8), view.getUint32(at + 12)];
      colour = view.getUint8(at + 17);
      if (!width || !height || !DEPTHS[colour]?.includes(view.getUint8(at + 16))) {
        damaged();
      }
    }
    if (KEPT.includes(name)) {
      kept.push(bytes.subarray(at, end));
    }
    names.push(name);
    at = end;
  }
  const isGrey = colour === 0 || colour === 4;
  const isComplete =
    at === bytes.length &&
    (colour !== 3 || names.includes("PLTE")) &&
    !(isGrey && names.includes("PLTE")) &&
    !(colour >= 4 && names.includes("tRNS"));
  if (!isComplete) {
    damaged();
  }
  return { type: "image/png", bytes: joined(kept), width, height };
}

/** Check the structure of a lossy WebP. Nothing is removed from it. */
function readWebp(bytes: Uint8Array): Picture {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  if (view.getUint32(4, true) !== bytes.length - 8) {
    damaged();
  }
  const chunks: { name: string; at: number; length: number }[] = [];
  let next = 12;
  while (next < bytes.length) {
    if (next + 8 > bytes.length) {
      damaged();
    }
    const length = view.getUint32(next + 4, true);
    const end = next + 8 + length + (length % 2);
    if (end > bytes.length) {
      damaged();
    }
    const name = String.fromCharCode(...bytes.subarray(next, next + 4));
    chunks.push({ name, at: next + 8, length });
    next = end;
  }
  const names = chunks.map(({ name }) => name).join();
  if (names.includes("ANIM") || names.includes("ANMF")) {
    fail({ kind: "animated" });
  }
  const frame = chunks.find(({ name }) => name === "VP8 ");
  const canvas = chunks.find(({ name }) => name === "VP8X");
  const hasOnlyAlpha = canvas?.length === 10 && view.getUint32(canvas.at, true) === 0x10;
  if (!frame || !(names === "VP8 " || (names === "VP8X,ALPH,VP8 " && hasOnlyAlpha))) {
    return fail({ kind: "webp" });
  }
  if (frame.length < 10 || !startsWith(bytes, "\x9d\x01\x2a", frame.at + 3)) {
    damaged();
  }
  const width = view.getUint16(frame.at + 6, true);
  const height = view.getUint16(frame.at + 8, true);
  // A canvas has sides of 24 bits, each less one.
  const side = (at: number) => view.getUint16(at, true) + view.getUint8(at + 2) * 0x10000 + 1;
  if (canvas && (side(canvas.at + 4) !== width || side(canvas.at + 7) !== height)) {
    damaged();
  }
  return { type: "image/webp", bytes: Uint8Array.from(bytes), width, height };
}

/** Check a file, and get the picture that the server would keep of it. */
export function readPicture(name: ImageName, bytes: Uint8Array): PictureResult {
  const { types, size, isAllowed } = RULES[name];
  try {
    const isPng = startsWith(bytes, PNG);
    const isWebp = startsWith(bytes, "RIFF") && startsWith(bytes, "WEBP", 8);
    if (!isPng && !isWebp) {
      fail({ kind: "type", type: otherType(bytes) });
    }
    if (isWebp && !types.includes("image/webp")) {
      fail({ kind: "type", type: "WebP" });
    }
    if (bytes.length > size * 1024) {
      fail({ kind: "size", size: sizeOf(bytes.length) });
    }
    const picture = isPng ? readPng(bytes) : readWebp(bytes);
    const { width, height } = picture;
    return isAllowed(width, height)
      ? { picture }
      : { problem: { kind: "dimensions", width, height } };
  } catch (error) {
    if (error instanceof PictureError) {
      return { problem: error.problem };
    }
    throw error;
  }
}
