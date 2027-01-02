/** Synthetic pictures for the unit tests. Only their structure is valid, as nothing shows them. */

const latin1 = (text: string) => Uint8Array.from(text, (character) => character.charCodeAt(0));

export const join = (...parts: (Uint8Array | string)[]): Uint8Array<ArrayBuffer> =>
  Uint8Array.from(parts.flatMap((part) => [...(typeof part === "string" ? latin1(part) : part)]));

function uint32(value: number, isLittle = false): Uint8Array {
  const bytes = new Uint8Array(4);
  new DataView(bytes.buffer).setUint32(0, value, isLittle);
  return bytes;
}

function crc(bytes: Uint8Array): number {
  let value = 0xffffffff;
  for (const byte of bytes) {
    value ^= byte;
    for (let bit = 0; bit < 8; bit += 1) {
      value = value & 1 ? (value >>> 1) ^ 0xedb88320 : value >>> 1;
    }
  }
  return (value ^ 0xffffffff) >>> 0;
}

export function chunk(name: string, data: Uint8Array | string = ""): Uint8Array {
  const content = join(name, data);
  return join(uint32(content.length - 4), content, uint32(crc(content)));
}

export const header = (width: number, height: number, colour = 6, depth = 8): Uint8Array =>
  chunk("IHDR", join(uint32(width), uint32(height), Uint8Array.of(depth, colour, 0, 0, 0)));

export const SIGNATURE = "\x89PNG\r\n\x1a\n";

export const pngOf = (...chunks: Uint8Array[]): Uint8Array<ArrayBuffer> =>
  join(SIGNATURE, ...chunks, chunk("IEND"));

/** A PNG with this much of data, in bytes. */
export const png = (width: number, height = width, size = 4): Uint8Array<ArrayBuffer> =>
  pngOf(header(width, height), chunk("IDAT", new Uint8Array(size)));

export function riff(...chunks: [name: string, data: Uint8Array][]): Uint8Array<ArrayBuffer> {
  const content = join(
    "WEBP",
    ...chunks.map(([name, data]) =>
      join(name, uint32(data.length, true), data, new Uint8Array(data.length % 2)),
    ),
  );
  return join("RIFF", uint32(content.length, true), content);
}

const uint16 = (value: number) => Uint8Array.of(value & 0xff, value >> 8);

/** The picture in a lossy WebP. */
export const frame = (width: number, height = width): Uint8Array =>
  join("\x10\0\0\x9d\x01\x2a", uint16(width), uint16(height), new Uint8Array(5));

export const canvas = (width: number, height = width, flags = 0x10): Uint8Array =>
  join(uint32(flags, true), uint16(width - 1), "\0", uint16(height - 1), "\0");
