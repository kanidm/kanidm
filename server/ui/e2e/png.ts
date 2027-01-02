import { crc32, deflateSync } from "node:zlib";

type Pixel = readonly [red: number, green: number, blue: number, alpha: number];

const SIGNATURE = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

/** A chunk of a PNG file. */
export function chunk(type: string, data: Uint8Array): Buffer {
  const content = Buffer.concat([Buffer.from(type, "latin1"), data]);
  const [length, checksum] = [Buffer.alloc(4), Buffer.alloc(4)];
  length.writeUInt32BE(data.length);
  checksum.writeUInt32BE(crc32(content));
  return Buffer.concat([length, content, checksum]);
}

/** A synthetic PNG picture. `extra` are chunks before the pixels, as an editor adds them. */
export function png(
  width: number,
  height: number,
  paint: (x: number, y: number) => Pixel,
  extra: Buffer[] = [],
): Buffer {
  const header = Buffer.alloc(13);
  header.writeUInt32BE(width, 0);
  header.writeUInt32BE(height, 4);
  // 8 bits for each of red, green, blue and alpha.
  header.set([8, 6], 8);
  const pixels = Buffer.alloc(height * (1 + width * 4));
  for (let y = 0; y < height; y += 1) {
    for (let x = 0; x < width; x += 1) {
      pixels.set(paint(x / width, y / height), y * (1 + width * 4) + 1 + x * 4);
    }
  }
  return Buffer.concat([
    SIGNATURE,
    chunk("IHDR", header),
    ...extra,
    chunk("IDAT", deflateSync(pixels)),
    chunk("IEND", Buffer.alloc(0)),
  ]);
}

const CLEAR: Pixel = [0, 0, 0, 0];

/** A disc on a transparent background. */
export const disc =
  (colour: Pixel, radius = 0.5) =>
  (x: number, y: number): Pixel =>
    Math.hypot(x - 0.5, y - 0.5) <= radius ? colour : CLEAR;

/** A hill below a disc, on a transparent background. */
export const landscape =
  (sky: Pixel, ground: Pixel) =>
  (x: number, y: number): Pixel => {
    if (Math.hypot(x - 0.5, y - 1.3) < 0.7) {
      return ground;
    }
    return Math.hypot(x - 0.65, y - 0.3) < 0.18 ? sky : CLEAR;
  };
