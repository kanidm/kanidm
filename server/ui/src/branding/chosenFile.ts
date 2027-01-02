import { IMAGES, type ImageName } from "@/api/branding";
import { decodeBase64 } from "@/api/base64";
import { readPicture, sizeOf, type PictureProblem } from "./picture";
import {
  THEME_SIZE,
  asDesignImage,
  readThemeFile,
  type DesignImage,
  type FileResult,
} from "./theme";

/** Nothing that is larger can be used, so there is no need to read all of it. */
const MOST_BYTES = 8 * 1024 * 1024;

const read = async (file: File) => new Uint8Array(await file.slice(0, MOST_BYTES).arrayBuffer());

/** Whether this browser can show the picture, which the structure of the file does not say. */
async function canShow(image: DesignImage): Promise<boolean> {
  const bytes = decodeBase64(image.data);
  if (!bytes) {
    return false;
  }
  try {
    // An image element only reports that its pixels are damaged once it has to show them.
    const bitmap = await createImageBitmap(new Blob([bytes], { type: image.media_type }));
    const { width, height } = bitmap;
    // Its pixels can use a lot of memory, which the browser does not know in time by itself.
    bitmap.close();
    return width === image.dimensions?.width && height === image.dimensions.height;
  } catch {
    return false;
  }
}

export type ImageResult =
  { image: DesignImage; problem?: never } | { image?: never; problem: PictureProblem };

/** Check a picture that the user chose. This fails if the browser can't read the file. */
export async function readImageFile(name: ImageName, file: File): Promise<ImageResult> {
  const { picture, problem } = readPicture(name, await read(file));
  if (!picture) {
    return {
      problem: problem.kind === "size" ? { kind: "size", size: sizeOf(file.size) } : problem,
    };
  }
  const image = asDesignImage(picture);
  return (await canShow(image)) ? { image } : { problem: { kind: "damaged" } };
}

/** Check an exported theme that the user chose. This fails if the browser can't read the file. */
export async function readDesignFile(file: File): Promise<FileResult> {
  if (file.size > THEME_SIZE * 1024) {
    return { problem: { kind: "large", size: sizeOf(file.size) } };
  }
  let text: string;
  const bytes = await file.arrayBuffer();
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    return { problem: { kind: "format" } };
  }
  const result = readThemeFile(text);
  for (const name of IMAGES) {
    const image = result.design?.images[name];
    if (image && !(await canShow(image))) {
      return { problem: { kind: "picture", name, problem: { kind: "damaged" } } };
    }
  }
  return result;
}
