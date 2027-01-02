import * as v from "valibot";
import { decodeBase64, encodeBase64 } from "@/api/base64";
import { IMAGES, Theme, type ImageName, type ThemeImage } from "@/api/branding";
import { isReadable, type Palette } from "./colours";
import { greetingProblem } from "./greeting";
import type { Look } from "./look";
import {
  TOTAL_SIZE,
  readPicture,
  sizeOf,
  type Picture,
  type PictureProblem,
  type PictureResult,
} from "./picture";

/** A picture of a theme, with what there is to say about it. */
export interface DesignImage extends ThemeImage {
  /** In bytes. */
  size: number;
  /** Null if only the server could read it. */
  dimensions: { width: number; height: number } | null;
}

/** A theme while somebody changes it, so the texts are not necessarily valid. */
export interface Design {
  palette: Palette | null;
  /** Null if the theme leaves it out, which looks like the usual one but is another theme. */
  layout: Look["layout"] | null;
  /** The same as for the layout. */
  surface: Look["surface"] | null;
  isWelcoming: boolean;
  /** What the welcome card says, or nothing for the usual greeting. */
  greeting: string;
  images: Partial<Record<ImageName, DesignImage>>;
}

/** What people see if a theme leaves it out. */
export const USUAL = { layout: "centred", surface: "plain" } as const;

export const EMPTY_DESIGN: Design = {
  palette: null,
  layout: null,
  surface: null,
  isWelcoming: false,
  greeting: "",
  images: {},
};

export const asDesignImage = ({ type, bytes, width, height }: Picture): DesignImage => ({
  media_type: type,
  data: encodeBase64(bytes),
  size: bytes.length,
  dimensions: { width, height },
});

const designWith = (
  { palette, layout, surface, welcome }: Theme,
  images: Design["images"],
): Design => ({
  palette: palette ?? null,
  layout: layout ?? null,
  surface: surface ?? null,
  isWelcoming: welcome !== undefined,
  greeting: welcome?.heading ?? "",
  images,
});

/** A theme that the server has accepted. */
export function designOf(theme: Theme | null): Design {
  if (!theme) {
    return EMPTY_DESIGN;
  }
  const images = IMAGES.flatMap((name) => {
    const image = theme[name];
    if (!image) {
      return [];
    }
    const bytes = decodeBase64(image.data) ?? new Uint8Array();
    const { picture } = readPicture(name, bytes);
    const dimensions = picture ? { width: picture.width, height: picture.height } : null;
    return [[name, { ...image, size: bytes.length, dimensions }] as const];
  });
  return designWith(theme, Object.fromEntries(images));
}

/** What to publish. A theme can't be empty, so this has the usual layout if there is nothing else. */
export function themeOf(design: Design): Theme {
  const { palette, layout, surface, isWelcoming, images } = design;
  const greeting = design.greeting.trim();
  const sent = IMAGES.flatMap((name) => {
    const image = images[name];
    return image ? [[name, { media_type: image.media_type, data: image.data }] as const] : [];
  });
  const theme: Theme = {
    format: 1,
    ...(palette && { palette }),
    ...(layout && { layout }),
    ...(surface && { surface }),
    ...(isWelcoming && { welcome: greeting ? { heading: greeting } : {} }),
    ...Object.fromEntries(sent),
  };
  return Object.keys(theme).length > 1 ? theme : { ...theme, layout: USUAL.layout };
}

/** The address of a picture that only this page has. */
export const sourceOf = ({ media_type, data }: ThemeImage): string =>
  `data:${media_type};base64,${data}`;

/** How the site looks with this. `palette` has colours that can be shown. */
export function lookOfDesign(design: Design, palette: Palette | null): Look {
  const images = IMAGES.flatMap((name) => {
    const image = design.images[name];
    return image ? [[name, sourceOf(image)] as const] : [];
  });
  const greeting = design.greeting.trim();
  return {
    palette,
    layout: design.layout ?? USUAL.layout,
    surface: design.surface ?? USUAL.surface,
    welcome: design.isWelcoming
      ? { heading: greetingProblem(greeting) === null ? greeting : null }
      : null,
    images: Object.fromEntries(images),
  };
}

/** The parts of a theme that people know by name. */
export type Part = "palette" | ImageName | "layout" | "surface" | "welcome" | "greeting";

export const isImage = (name: string): name is ImageName => IMAGES.some((image) => image === name);

/** What the welcome card says, if people see one. */
const shownGreeting = ({ isWelcoming, greeting }: Design) => (isWelcoming ? greeting.trim() : "");

const PARTS: Part[] = ["palette", ...IMAGES, "layout", "surface", "welcome", "greeting"];

export function isSame(part: Part, one: Design, other: Design): boolean {
  switch (part) {
    case "palette":
      return (
        one.palette?.panel === other.palette?.panel &&
        one.palette?.lettering === other.palette?.lettering &&
        one.palette?.accent === other.palette?.accent
      );
    case "layout":
    case "surface":
      return one[part] === other[part];
    case "welcome":
      return one.isWelcoming === other.isWelcoming;
    case "greeting":
      return shownGreeting(one) === shownGreeting(other);
    default:
      return one.images[part]?.data === other.images[part]?.data;
  }
}

/** What is different in two designs, in the order of the page. */
export const differences = (one: Design, other: Design): Part[] =>
  PARTS.filter((part) => !isSame(part, one, other));

/** The pages that a theme can change, in the order in which people see them. */
const PAGES = ["signIn", "password", "applications", "help", "goodbye"] as const;
export type BrandedPage = (typeof PAGES)[number];

/**
 * The pages that can look different from each other. Every step of a login after the first is centred,
 * and so is the first after an error, which is only another look if the first can have a picture.
 */
export const pagesOf = (layout: Design["layout"]): BrandedPage[] =>
  PAGES.filter((page) => page !== "password" || layout === "split");

/** What a page shows with this design, if it is set. The icon is not on any page. */
function partsOn(page: BrandedPage, { layout, isWelcoming, images }: Design): Part[] {
  switch (page) {
    case "signIn": {
      if (layout !== "split") {
        return ["palette", "layout", "logo"];
      }
      const { sign_in: wide, sign_in_compact: compact } = images;
      return [
        "palette",
        "layout",
        "sign_in",
        "sign_in_compact",
        // The logo is in place of a picture that is not set.
        ...(wide && compact ? [] : (["logo"] as const)),
        ...(wide || compact ? (["surface"] as const) : []),
      ];
    }
    case "password":
      return ["palette", "logo"];
    case "applications":
      return [
        "palette",
        images.sidebar_mark ? "sidebar_mark" : "logo",
        ...(isWelcoming ? (["welcome", "greeting", "sign_in_compact"] as const) : []),
      ];
    case "help":
      return ["palette", "logo", "help", ...(images.help ? (["surface"] as const) : [])];
    case "goodbye":
      return [
        "palette",
        "logo",
        "signed_out",
        ...(images.signed_out ? (["surface"] as const) : []),
      ];
  }
}

const pagesWith = (part: Part, design: Design): BrandedPage[] =>
  isImage(part) && !design.images[part]
    ? []
    : pagesOf(design.layout).filter((page) => partsOn(page, design).includes(part));

/** What is different for the people who see it, without what is only written down in another way. */
export interface Changes {
  /** What is there, and is shown, or what is not there any more. */
  changed: Part[];
  /** What no page shows with the new design, as its layout has no place for it. */
  stored: Part[];
}

function visibleDifferences(from: Design, design: Design): Part[] {
  const complete = (one: Design) => ({
    ...one,
    layout: one.layout ?? USUAL.layout,
    surface: one.surface ?? USUAL.surface,
  });
  return differences(complete(from), complete(design));
}

export function changesOf(from: Design, design: Design): Changes {
  const isStored = (part: Part) =>
    (part === "surface"
      ? design.surface
      : isImage(part) && part !== "icon" && design.images[part]) &&
    pagesWith(part, design).length === 0;
  const parts = visibleDifferences(from, design);
  return {
    changed: parts.filter((part) => !isStored(part)),
    stored: parts.filter((part) => isStored(part)),
  };
}

/** The pages to look at before this changes: where each part is or was. */
export function affectedPages(from: Design, design: Design): BrandedPage[] {
  const parts = visibleDifferences(from, design);
  const affected = parts.flatMap((part) => [...pagesWith(part, from), ...pagesWith(part, design)]);
  const pages = PAGES.filter((page) => affected.includes(page));
  return pages.length > 0 ? pages : ["signIn"];
}

/** What all pictures use together, in bytes. `without` is about to be replaced. */
export const usedBy = ({ images }: Design, without?: ImageName): number =>
  IMAGES.reduce((sum, name) => sum + (name === without ? 0 : (images[name]?.size ?? 0)), 0);

export const fitsTogether = (size: number): boolean => size <= TOTAL_SIZE * 1024;

/** The largest request that the server reads, in KB. A file can't have more than that either. */
export const THEME_SIZE = 1100;

/** Why a file can't be imported. */
export type FileProblem =
  | { kind: "format" | "colours" | "greeting" }
  /** The whole file, or all of its pictures, in KB. */
  | { kind: "large" | "total"; size: number }
  | { kind: "picture"; name: ImageName; problem: PictureProblem };

export type FileResult =
  { design: Design; problem?: never } | { design?: never; problem: FileProblem };

/** How many keys all objects in here have. */
function countKeys(value: unknown): number {
  if (typeof value !== "object" || value === null) {
    return 0;
  }
  const keys = Array.isArray(value) ? 0 : Object.keys(value).length;
  return Object.values(value).reduce<number>((sum, inner) => sum + countKeys(inner), keys);
}

/** The value of a text, or nothing if that is not JSON or has a key twice. */
function parseJson(text: string): unknown {
  try {
    const value: unknown = JSON.parse(text);
    // The last of two equal keys would win, which is not what somebody reading the file expects.
    const keys = text.match(/"[^"\\]*(?:\\.[^"\\]*)*"\s*:/g)?.length ?? 0;
    return keys === countKeys(value) ? value : undefined;
  } catch {
    return undefined;
  }
}

/** Read an exported theme. It can come from anywhere, so everything in it is checked. */
export function readThemeFile(
  text: string,
  read: (name: ImageName, bytes: Uint8Array) => PictureResult = readPicture,
): FileResult {
  const result =
    text.length <= THEME_SIZE * 1024
      ? v.safeParse(Theme, parseJson(text))
      : { success: false as const };
  if (!result.success) {
    return { problem: { kind: "format" } };
  }
  const theme = result.output;
  if (theme.palette && !isReadable(theme.palette)) {
    return { problem: { kind: "colours" } };
  }
  const heading = theme.welcome?.heading;
  if (heading !== undefined && greetingProblem(heading) !== null) {
    return { problem: { kind: "greeting" } };
  }
  const images: Design["images"] = {};
  for (const name of IMAGES) {
    const image = theme[name];
    if (image) {
      const bytes = decodeBase64(image.data);
      if (!bytes) {
        return { problem: { kind: "picture", name, problem: { kind: "damaged" } } };
      }
      const { picture, problem } = read(name, bytes);
      if (!picture) {
        return { problem: { kind: "picture", name, problem } };
      }
      if (picture.type !== image.media_type) {
        return { problem: { kind: "format" } };
      }
      images[name] = asDesignImage(picture);
    }
  }
  const design = designWith(theme, images);
  const used = usedBy(design);
  return fitsTogether(used) ? { design } : { problem: { kind: "total", size: sizeOf(used) } };
}

/** The content of an exported file, which the command line tool also reads. */
export const exportTheme = (theme: Theme): string => `${JSON.stringify(theme, null, 2)}\n`;
