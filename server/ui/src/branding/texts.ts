import { useTranslation } from "react-i18next";
import { IMAGES, type ImageName, type InvalidBranding } from "@/api/branding";
import { GREETING_LENGTH } from "./greeting";
import type { Write } from "./model";
import { isolate } from "./names";
import { RULES, TOTAL_SIZE, sizeOf, type PictureProblem } from "./picture";
import {
  THEME_SIZE,
  changesOf,
  isImage,
  type Changes,
  type Design,
  type DesignImage,
  type FileProblem,
  type Part,
} from "./theme";

/** What to say about each picture of a theme. */
export function useImageTexts() {
  const { t } = useTranslation();
  const options = { returnObjects: true } as const;
  return {
    logo: t("branding.slots.logo", options),
    sidebar_mark: t("branding.slots.sidebar_mark", options),
    icon: t("branding.slots.icon", options),
    sign_in: t("branding.slots.sign_in", options),
    sign_in_compact: t("branding.slots.sign_in_compact", options),
    help: t("branding.slots.help", options),
    signed_out: t("branding.slots.signed_out", options),
  } satisfies Record<ImageName, unknown>;
}

/** More pictures than this are only counted. */
const MOST_NAMES = 3;

/** Names parts of a theme for a list. The first letter is small. */
export function usePartsText(): (parts: Part[]) => string {
  const { t } = useTranslation();
  const images = useImageTexts();
  const names = {
    palette: t("branding.parts.palette"),
    layout: t("branding.parts.layout"),
    surface: t("branding.parts.surface"),
    welcome: t("branding.parts.welcome"),
    greeting: t("branding.parts.greeting"),
  };
  return (parts) => {
    const count = parts.filter(isImage).length;
    let isCounted = false;
    return parts
      .flatMap((part) => {
        if (!isImage(part)) {
          return [names[part]];
        }
        if (count <= MOST_NAMES) {
          return [images[part].part];
        }
        const first = !isCounted;
        isCounted = true;
        return first ? [t("branding.parts.images", { count })] : [];
      })
      .join(", ");
  };
}

/** Names what is not published yet. */
export function usePendingText(): (changes: Changes) => string {
  const { t } = useTranslation();
  const partsText = usePartsText();
  return ({ changed, stored }) => {
    if (stored.length === 0) {
      return changed.length > 0 ? partsText(changed) : t("branding.changes.invisible");
    }
    const notShown = t("branding.changes.stored", { parts: partsText(stored) });
    return changed.length > 0 ? `${partsText(changed)}. ${notShown}` : notShown;
  };
}

/** What a design has, whether that is usual or not. */
export function useSummary(): (design: Design) => string {
  const partsText = usePartsText();
  return ({ palette, images, isWelcoming }) =>
    partsText([
      ...(palette ? (["palette"] as const) : []),
      ...IMAGES.filter((name) => images[name]),
      "layout",
      ...(isWelcoming ? (["welcome"] as const) : []),
    ]);
}

/** The size of a picture, and of its file. */
export function useAboutImage(): (image: DesignImage) => string {
  const { t } = useTranslation();
  return ({ dimensions, size }) =>
    dimensions
      ? t("branding.images.about", { ...dimensions, size: sizeOf(size) })
      : t("branding.images.aboutSize", { size: sizeOf(size) });
}

/** The formats whose names begin with a vowel, as they are spoken. */
const VOWELS = ["AVIF", "ICO", "SVG"];

/** Why a file can't be the picture of this name. */
export function usePictureProblem(): (name: ImageName, problem: PictureProblem) => string {
  const { t } = useTranslation();
  const images = useImageTexts();
  return (name, problem) => {
    const { types, size: most } = RULES[name];
    switch (problem.kind) {
      case "size":
        return t("branding.file.size", { size: problem.size, image: images[name].any, most });
      case "dimensions":
        return t("branding.file.dimensions", { width: problem.width, height: problem.height });
      case "type": {
        const { type } = problem;
        if (type === null) {
          return t("branding.file.typeUnknown");
        }
        const isAn = VOWELS.includes(type);
        if (types.includes("image/webp")) {
          return isAn
            ? t("branding.file.typeOrWebpAn", { type })
            : t("branding.file.typeOrWebp", { type });
        }
        return isAn ? t("branding.file.typeAn", { type }) : t("branding.file.type", { type });
      }
      case "animated":
        return t("branding.file.animated");
      case "webp":
        return t("branding.file.webp");
      case "damaged":
        return t("branding.file.damaged");
    }
  };
}

/** Why an exported file can't be imported. */
export function useFileProblem(): (problem: FileProblem) => string {
  const { t } = useTranslation();
  const images = useImageTexts();
  return (found) => {
    switch (found.kind) {
      case "format":
        return t("branding.import.format");
      case "colours":
        return t("branding.import.colours");
      case "greeting":
        return t("branding.import.greeting");
      case "large":
        return t("branding.import.large", { size: found.size, most: THEME_SIZE });
      case "total":
        return t("branding.import.total", { size: found.size, most: TOTAL_SIZE });
      case "picture": {
        const { name, problem } = found;
        const { part, any, rule } = images[name];
        if (problem.kind === "size") {
          const most = RULES[name].size;
          return t("branding.import.size", { part, size: problem.size, image: any, most });
        }
        if (problem.kind === "dimensions") {
          const { width, height } = problem;
          return t("branding.import.dimensions", { part, width, height, rule });
        }
        return t("branding.import.picture", { part, rule });
      }
    }
  };
}

/** Why the server did not accept a part of a theme, to show beside that part. */
export function useRejectedText(): (invalid: InvalidBranding) => string {
  const { t } = useTranslation();
  const images = useImageTexts();
  return ({ field, reason }) => {
    if (isImage(field)) {
      const { rule } = images[field];
      switch (reason) {
        case "size":
          return t("branding.rejected.imageSize", { rule });
        case "dimensions":
          return t("branding.rejected.imageDimensions", { rule });
        default:
          return t("branding.rejected.image", { rule });
      }
    }
    if (reason === "contrast") {
      return t("branding.rejected.contrast");
    }
    switch (field) {
      case "palette":
      case "palette.panel":
      case "palette.lettering":
      case "palette.accent":
        return t("branding.rejected.colour");
      case "welcome.heading":
        return t("branding.rejected.greeting", { most: GREETING_LENGTH });
      case "theme":
        return t("branding.rejected.total", { most: TOTAL_SIZE });
      default:
        return t("branding.rejected.option");
    }
  };
}

/** What a design changes, in words. Everybody can see these parts, and read the greeting. */
export function useChangeTexts(): (
  from: Design,
  design: Design,
) => { part: Part; text: string; image?: ImageName }[] {
  const { t } = useTranslation();
  const images = useImageTexts();
  return (from, design) => {
    const { changed: parts, stored } = changesOf(from, design);
    const textOf = (part: Part): string => {
      if (isImage(part)) {
        const { name } = images[part];
        if (!design.images[part]) {
          return t("branding.summary.imageRemoved", { image: name });
        }
        return from.images[part]
          ? t("branding.summary.imageChanged", { image: name })
          : t("branding.summary.imageAdded", { image: name });
      }
      switch (part) {
        case "palette":
          return design.palette
            ? t("branding.summary.colours", { ...design.palette })
            : t("branding.summary.noColours");
        case "layout":
          return design.layout === "split"
            ? t("branding.summary.split")
            : t("branding.summary.centred");
        case "surface":
          return design.surface === "paper"
            ? t("branding.summary.paper")
            : t("branding.summary.plain");
        case "welcome":
          return design.isWelcoming
            ? t("branding.summary.welcome")
            : t("branding.summary.noWelcome");
        case "greeting": {
          const greeting = design.greeting.trim();
          return greeting
            ? t("branding.summary.greeting", { greeting: isolate(greeting) })
            : t("branding.summary.usualGreeting");
        }
      }
    };
    // The card always greets people, also if only the card itself is new.
    const isGreeting = parts.includes("welcome") || parts.includes("greeting");
    const shown: Part[] = [
      ...parts.filter((part) => part !== "greeting"),
      ...(design.isWelcoming && isGreeting ? (["greeting"] as const) : []),
    ];
    const describe = (part: Part, text: string) => ({
      part,
      text,
      ...(isImage(part) && { image: part }),
    });
    return [
      ...shown.map((part) => describe(part, textOf(part))),
      ...stored.map((part) => {
        const text = textOf(part);
        // The pictures decide whether there is anything behind them.
        return describe(
          part,
          part === "surface"
            ? t("branding.summary.storedSurface", { text })
            : t("branding.summary.stored", { text }),
        );
      }),
    ];
  };
}

/** Says that the user can't do any of this now. They perhaps can later, without doing anything. */
export function useCannotText() {
  const { t } = useTranslation();
  return (kinds: Write["kind"][]): string => {
    if (kinds.length > 1) {
      return t("branding.cannot.both");
    }
    return kinds.includes("publish") ? t("branding.cannot.publish") : t("branding.cannot.reset");
  };
}
