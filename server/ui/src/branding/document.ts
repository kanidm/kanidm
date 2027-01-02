import type { Palette } from "./colours";
import type { Look } from "./look";

declare module "react" {
  interface CSSProperties {
    "--brand-panel"?: string;
    "--brand-lettering"?: string;
    "--brand-accent"?: string;
  }
}

/** The only properties that a theme sets. The rules for `.branded` decide what they colour. */
export const paletteProperties = ({ panel, lettering, accent }: Palette) => ({
  "--brand-panel": panel,
  "--brand-lettering": lettering,
  "--brand-accent": accent,
});

/** The links to the icons of Kanidm, which the page begins with. */
let packaged: { link: HTMLLinkElement; href: string; type: string }[] | null = null;
/** The icon that the browser should use. Null for the one of Kanidm, also after a failure. */
let wanted: string | null = null;

function iconLinks() {
  packaged ??= [
    ...document.querySelectorAll<HTMLLinkElement>('link[rel="icon"], link[rel="apple-touch-icon"]'),
  ].map((link) => ({ link, href: link.href, type: link.type }));
  return packaged;
}

function showIcon(source: string | null): void {
  for (const { link, href, type } of iconLinks()) {
    link.type = source ? "image/png" : type;
    link.href = source ?? href;
  }
}

/**
 * Apply the part of a look that is outside of the pages. Setting single properties is allowed by the
 * content security policy, which blocks style elements and attributes.
 *
 * `onIcon` is called once it is known whether there is an icon at this address. One that was missing
 * is tried again the next time.
 */
export function applyToDocument(
  { palette, images }: Look,
  onIcon: (source: string, state: "loaded" | "failed") => void,
): void {
  const { style } = document.documentElement;
  for (const name of ["--brand-panel", "--brand-lettering", "--brand-accent"]) {
    style.removeProperty(name);
  }
  if (palette) {
    for (const [name, value] of Object.entries(paletteProperties(palette))) {
      style.setProperty(name, value);
    }
  }

  const source = images.icon ?? null;
  if (source !== wanted) {
    wanted = source;
    if (source === null) {
      showIcon(null);
    } else {
      // The browser does not say if it can't load the icon of a page.
      const image = new Image();
      image.addEventListener("load", () => {
        if (wanted === source) {
          showIcon(source);
          onIcon(source, "loaded");
        }
      });
      image.addEventListener("error", () => {
        if (wanted === source) {
          wanted = null;
          showIcon(null);
          onIcon(source, "failed");
        }
      });
      image.src = source;
    }
  }
}
