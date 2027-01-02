import { IMAGES, brandingImage, type ImageName, type SiteBranding } from "@/api/branding";
import { SITE_IMAGE, type Site } from "@/api/site";
import type { Palette } from "./colours";
import { cleanName } from "./names";

/** How the pages look, whether that is published or only a preview. */
export interface Look {
  /** Null for the colours of Kanidm. */
  palette: Palette | null;
  layout: "centred" | "split";
  surface: "plain" | "paper";
  /** What greets people on the applications page. Without a heading, that is their name. */
  welcome: { heading: string | null } | null;
  /** The addresses of the pictures. */
  images: Partial<Record<ImageName, string>>;
}

/** The name and look of the site. */
export interface Presentation {
  /** Null if only Kanidm's own is known. */
  name: string | null;
  /** The image of the site, which has its own setting. */
  siteImage: string | null;
  look: Look;
}

/** How Kanidm looks without any branding. */
export const STOCK_LOOK: Look = {
  palette: null,
  layout: "centred",
  surface: "plain",
  welcome: null,
  images: {},
};

function lookOf(branding: SiteBranding): Look {
  const images = IMAGES.flatMap((name) => {
    const digest = branding[name];
    return digest ? [[name, brandingImage(digest)] as const] : [];
  });
  return {
    palette: branding.palette ?? null,
    layout: branding.layout,
    surface: branding.surface,
    welcome: branding.welcome ? { heading: branding.welcome.heading ?? null } : null,
    images: Object.fromEntries(images),
  };
}

/** What to show for an answer of the server. Without one, everything is Kanidm's own. */
export function presentationOf(site: Site | null): Presentation {
  return {
    name: (site && cleanName(site.display_name).trim()) || null,
    siteImage: site?.has_image ? SITE_IMAGE : null,
    look: site?.branding ? lookOf(site.branding) : STOCK_LOOK,
  };
}

export interface Logo {
  source: string;
  /** Its own pictures are made for the panel. The others need a light plate there. */
  kind: "branding" | "site" | "packaged";
}

/** The logos that can be shown here, in the order of preference. */
export function logosOf(
  { look: { images }, siteImage }: Presentation,
  size: "large" | "small",
  packaged: string,
): Logo[] {
  const logos = [
    { source: size === "small" ? images.sidebar_mark : undefined, kind: "branding" },
    { source: images.logo, kind: "branding" },
    { source: siteImage, kind: "site" },
    { source: packaged, kind: "packaged" },
  ] as const;
  return logos.flatMap(({ source, kind }) => (source ? [{ source, kind }] : []));
}
