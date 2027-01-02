import * as v from "valibot";
import { isReadable } from "@/branding/colours";
import { greetingProblem } from "@/branding/greeting";
import { ApiError, request } from "./request";

/**
 * The branding of the site. This is the only module that knows how the server sends and takes it. See
 * "HTTP API and access" in the UI branding design.
 */

/** Every picture that a theme can have. */
export const IMAGES = [
  "logo",
  "sidebar_mark",
  "icon",
  "sign_in",
  "sign_in_compact",
  "help",
  "signed_out",
] as const;
export type ImageName = (typeof IMAGES)[number];

/**
 * An object with only these keys. The server treats another key as a mistake, and so does this. An
 * array is an object without any keys to JavaScript, but not in JSON.
 */
const json = <const Entries extends v.ObjectEntries>(entries: Entries) =>
  v.pipe(
    v.any(),
    v.check((value) => !Array.isArray(value)),
    v.strictObject(entries),
  );

/** A SHA-256 digest. */
const Digest = v.pipe(v.string(), v.regex(/^[0-9a-f]{64}$/));

const Colour = v.pipe(v.string(), v.regex(/^#[0-9A-F]{6}$/));
const Palette = v.pipe(
  json({ panel: Colour, lettering: Colour, accent: Colour }),
  v.check(isReadable),
);

const Choices = {
  format: v.literal(1),
  palette: v.optional(Palette),
  layout: v.optional(v.picklist(["centred", "split"]), "centred"),
  surface: v.optional(v.picklist(["plain", "paper"]), "plain"),
};

const SiteBranding = json({
  ...Choices,
  revision: Digest,
  welcome: v.optional(
    json({
      // The page can greet people without it.
      heading: v.fallback(
        v.optional(
          v.pipe(
            v.string(),
            v.check((text) => greetingProblem(text) === null),
          ),
        ),
        undefined,
      ),
    }),
  ),
  ...v.entriesFromList(IMAGES, v.optional(Digest)),
});
export type SiteBranding = v.InferOutput<typeof SiteBranding>;

/**
 * What everybody can see of the branding. Null without any, and for any that this client does not
 * understand. The rest of the answer still counts.
 */
export const OptionalSiteBranding = v.optional(v.fallback(v.nullable(SiteBranding), null), null);

/** Where the server has the picture with this digest. */
export const brandingImage = (digest: string) => `/v1/site/branding/${digest}`;

export const MEDIA_TYPES = ["image/png", "image/webp"] as const;
export type MediaType = (typeof MEDIA_TYPES)[number];

const ThemeImage = json({
  media_type: v.picklist(MEDIA_TYPES),
  data: v.pipe(v.string(), v.base64()),
});
export type ThemeImage = v.InferOutput<typeof ThemeImage>;

/** Files can have small letters. The server always sends capitals. */
const AnyColour = v.pipe(v.string(), v.regex(/^#[0-9A-F]{6}$/i), v.toUpperCase());

/**
 * Everything that can be published, with the pictures themselves. This is also what an exported file
 * has, here and with the command line tool. A missing option is left out and never null.
 */
export const Theme = v.pipe(
  json({
    format: v.literal(1),
    palette: v.optional(json({ panel: AnyColour, lettering: AnyColour, accent: AnyColour })),
    layout: v.optional(v.picklist(["centred", "split"])),
    surface: v.optional(v.picklist(["plain", "paper"])),
    welcome: v.optional(json({ heading: v.optional(v.string()) })),
    ...v.entriesFromList(IMAGES, v.optional(ThemeImage)),
  }),
  // The server takes no theme that only has its format.
  v.check((theme) => Object.keys(theme).length > 1),
);
export type Theme = v.InferOutput<typeof Theme>;

const Branding = v.variant("state", [
  v.object({ state: v.literal("unset"), revision: v.literal("unset"), theme: v.null() }),
  v.object({ state: v.literal("ready"), revision: Digest, theme: Theme }),
  /** The server has something that it can't show. */
  v.object({ state: v.literal("unavailable"), revision: Digest, theme: v.null() }),
]);
export type Branding = v.InferOutput<typeof Branding>;

const ADMIN = "/v1/domain/_branding";
/** All pictures together can take a while on a slow connection. */
const TIMEOUT_MS = 60_000;

/** The attribute that says what the user can do with the branding. */
export const BRANDING_ATTRIBUTE = "domain_ui_branding";

/** What is published on the server that answers, for somebody who can see the settings. */
export function getBranding(signal?: AbortSignal): Promise<Branding> {
  return request("GET", ADMIN, Branding, { timeout: TIMEOUT_MS, ...(signal && { signal }) });
}

/**
 * Publish a theme in place of the one with this revision, or remove that. The server refuses it if
 * there is another one by now.
 */
export function putBranding(base_revision: string, theme: Theme | null): Promise<Branding> {
  return request("PUT", ADMIN, Branding, {
    body: { base_revision, theme },
    timeout: TIMEOUT_MS,
  });
}

/** Whether somebody else has changed the branding. Only the status says so. */
export const isOutdated = (error: unknown): boolean =>
  error instanceof ApiError && error.status === 409;

const Invalid = v.object({
  field: v.picklist([
    "theme",
    "format",
    "palette",
    "palette.panel",
    "palette.lettering",
    "palette.accent",
    "layout",
    "surface",
    "welcome",
    "welcome.heading",
    ...IMAGES,
  ]),
  reason: v.fallback(
    v.picklist(["invalid", "unsupported", "contrast", "dimensions", "size"]),
    "invalid",
  ),
});
export type InvalidBranding = v.InferOutput<typeof Invalid>;

/** The part of a theme that the server did not accept. Null if it did not say. */
export function invalidPartOf(error: unknown): InvalidBranding | null {
  if (!(error instanceof ApiError) || error.code !== "invalidbranding") {
    return null;
  }
  const result = v.safeParse(Invalid, error.details);
  return result.success ? result.output : null;
}
