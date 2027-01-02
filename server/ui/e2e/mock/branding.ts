import type { Request, Route } from "@playwright/test";
import { createHash } from "node:crypto";
import * as v from "valibot";
import { disc, landscape, png } from "../png.ts";

type Handler = (route: Route) => Promise<void>;
type Json = (body: unknown, status?: number) => Handler;

export const IMAGE_NAMES = [
  "logo",
  "sidebar_mark",
  "icon",
  "sign_in",
  "sign_in_compact",
  "help",
  "signed_out",
] as const;
export type ImageName = (typeof IMAGE_NAMES)[number];

const Image = v.strictObject({ media_type: v.string(), data: v.pipe(v.string(), v.base64()) });
type MockImage = v.InferOutput<typeof Image>;

const Colour = v.pipe(v.string(), v.regex(/^#[0-9A-F]{6}$/));
/** What kanidmd accepts, which has no place for null. */
const Theme = v.strictObject({
  format: v.literal(1),
  palette: v.optional(v.strictObject({ panel: Colour, lettering: Colour, accent: Colour })),
  layout: v.optional(v.picklist(["centred", "split"])),
  surface: v.optional(v.picklist(["plain", "paper"])),
  welcome: v.optional(v.strictObject({ heading: v.optional(v.string()) })),
  ...v.entriesFromList(IMAGE_NAMES, v.optional(Image)),
});
export type Theme = v.InferOutput<typeof Theme>;

export const TEAL = { panel: "#052C36", lettering: "#FFF7E3", accent: "#F6CE80" };

export const asImage = (bytes: Buffer, media_type = "image/png"): MockImage => ({
  media_type,
  data: bytes.toString("base64"),
});

const GOLD = [0xf6, 0xce, 0x80, 255] as const;
const IVORY = [0xff, 0xf7, 0xe3, 255] as const;
const GREEN = [0x5e, 0x8c, 0x6a, 255] as const;

/** Synthetic pictures, each of another size and colour. */
export const PICTURES = {
  logo: png(224, 224, disc(IVORY)),
  sidebar_mark: png(64, 64, disc(GOLD)),
  icon: png(180, 180, () => GOLD),
  sign_in: png(600, 600, landscape(GOLD, GREEN)),
  sign_in_compact: png(400, 400, landscape(GOLD, GREEN)),
  help: png(300, 300, disc([0x84, 0x48, 0x6f, 255], 0.4)),
  signed_out: png(300, 300, landscape([0xff, 0xb3, 0x8a, 255], GREEN)),
};

export const ALL_PICTURES = {
  logo: asImage(PICTURES.logo),
  sidebar_mark: asImage(PICTURES.sidebar_mark),
  icon: asImage(PICTURES.icon),
  sign_in: asImage(PICTURES.sign_in),
  sign_in_compact: asImage(PICTURES.sign_in_compact),
  help: asImage(PICTURES.help),
  signed_out: asImage(PICTURES.signed_out),
};

const digest = (data: string | Buffer) => createHash("sha256").update(data).digest("hex");

export const digestOf = (name: ImageName) => digest(PICTURES[name]);

const PUT = v.strictObject({ base_revision: v.string(), theme: v.nullable(Theme) });

/** The branding of the site as kanidmd answers it. */
export class MockBranding {
  theme: Theme | null = null;
  /** Whether the server can't read what it has stored. */
  isUnavailable = false;
  /** What the user can do once editing is unlocked. */
  access = { view: false, change: true, remove: true };
  /** The names of the pictures that another server has, but this one does not. */
  readonly missing = new Set<ImageName>();
  /** The path of every request for a picture, in order. */
  readonly pictures: string[] = [];
  /** The body of every request to change the branding, in order. */
  readonly changes: unknown[] = [];
  /** These answer the next requests to change the branding, before the behaviour below. */
  readonly answers: Handler[] = [];
  readonly #json: Json;

  constructor(json: Json) {
    this.#json = json;
  }

  get revision(): string {
    if (this.isUnavailable) {
      return "f".repeat(64);
    }
    return this.theme ? digest(JSON.stringify(this.theme)) : "unset";
  }

  /** What everybody can see, as a part of the answer about the site. */
  get site(): object {
    if (!this.theme || this.isUnavailable) {
      return {};
    }
    const images = IMAGE_NAMES.flatMap((name) => {
      const image = this.theme?.[name];
      return image ? [[name, digest(Buffer.from(image.data, "base64"))]] : [];
    });
    return {
      branding: { ...this.theme, ...Object.fromEntries(images), revision: this.revision },
    };
  }

  /** Answers a request that is about the branding. Null if this one is not. */
  handle(request: Request, isUnlocked: boolean): Handler | null {
    const { pathname } = new URL(request.url());
    const [, wanted] = /^\/v1\/site\/branding\/([0-9a-f]{64})$/.exec(pathname) ?? [];
    if (wanted) {
      this.pictures.push(pathname);
      const name = IMAGE_NAMES.find((other) => {
        const image = this.theme?.[other];
        return image && digest(Buffer.from(image.data, "base64")) === wanted;
      });
      const image = name && !this.missing.has(name) ? this.theme?.[name] : undefined;
      return image
        ? (route) =>
            route.fulfill({
              contentType: image.media_type,
              body: Buffer.from(image.data, "base64"),
            })
        : this.#json(null, 404);
    }
    if (pathname !== "/v1/domain/_branding") {
      return null;
    }
    if (request.method() === "GET") {
      return this.access.view ? this.#current() : this.#json("accessdenied", 403);
    }
    const body: unknown = request.postDataJSON();
    this.changes.push(body);
    return this.answers.shift() ?? this.save(body, isUnlocked);
  }

  /** The usual answer to a request to change the branding. */
  save(body: unknown, isUnlocked = true): Handler {
    const { base_revision, theme } = v.parse(PUT, body);
    if (!isUnlocked || !(theme ? this.access.change : this.access.remove)) {
      return this.#json("accessdenied", 403);
    }
    if (base_revision !== this.revision) {
      return this.#json("invalidstate", 409);
    }
    this.theme = theme;
    this.isUnavailable = false;
    return this.#current();
  }

  #current(): Handler {
    const { theme, revision, isUnavailable } = this;
    if (isUnavailable) {
      return this.#json({ state: "unavailable", revision, theme: null });
    }
    return this.#json({ state: theme ? "ready" : "unset", revision, theme });
  }
}
