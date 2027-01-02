import type { Locator, Page, Route } from "@playwright/test";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { png } from "../png.ts";
import {
  ALICE,
  CODE,
  type MockApi,
  OPERATION_ID,
  PASSWORD,
  SITE,
  expect,
  json,
  returnToPage,
  test as base,
  unlockedSession,
  unreachable,
} from "./api.ts";
import { NARROW, checkAccessibility } from "./accessibility.ts";
import { ALL_PICTURES, PICTURES, TEAL, asImage, digestOf, type Theme } from "./branding.ts";
import { DOMAIN } from "./directory.ts";

const BRANDING = "domain_ui_branding";
const EMAIL = "domain_allow_email_login";

/** What a page must not say while it says something else, as it can't know that. */
const CLAIMS: { during: RegExp; never: RegExp }[] = [
  {
    during: /^/,
    never:
      /nobody (else )?sees|unpublished|(see|published|version) on this server|within a minute|everybody (will )?sees? (it|this|kanidm)|what people s(ee|aw)|\b(newer|older|settled)\b|nothing was (changed|published|reset)/i,
  },
  {
    during: /didn't confirm your last request/,
    never: /changed nothing|didn't accept your|the server published/i,
  },
  {
    during: /Your last request changed nothing/,
    never: /didn't accept your|the server published/i,
  },
  { during: /since you opened this dialog\. Close it/, never: /once the server accepts/i },
];

/** The user can change the settings, and has unlocked editing. Nothing is published. */
const test = base.extend<{ admin: void; claims: void }>({
  /** Checks everything that a test makes the page show, and not only what the test looks for. */
  claims: [
    async ({ page }, use) => {
      const shown = new Set<string>();
      await page.exposeFunction("onShown", (text: string) => void shown.add(text));
      await page.addInitScript(() => {
        let last = "";
        new MutationObserver(() => {
          const text = document.body?.textContent ?? "";
          const report: unknown = Reflect.get(window, "onShown");
          if (text !== last && typeof report === "function") {
            last = text;
            report(text);
          }
        }).observe(document, { childList: true, characterData: true, subtree: true });
      });
      await use();
      expect(shown.size).toBeGreaterThan(0);
      for (const text of shown) {
        for (const { during, never } of CLAIMS) {
          expect(during.test(text) ? (never.exec(text)?.[0] ?? null) : null, text).toBeNull();
        }
      }
    },
    { auto: true },
  ],
  admin: [
    async ({ api }, use) => {
      const { directory, branding } = api;
      directory.entries.push(structuredClone(DOMAIN));
      directory.canViewSettings = true;
      directory.readable = [...directory.readable, EMAIL, BRANDING];
      directory.changeable = [...directory.changeable, EMAIL, BRANDING];
      branding.access.view = true;
      api.unlock();
      await use();
    },
    { auto: true },
  ],
});

const PATH = "/ui/settings/branding";
const STOCK = "rgb(42, 52, 85)";
const PANEL = "rgb(5, 44, 54)";
const { signed_out: _signedOut, ...SIX_PICTURES } = ALL_PICTURES;
const THEME: Theme = {
  format: 1,
  palette: TEAL,
  layout: "split",
  surface: "plain",
  ...SIX_PICTURES,
};
const LOGO = png(200, 200, () => [200, 40, 40, 255]);
const OTHER: Theme = { format: 1, layout: "centred", surface: "paper" };
const LOST =
  "The server didn't confirm your last requestIt may have taken effect, or may still. Load what the server has now before you publish or reset anything.Load";
const CONFLICT =
  "Your last request changed nothingThe server's branding was different from what this page had loaded. Load what the server has now before you publish or reset anything.Load";
const EARLIER =
  "The server didn't confirm an earlier request. It may have taken effect, or may still.";
/** The alert then has that as well. */
const CONFLICT_AFTER = CONFLICT.replace(/Load$/, `${EARLIER}Load`);
const STALE =
  "The branding on this page has changed, or your draft has changed, since you opened this dialog. Close it, then begin again.";
const MATCHES =
  "Nothing to publish right nowYour draft matches the branding that this page loaded last.";
const REPORT = `If it keeps happening, give your administrator this operation ID:${OPERATION_ID}`;
const PUBLISHED = "The server published your draft";
const EXPORT_FIRST = "To be able to bring them back, export the branding first.";
const REFUSED = "You don't have permission to change the branding. This request changed nothing.";
const NOT_ACCEPTED = "The server didn't accept your last request.";
const NO_ACCESS = "Couldn't find out whether you can still change the branding.";
const NO_BRANDING =
  "Couldn't load the branding again, so the server can have something else by now.";
const ADDRESS = "**/v1/domain/_branding";
const SESSION = "**/v1/session";
const ACCESS = /\/scim\/v1\/Entry\/.*extAccessCheck/;
const ADMINISTRATION = "**/v1/self/_administration";
const CANNOT = "This account can't publish or reset the branding here right now.";
const CANNOT_PUBLISH = "This account can't publish branding here right now.";
const CANNOT_RESET = "This account can't reset the branding here right now.";
const CHECKING = "Checking whether you can change the branding.";
const CHECKING_FIRST = "Checking your access and the branding first.";
const KEPT_SHOWN = "Your draft stays on this page. You can export it to keep a copy.";
const KEPT_UNSEEN =
  "Your draft is still on this page. It shows again once you can view the branding.";

const button = (page: Page | Locator, name: string) =>
  page.getByRole("button", { name, exact: true });
const heading = (page: Page) => page.getByRole("heading", { level: 1 });
const main = (page: Page) => page.getByRole("main");
const alert = (page: Page) => page.getByRole("alert");
const dialog = (page: Page, name?: string) => page.getByRole("dialog", name ? { name } : {});
/** The title, which has the focus in a dialog that can be longer than the screen. */
const titleOf = (page: Page) => dialog(page).getByRole("heading", { level: 2 });
const inDialog = (page: Page, name: string) => button(dialog(page), name);
const tab = (page: Page, name: string) => page.getByRole("tab", { name, exact: true });
const field = (page: Page, name: string) => page.getByRole("textbox", { name, exact: true });
const toast = (page: Page, text: string) =>
  page.getByRole("status").filter({ hasText: new RegExp(`^${text}$`) });
const fact = (page: Page, name: string) =>
  dialog(page)
    .getByRole("term")
    .filter({ hasText: new RegExp(`^${name}$`) })
    .locator("xpath=following-sibling::dd");
/** The changes that are not published yet. */
const pending = (page: Page) =>
  page.getByRole("status").filter({ hasText: /^Draft differs from the last load/ });
/** The draft while the page has loaded just that. */
const matching = (page: Page) =>
  page.getByRole("status").filter({ hasText: /^Nothing to publish/ });
const loseAccess = ({ directory, branding }: MockApi) => {
  directory.readable = directory.readable.filter((name) => name !== BRANDING);
  branding.access = { view: false, change: false, remove: false };
};
const loadButton = (page: Page) => button(main(page), "Load");
const earlier = (page: Page | Locator) => page.getByText(EARLIER);
/** Nothing can be published or reset before the user has loaded the branding. */
const expectBlocked = async (page: Page, names = ["Publish", "Reset branding"]) => {
  for (const name of names) {
    await expect(button(page, name)).toBeDisabled();
    await button(page, name).click({ force: true });
    await expect(dialog(page)).toHaveCount(0);
  }
};
const loadAgain = async (page: Page) => {
  await loadButton(page).click();
  await expect(toast(page, "Loaded")).toBeVisible();
  await expect(loadButton(page)).toHaveCount(0);
  await expect(heading(page)).toBeFocused();
};

/** The preview with this caption, which screen readers do not have. */
const preview = (page: Page, name: string) =>
  page.getByRole("figure").filter({ has: page.getByText(name, { exact: true }) });
const previewInDialog = (page: Page, name: string) => dialog(page).locator(preview(page, name));
const sidebar = (page: Page) =>
  page.getByRole("navigation", { name: "Main menu" }).locator("xpath=..");

const open = async (page: Page) => {
  await page.goto(PATH);
  await expect(heading(page)).toHaveText("Branding");
  await expect(tab(page, "Colours")).toBeVisible();
};

const choose = (page: Page, name: string, buffer: Buffer, mimeType = "image/png") =>
  dialog(page).locator("input[type=file]").setInputFiles({ name, mimeType, buffer });

const asFile = (theme: unknown) => Buffer.from(JSON.stringify(theme));

/** All of the element can be seen in what scrolls it. Browsers can scroll to a part of a pixel. */
async function expectInside(element: Locator, scroller: Locator): Promise<void> {
  const [inner, outer] = await Promise.all([element, scroller].map((one) => one.boundingBox()));
  const window = element.page().viewportSize();
  if (!inner || !outer || !window) {
    throw new Error("It is not on the screen");
  }
  const top = Math.max(outer.y, 0);
  const left = Math.max(outer.x, 0);
  const bottom = Math.min(outer.y + outer.height, window.height);
  const right = Math.min(outer.x + outer.width, window.width);
  expect(inner.y).toBeGreaterThanOrEqual(top - 1);
  expect(inner.x).toBeGreaterThanOrEqual(left - 1);
  expect(inner.y + inner.height).toBeLessThanOrEqual(bottom + 1);
  expect(inner.x + inner.width).toBeLessThanOrEqual(right + 1);
}

/** An answer that waits until the test wants it. */
const held = () => {
  let finish = () => {};
  const isReady = new Promise<void>((resolve) => {
    finish = resolve;
  });
  return { isReady, finish: () => finish() };
};

/** Answers every request like this, but only once the test wants it. */
const hold = async (page: Page, address: string | RegExp, answer?: (route: Route) => unknown) => {
  const { isReady, finish } = held();
  await page.route(address, async (route) => {
    await isReady;
    await (answer ? answer(route) : route.fallback());
  });
  return finish;
};

/**
 * The user goes to another tab, or returns. In the background, the client pauses what it has to try
 * again.
 */
const setVisible = (page: Page, isVisible: boolean) =>
  page.evaluate(
    (visibilityState) => {
      Object.defineProperty(document, "visibilityState", {
        configurable: true,
        get: () => visibilityState,
      });
      window.dispatchEvent(new Event("visibilitychange"));
    },
    isVisible ? "visible" : "hidden",
  );

/** The page finds out with its next check, which is not about the branding. Needs `page.clock`. */
const lock = async (page: Page, api: MockApi) => {
  api.lock();
  await page.clock.runFor(61_000);
  await expect(dialog(page)).toContainText("Editing has locked again.");
};

/** Answers what the page asks for to unlock editing. */
const unlock = async (page: Page) => {
  const prompt = dialog(page, "Unlock editing");
  await prompt.getByLabel("Password").fill(PASSWORD);
  await prompt.getByLabel("Authenticator code").fill(CODE);
  await button(prompt, "Unlock").click();
  await expect(prompt).toHaveCount(0);
};

/** A picture that can't be compressed, to fill the space. */
function noise(width: number, height = width): Buffer {
  const bytes = createHash("shake256", { outputLength: width * height * 3 })
    .update(`${width} ${height}`)
    .digest();
  let at = 0;
  const next = () => bytes[at++] ?? 0;
  return png(width, height, () => [next(), next(), next(), 255]);
}

test("publish colours for the first time", async ({ page, api }) => {
  await page.goto("/ui/settings");
  await expect(main(page)).toContainText(
    "Nothing is published on the server that answered. It shows Kanidm's own look.",
  );
  await page.getByRole("link", { name: "Set up the branding" }).click();
  await expect(page).toHaveURL(PATH);
  await expect(heading(page)).toHaveText("Branding");
  await expect(heading(page)).toBeFocused();
  await expect(page).toHaveTitle("Branding – \u2068Example\u2069");
  await expect(main(page)).toContainText(
    "Anyone can see all of it without signing in, including the pictures and the greeting.",
  );
  await expect(main(page)).toContainText("What the server had when this page last loaded it.");
  await expect(button(page, "Export")).toHaveCount(0);
  await expect(button(page, "Reset branding")).toHaveCount(0);
  await expect(pending(page)).toHaveCount(0);

  await button(page, "Choose colours").click();
  await expect(page.getByLabel("Pick the background colour")).toBeFocused();
  await expect(field(page, "Background")).toHaveValue("#2A3455");
  await field(page, "Background").fill("#052c36");
  await field(page, "Text").fill(TEAL.lettering);
  await page.getByLabel("Pick the highlight colour").fill("#f6ce80");
  await expect(field(page, "Background")).toHaveValue(TEAL.panel);
  await expect(field(page, "Highlight")).toHaveValue(TEAL.accent);
  await expect(field(page, "Text")).toHaveAccessibleDescription(
    "Contrast 13.8 to 1. Easy enough to read. Names and icons in the menu.",
  );
  await expect(pending(page)).toHaveText("Draft differs from the last loadcolours");
  await expect(main(page)).toContainText("A preview of your draft.");
  await expect(sidebar(page)).toHaveCSS("background-color", STOCK);

  await button(page, "Publish").click();
  await expect(dialog(page, "Publish this branding?")).toContainText(
    "Once the server accepts it, anyone can see it without signing in.",
  );
  await expect(fact(page, "Address")).toHaveText(new URL(page.url()).origin);
  await expect(fact(page, "What changes")).toHaveText(
    "Colours: background #052C36, text #FFF7E3, highlight #F6CE80",
  );
  const pages = dialog(page).getByRole("group", { name: "What to preview" });
  await expect(pages.getByRole("button")).toHaveText([
    "Sign-in page",
    "Applications",
    "Recovery page",
    "Goodbye page",
  ]);
  await expect(fact(page, "Not set")).toHaveText(
    "Logo. People see Kanidm's logo instead.\nIcon. People see Kanidm's icon instead.\nSmall logo. People see the logo instead.\nHelp picture, Goodbye picture. People see only the logo.",
  );
  await expect(fact(page, "Other servers")).toHaveText(
    "They receive this through replication and may show different branding for a while.",
  );
  await expect(previewInDialog(page, "Phone")).toContainText("Sign in to Example");
  expect(api.branding.changes).toEqual([]);
  await inDialog(page, "Publish").click();
  await expect(toast(page, "Published")).toBeVisible();
  await expect(dialog(page)).toHaveCount(0);
  await expect(heading(page)).toBeFocused();
  // Null would be refused, so what is not set is left out.
  expect(api.branding.changes).toEqual([
    {
      base_revision: "unset",
      theme: { format: 1, palette: TEAL },
    },
  ]);
  await expect(sidebar(page)).toHaveCSS("background-color", PANEL);
  await expect(pending(page)).toHaveCount(0);
  await expect(main(page)).toContainText(PUBLISHED);
  const { revision } = api.branding;
  await expect(main(page)).toContainText(
    `Version on the server that answered ${revision.slice(0, 4)} ${revision.slice(4, 8)}`,
  );

  await page.getByRole("link", { name: "Settings" }).first().click();
  await expect(main(page)).toContainText("Published on the server that answered.");
  await expect(page.getByRole("link", { name: "Change the branding" })).toBeVisible();
});

test("colours that can't be read", async ({ page, api }) => {
  api.branding.theme = THEME;
  await open(page);
  const shown = preview(page, "Menu").locator(".branded").first();
  await expect(shown).toHaveCSS("background-color", PANEL);
  await field(page, "Text").fill("#4a5a66");
  await expect(alert(page)).toHaveText(
    "Too hard to read on this background: 2.0 to 1. It needs at least 4.5 to 1. Choose a lighter text colour, or a darker background.",
  );
  await expect(field(page, "Text")).toHaveAttribute("aria-invalid", "true");
  await expect(main(page)).toContainText("This still shows the last colours that work.");
  await expect(main(page)).toContainText("Correct the colours before you publish.");
  await expect(button(page, "Publish")).toBeDisabled();
  await expect(shown).toHaveCSS("color", "rgb(255, 247, 227)");

  await field(page, "Background").fill("#FFFFF");
  await expect(alert(page)).toHaveText(
    "Enter # and six characters, each 0 to 9 or A to F. For example #3F1F3C.",
  );
  await field(page, "Background").fill("#FFFFFF");
  await expect(alert(page)).toHaveText([
    /^Too hard to read on this background: 1\.\d to 1\. .* Choose a darker highlight colour, or a lighter background\.$/,
  ]);
  await field(page, "Highlight").fill("#1F3D33");
  await expect(alert(page)).toHaveCount(0);
  await expect(shown).toHaveCSS("background-color", "rgb(255, 255, 255)");
  await expect(button(page, "Publish")).toBeEnabled();

  // The same as what is published is nothing to publish, but stays until the user discards it.
  await field(page, "Background").fill(TEAL.panel);
  await field(page, "Text").fill(TEAL.lettering);
  await field(page, "Highlight").fill(TEAL.accent);
  await expect(matching(page)).toHaveText(MATCHES);
  await expect(button(page, "Publish")).toHaveCount(0);
  await checkAccessibility(page);
  await button(page, "Discard").click();
  await inDialog(page, "Discard").click();
  await expect(matching(page)).toHaveCount(0);

  await button(page, "Remove the colours").click();
  await expect(page.getByRole("heading", { name: "Colours" })).toBeFocused();
  await expect(main(page)).toContainText("Kanidm's own colours are used.");
  await expect(pending(page)).toContainText("colours");
});

test("the field stays in view above the changes", async ({ page, api }) => {
  api.branding.theme = THEME;
  await page.setViewportSize({ width: 390, height: 640 });
  await open(page);
  const input = field(page, "Highlight");
  await input.evaluate((node) => node.scrollIntoView({ block: "end" }));
  await input.focus();
  await page.keyboard.press("End");
  await page.keyboard.press("Backspace");
  await expect(alert(page)).toBeVisible();
  const top = async (element: Locator) => (await element.boundingBox())?.y ?? 0;
  const bar = pending(page).locator("xpath=..");
  const note = page.getByText("Correct the colours before you publish.");
  await expect(bar).toBeInViewport();
  const error = await alert(page).boundingBox();
  expect((error?.y ?? 0) + (error?.height ?? 0)).toBeLessThanOrEqual(await top(note));
  await expect(input).toBeInViewport({ ratio: 1 });
});

test("change the pictures", async ({ page, api }) => {
  api.branding.theme = THEME;
  await open(page);
  await tab(page, "Images").click();
  await expect(main(page)).toContainText("Site name: Example");
  await expect(main(page)).toContainText("kanidm system domain set-displayname");
  await expect(page.getByRole("meter", { name: "Space used by all images" })).toHaveAttribute(
    "aria-valuetext",
    /^All images together use \d+ of 768 KB\. \d+ KB left\.$/,
  );
  const row = (name: string) =>
    page.getByRole("listitem").filter({ has: page.getByText(name, { exact: true }) });
  await expect(row("Logo")).toContainText("224 by 224 pixels, 2 KB");
  await expect(row("Goodbye picture")).toContainText(
    "PNG or WebP, at most 1024 by 1024 pixels and 256 KB. Without one, people see only the logo.",
  );
  await expect(page.getByRole("img", { name: "The icon at 16 pixels" })).toHaveCSS("width", "16px");

  await button(page, "Add the goodbye picture").click();
  await expect(dialog(page, "Add the goodbye picture")).toContainText(
    "Below the logo, after somebody signs out. PNG or WebP, at most 1024 by 1024 pixels and 256 KB.",
  );
  await expect(inDialog(page, "Choose a file")).toBeFocused();
  await inDialog(page, "Use this file").click();
  await expect(alert(page)).toHaveText("Choose a file.");
  await expect(inDialog(page, "Choose a file")).toBeFocused();
  await expect(inDialog(page, "Choose a file")).toHaveAccessibleDescription("File Choose a file.");
  await choose(page, "goodbye.png", PICTURES.signed_out);
  await expect(dialog(page)).toContainText("goodbye.png300 by 300 pixels, 2 KB");
  await expect(alert(page)).toHaveCount(0);
  await expect(dialog(page).getByRole("img", { name: "The picture you chose" })).toBeVisible();
  await expect(dialog(page)).toContainText("KB with this file.");
  await inDialog(page, "Use this file").click();
  await expect(button(page, "Change the goodbye picture")).toBeFocused();
  await expect(row("Goodbye picture")).toContainText("300 by 300 pixels, 2 KB");

  await button(page, "Remove the small logo").click();
  await expect(button(page, "Add the small logo")).toBeFocused();
  await expect(pending(page)).toHaveText(
    "Draft differs from the last loadsmall logo, goodbye picture",
  );

  await button(page, "Publish").click();
  await expect(fact(page, "Not set")).toHaveText("Small logo. People see the logo instead.");
  await inDialog(page, "Publish").click();
  await expect(main(page)).toContainText(PUBLISHED);
  const { sidebar_mark: _mark, ...rest } = THEME;
  expect(api.branding.theme).toEqual({ ...rest, signed_out: ALL_PICTURES.signed_out });
});

test("a picture loses what an editor added to it", async ({ page, api }) => {
  await open(page);
  await tab(page, "Images").click();
  await button(page, "Add the icon").click();
  const text = Buffer.from([0, 0, 0, 1, ..."tEXtx".split("").map((c) => c.charCodeAt(0))]);
  const { crc32 } = await import("node:zlib");
  const sum = Buffer.alloc(4);
  sum.writeUInt32BE(crc32(text.subarray(4)));
  const icon = PICTURES.icon;
  await choose(
    page,
    "icon.png",
    Buffer.concat([icon.subarray(0, 33), text, sum, icon.subarray(33)]),
  );
  await inDialog(page, "Use this file").click();
  await button(page, "Publish").click();
  await inDialog(page, "Publish").click();
  await expect(main(page)).toContainText(PUBLISHED);
  expect(api.branding.theme?.icon).toEqual(ALL_PICTURES.icon);
  await expect(page.locator('link[rel="icon"]').first()).toHaveAttribute(
    "href",
    /\/v1\/site\/branding\/[0-9a-f]{64}$/,
  );
});

test("files that can't be a picture", async ({ page, api }) => {
  await open(page);
  await tab(page, "Images").click();
  await button(page, "Add the logo").click();
  const files: [string, Buffer, string][] = [
    [
      "logo.jpg",
      Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0, 0, 0, 0]),
      "This is a JPEG file. Save it as PNG in an image editor, then choose the new file.",
    ],
    [
      "logo.svg",
      Buffer.from('<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>'),
      "This is an SVG file. Save it as PNG in an image editor, then choose the new file.",
    ],
    [
      "notes.png",
      Buffer.from("Notes"),
      "This isn't a picture that can be used. Save it as PNG in an image editor, then choose the new file.",
    ],
    ["large.png", noise(200), "This file is 134 KB. A logo can be at most 64 KB."],
    [
      "wide.png",
      png(600, 20, () => [0, 0, 0, 255]),
      "This picture is 600 by 20 pixels, which doesn't fit here. Change its size in an image editor, then choose the new file.",
    ],
    [
      "broken.png",
      PICTURES.logo.subarray(0, 400),
      "This file is damaged. Save it again in an image editor, then choose the new file.",
    ],
  ];
  for (const [name, content, problem] of files) {
    await choose(page, name, content);
    await expect(alert(page)).toHaveText(problem);
    await expect(dialog(page)).toContainText(name);
    await expect(dialog(page).getByRole("img")).toHaveCount(0);
    await inDialog(page, "Use this file").click();
    await expect(inDialog(page, "Choose another")).toBeFocused();
  }
  await page.keyboard.press("Escape");
  await expect(button(page, "Add the logo")).toBeFocused();
  await expect(pending(page)).toHaveCount(0);

  await button(page, "Add the help picture").click();
  await choose(page, "help.gif", Buffer.from("GIF89a"));
  await expect(alert(page)).toHaveText(
    "This is a GIF file. Save it as PNG or WebP in an image editor, then choose the new file.",
  );
  expect(api.branding.changes).toEqual([]);
});

test("a picture whose pixels can't be read", async ({ page }) => {
  await open(page);
  await tab(page, "Images").click();
  await button(page, "Add the logo").click();
  const { chunk } = await import("../png.ts");
  const logo = PICTURES.logo;
  // Everything around the pixels is correct.
  await choose(
    page,
    "logo.png",
    Buffer.concat([
      logo.subarray(0, 33),
      chunk("IDAT", Buffer.from("not compressed")),
      chunk("IEND", Buffer.alloc(0)),
    ]),
  );
  await expect(alert(page)).toHaveText(
    "This file is damaged. Save it again in an image editor, then choose the new file.",
  );
});

test("more pictures than there is space for", async ({ page, api }) => {
  const large = asImage(noise(270));
  api.branding.theme = { ...OTHER, sign_in: large, sign_in_compact: large, help: large };
  await open(page);
  await tab(page, "Images").click();
  await button(page, "Add the goodbye picture").click();
  await choose(page, "goodbye.png", noise(200));
  await expect(alert(page)).toHaveText(
    /^All images together would be 8\d\d KB, and at most 768 KB fits\. Choose a file of at most \d\d KB, or remove another picture first\.$/,
  );
  await expect(dialog(page)).toContainText(/8\d\d of 768 KB with this file\./);
  await inDialog(page, "Use this file").click();
  await expect(dialog(page)).toBeVisible();
  // What a file replaces makes space.
  await inDialog(page, "Cancel").click();
  await button(page, "Change the help picture").click();
  await choose(page, "help.png", noise(200));
  await inDialog(page, "Use this file").click();
  await expect(pending(page)).toContainText("help picture");
});

test("layout and greeting", async ({ page, api }) => {
  api.branding.theme = THEME;
  await open(page);
  await tab(page, "Layout").click();
  await expect(page.getByRole("radio", { name: "Side by side" })).toBeChecked();
  await page.getByRole("radio", { name: "Centred" }).check();
  await page.getByRole("radio", { name: "Paper" }).check();
  await expect(field(page, "Greeting (optional)")).toHaveCount(0);
  await page.getByLabel("Show the welcome card").check();
  const greeting = field(page, "Greeting (optional)");
  await expect(greeting).toHaveAccessibleDescription(
    "At most 64 characters. If this is empty, it says “Welcome back” and the person's name.",
  );
  await button(page, "Applications").click();
  await expect(preview(page, "Computer")).toContainText("Welcome back, Maya Okafor");
  await greeting.pressSequentially("Good to see you");
  await expect(preview(page, "Phone")).toContainText("Good to see you");
  await expect(greeting).toHaveAccessibleDescription(
    "15 of 64 characters. Everybody sees the same greeting.",
  );
  for (const [text, problem] of [
    ["a".repeat(65), "Use at most 64 characters. This has 65."],
    ["See <b>this</b>", "Use only letters, numbers, spaces and . , ! ? ' & ( ) : -"],
    ["Hel\u034Flo", "Use only letters, numbers, spaces and . , ! ? ' & ( ) : -"],
    ["?!", "Use at least one letter or number."],
  ] as const) {
    await greeting.fill(text);
    await expect(alert(page)).toHaveText(problem);
    await expect(button(page, "Publish")).toBeDisabled();
    await expect(main(page)).toContainText("Correct the greeting before you publish.");
    await expect(preview(page, "Computer")).toContainText("Welcome back, Maya Okafor");
  }
  await greeting.fill(" Good to see you ");
  await expect(alert(page)).toHaveCount(0);
  await expect(pending(page)).toHaveText(
    "Draft differs from the last loadlayout, background of the pictures, welcome card, greeting",
  );
  await button(page, "Publish").click();
  await inDialog(page, "Publish").click();
  await expect(main(page)).toContainText(PUBLISHED);
  expect(api.branding.theme).toEqual({
    ...THEME,
    layout: "centred",
    surface: "paper",
    welcome: { heading: "Good to see you" },
  });
});

test("preview both layouts in both themes", async ({ page, api }) => {
  api.branding.theme = THEME;
  await open(page);
  const computer = preview(page, "Computer");
  await expect(computer).toContainText("Sign in to Example");
  await expect(computer.locator('img[src^="data:"]')).toHaveCount(1);
  await expect(preview(page, "Menu")).toContainText("maya.okafor@idm.example.com");
  const card = computer.locator(".bg-card").first();
  await expect(card).toHaveCSS("background-color", "rgb(255, 255, 255)");
  // The page itself keeps its theme.
  await button(page.getByRole("group", { name: "Theme of the preview" }), "Dark").click();
  await expect(card).toHaveCSS("background-color", "rgb(27, 34, 57)");
  await expect(card).toHaveCSS("color", "rgb(236, 239, 250)");
  await expect(main(page)).toHaveCSS("color", "rgb(27, 35, 64)");
  await button(sidebar(page), "Dark").click();
  await button(page.getByRole("group", { name: "Theme of the preview" }), "Light").click();
  await expect(card).toHaveCSS("background-color", "rgb(255, 255, 255)");
  await expect(card).toHaveCSS("color", "rgb(27, 35, 64)");

  await tab(page, "Layout").click();
  await page.getByRole("radio", { name: "Centred" }).check();
  // Now the picture is the logo, above the card.
  await expect(computer.locator('img[alt="Example"]')).toHaveAttribute(
    "src",
    `data:image/png;base64,${ALL_PICTURES.logo.data}`,
  );
  // Nobody can use what is in a preview, and it asks the server for nothing.
  await expect(computer.locator("[inert]")).toHaveCount(1);
  await expect(page.getByRole("button", { name: "Continue" })).toHaveCount(0);
  expect(api.branding.changes).toEqual([]);
  const used = ["logo", "sidebar_mark", "icon"] as const;
  expect(new Set(api.branding.pictures)).toEqual(
    new Set(used.map((name) => `/v1/site/branding/${digestOf(name)}`)),
  );
});

test("export the published branding, and import it again", async ({ page, api }) => {
  const theme: Theme = { ...THEME, signed_out: ALL_PICTURES.signed_out, welcome: {} };
  api.branding.theme = theme;
  await open(page);
  // Changes that are not published are not exported.
  await field(page, "Background").fill("#000000");
  const downloading = page.waitForEvent("download");
  await button(page, "Export").click();
  const download = await downloading;
  expect(download.suggestedFilename()).toBe("localhost-branding.json");
  const file = await readFile(await download.path());
  expect(JSON.parse(file.toString("utf8"))).toEqual(theme);
  await expect(toast(page, "Exported the published branding")).toBeVisible();

  api.branding.theme = null;
  await button(page, "Discard").click();
  await inDialog(page, "Discard").click();
  await page.reload();
  await button(page, "Import").click();
  await expect(dialog(page, "Import branding")).toContainText(
    "It replaces all the colours, images and settings on this page.",
  );
  await choose(page, "branding.json", file, "application/json");
  await expect(dialog(page)).toContainText("branding.jsoncolours, 7 images, layout, welcome card");
  await inDialog(page, "Use this file").click();
  await expect(main(page)).toContainText(
    "A preview of your draft, which began as the file you imported. Check every picture and the greeting before you publish.",
  );
  await expect(pending(page)).toHaveText(
    "Draft differs from the last loadcolours, 7 images, layout, welcome card",
  );
  expect(api.branding.changes).toEqual([]);
  await button(page, "Publish").click();
  await expect(fact(page, "Not set")).toHaveCount(0);
  await inDialog(page, "Publish").click();
  await expect(main(page)).toContainText(PUBLISHED);
  expect(api.branding.changes).toEqual([{ base_revision: "unset", theme }]);

  await button(page, "Import").click();
  await choose(page, "branding.json", file, "application/json");
  await inDialog(page, "Use this file").click();
  await expect(matching(page)).toHaveText(MATCHES);
  await expect(pending(page)).toHaveCount(0);
});

test("pictures that no page shows for now", async ({ page, api }) => {
  api.branding.theme = { format: 1, palette: TEAL };
  await open(page);
  await tab(page, "Images").click();
  await button(page, "Add the sign-in picture").click();
  await choose(page, "picture.png", PICTURES.sign_in);
  await inDialog(page, "Use this file").click();
  await expect(pending(page)).toHaveText(
    "Draft differs from the last loadNot shown for now: sign-in picture",
  );
  await tab(page, "Layout").click();
  await page.getByRole("radio", { name: "Paper" }).check();
  await button(page, "Publish").click();
  await expect(fact(page, "What changes").getByRole("listitem")).toHaveText([
    "Sign-in picture: added. Stored, but not shown with this layout.",
    "Behind the pictures: paper. Stored, but not shown without a picture.",
  ]);
  await expect(fact(page, "What changes").locator("img")).toHaveCount(1);
  await inDialog(page, "Cancel").click();
  await page.getByRole("radio", { name: "Side by side" }).check();
  await expect(pending(page)).toHaveText(
    "Draft differs from the last loadsign-in picture, layout, background of the pictures",
  );
});

test("pictures that only one page shows, or none", async ({ page, api }) => {
  api.branding.theme = {
    format: 1,
    palette: TEAL,
    welcome: {},
    sign_in: ALL_PICTURES.sign_in,
    sign_in_compact: ALL_PICTURES.sign_in_compact,
    help: ALL_PICTURES.help,
  };
  await open(page);
  await tab(page, "Images").click();
  await button(page, "Remove the sign-in picture").click();
  await expect(pending(page)).toHaveText("Draft differs from the last loadsign-in picture");
  await button(page, "Remove the small sign-in picture").click();
  await button(page, "Publish").click();
  const pages = dialog(page).getByRole("group", { name: "What to preview" });
  await expect(fact(page, "What changes").getByRole("listitem")).toHaveText([
    "Sign-in picture: removed",
    "Small sign-in picture: removed",
  ]);
  // Only the welcome card had it, and there is nothing to choose.
  await expect(pages).toHaveCount(0);
  await expect(dialog(page).getByRole("region", { name: "Preview" })).toContainText(
    /^Applications/,
  );
  await inDialog(page, "Cancel").click();
  await button(page, "Remove the help picture").click();
  await button(page, "Publish").click();
  await expect(pages.getByRole("button")).toHaveText(["Applications", "Recovery page"]);
  await expect(fact(page, "Not set")).toContainText(
    "Help picture, Goodbye picture. People see only the logo.",
  );
});

test("preview the other pages", async ({ page, api }) => {
  api.branding.theme = { ...THEME, signed_out: ALL_PICTURES.signed_out };
  await open(page);
  const pages = page.getByRole("group", { name: "What to preview" });
  for (const [name, title, image] of [
    ["Recovery page", "Recover your account", ALL_PICTURES.help],
    ["Goodbye page", "You're signed out", ALL_PICTURES.signed_out],
  ] as const) {
    await button(pages, name).click();
    for (const screen of ["Computer", "Phone"]) {
      await expect(preview(page, screen)).toContainText(title);
      await expect(preview(page, screen).locator('img[alt=""]')).toHaveAttribute(
        "src",
        `data:image/png;base64,${image.data}`,
      );
    }
    await expect(preview(page, "Menu")).toHaveCount(0);
    await checkAccessibility(page);
  }
});

test("import branding that looks like nothing", async ({ page, api }) => {
  const theme: Theme = { format: 1, layout: "centred" };
  await open(page);
  await button(page, "Import").click();
  await choose(page, "branding.json", asFile(theme), "application/json");
  await inDialog(page, "Use this file").click();
  await expect(pending(page)).toHaveText(
    "Draft differs from the last loadNothing that looks different",
  );
  await button(page, "Publish").click();
  await expect(fact(page, "What changes")).toHaveText(
    "Nothing looks different. The server stores the branding as your file has it.",
  );
  await inDialog(page, "Publish").click();
  await expect(main(page)).toContainText(PUBLISHED);
  expect(api.branding.changes).toEqual([{ base_revision: "unset", theme }]);
  await expect(pending(page)).toHaveCount(0);

  // Choosing what it has anyway is no change.
  await tab(page, "Layout").click();
  for (const name of ["Side by side", "Paper"]) {
    await page.getByRole("radio", { name }).check();
    await expect(pending(page)).toBeVisible();
    await page.getByRole("radio", { name: name === "Paper" ? "White" : "Centred" }).check();
    await expect(pending(page)).toHaveCount(0);
    await expect(matching(page)).toBeVisible();
  }
});

test("a file that is too large to be read", async ({ page }) => {
  await open(page);
  await button(page, "Import").click();
  await page.evaluate(() => {
    const reads: string[] = [];
    Object.assign(window, { reads });
    for (const name of ["arrayBuffer", "bytes", "slice", "stream", "text"] as const) {
      if (name in Blob.prototype) {
        const original: unknown = Reflect.get(Blob.prototype, name);
        Object.assign(Blob.prototype, {
          [name](...args: unknown[]) {
            reads.push(name);
            return typeof original === "function" && original.apply(this, args);
          },
        });
      }
    }
    FileReader.prototype.readAsArrayBuffer = () => void reads.push("FileReader");
  });
  await choose(page, "branding.json", Buffer.alloc(1100 * 1024 + 1, " "), "application/json");
  await expect(alert(page)).toContainText("Exported branding is at most 1100 KB.");
  expect(await page.evaluate("reads")).toEqual([]);
  // This is how the test knows that it would see that.
  await choose(page, "branding.json", Buffer.alloc(1100 * 1024, " "), "application/json");
  await expect(alert(page)).toContainText("it isn't exported branding");
  expect(await page.evaluate("reads")).toEqual(["arrayBuffer"]);
});

test("files that can't be imported", async ({ page, api }) => {
  api.branding.theme = THEME;
  await open(page);
  await button(page, "Import").click();
  const FORMAT =
    "This file can't be used, because it isn't exported branding, or was made for another version. Nothing was imported.";
  const files: [Buffer, string][] = [
    [Buffer.from("not JSON"), FORMAT],
    [Buffer.from([0xff, 0xfe, 0x7b]), FORMAT],
    [asFile({ ...THEME, format: 2 }), FORMAT],
    [asFile({ ...THEME, css: "body{}" }), FORMAT],
    [asFile({ format: 1 }), FORMAT],
    [asFile({ format: 1, welcome: [] }), FORMAT],
    [
      Buffer.alloc(1_200_000, " "),
      "This file can't be used, because it's 1172 KB. Exported branding is at most 1100 KB. Nothing was imported.",
    ],
    [Buffer.from('{"format":1,"layout":"split","layout":"centred"}'), FORMAT],
    [
      asFile({ ...THEME, palette: { ...TEAL, lettering: TEAL.panel } }),
      "This file can't be used, because its colours are too hard to read. Nothing was imported.",
    ],
    [
      asFile({ ...THEME, welcome: { heading: "See example.com/login" } }),
      "This file can't be used, because its greeting has other characters than the ones that are allowed, or is too long. Nothing was imported.",
    ],
    [
      asFile({ ...THEME, logo: asImage(noise(180)) }),
      "This file can't be used, because its logo is 109 KB. A logo can be at most 64 KB. Nothing was imported.",
    ],
    [
      asFile({ ...THEME, icon: ALL_PICTURES.logo }),
      "This file can't be used, because its icon is 224 by 224 pixels. This is needed: PNG, exactly 180 by 180 pixels, at most 32 KB. Nothing was imported.",
    ],
    [
      asFile({ ...THEME, help: asImage(PICTURES.help.subarray(0, 300)) }),
      "This file can't be used, because its help picture is damaged, or of a type that isn't allowed. This is needed: PNG or WebP, at most 1024 by 1024 pixels and 256 KB. Nothing was imported.",
    ],
  ];
  for (const [content, problem] of files) {
    await choose(page, "branding.json", content, "application/json");
    await expect(alert(page)).toHaveText(problem);
    await inDialog(page, "Use this file").click();
    await expect(inDialog(page, "Choose another")).toBeFocused();
  }
  await inDialog(page, "Cancel").click();
  await expect(button(page, "Import")).toBeFocused();
  await expect(pending(page)).toHaveCount(0);
});

test.describe("publishing", () => {
  const begin = async (page: Page) => {
    await open(page);
    await tab(page, "Layout").click();
    await page.getByRole("radio", { name: "Centred" }).check();
    await button(page, "Publish").click();
  };
  test.beforeEach(({ api }) => {
    api.branding.theme = THEME;
  });
  const WANTED: Theme = { ...THEME, layout: "centred" };

  test("is refused", async ({ page, api }) => {
    await begin(page);
    api.branding.answers.push(json("accessdenied", 403));
    await inDialog(page, "Publish").click();
    await expect(alert(page)).toHaveText(REFUSED);
    await expect(dialog(page).getByRole("figure")).toHaveCount(0);
    // The page loads the branding again after that, which has not changed.
    await expect(inDialog(page, "Publish")).toBeEnabled();
    await inDialog(page, "Cancel").click();
    await expect(button(page, "Publish")).toBeFocused();
    await expect(pending(page)).toContainText("layout");
    expect(api.branding.theme).toEqual(THEME);
  });

  for (const [status, body, text] of [
    [403, "accessdenied", NOT_ACCEPTED],
    [413, null, /^The whole request is too large\. .* Your draft is still here\.$/],
    [
      503,
      "temporarilyunavailable",
      "This server can't publish branding before its upgrade is complete. This request changed nothing.",
    ],
  ] as const) {
    test(`is refused with ${status}, and can be tried again until there is other branding`, async ({
      page,
      api,
    }) => {
      await begin(page);
      for (const theme of [THEME, OTHER]) {
        await expect(inDialog(page, "Publish")).toBeEnabled();
        const isRead = page.waitForResponse(
          (response) =>
            response.url().endsWith("/v1/domain/_branding") &&
            response.request().method() === "GET",
        );
        api.branding.answers.push((route) => {
          // Somebody else publishes this, and the page only finds that with its next read.
          api.branding.theme = theme;
          return json(body, status)(route);
        });
        await inDialog(page, "Publish").click();
        await isRead;
      }
      await expect(dialog(page)).toContainText(STALE);
      await expect(alert(page)).toHaveText(text);
      await expect(inDialog(page, "Publish")).toHaveCount(0);
      await checkAccessibility(page);
      await inDialog(page, "Close").click();
      await button(page, "Publish").click();
      await inDialog(page, "Publish").click();
      await expect(main(page)).toContainText(PUBLISHED);
      expect(api.branding.changes).toHaveLength(3);
    });
  }

  test("loses access", async ({ page, api }) => {
    await begin(page);
    loseAccess(api);
    await inDialog(page, "Publish").click();
    await expect(dialog(page)).toHaveCount(0);
    await expect(main(page)).toContainText("You can't view the branding");
    await expect(main(page)).toContainText("The server didn't accept your last request.");
    await expect(main(page)).toContainText(KEPT_UNSEEN);
    await expect(tab(page, "Colours")).toHaveCount(0);
    await expect(pending(page)).toHaveCount(0);
    await checkAccessibility(page);
    expect(api.branding.theme).toEqual(THEME);

    // Nothing that the server had sent comes back, and a fresh look is necessary.
    const path = "**/v1/domain/_branding";
    await page.route(path, json("backend", 500));
    api.directory.readable = [...api.directory.readable, BRANDING];
    api.branding.access = { view: true, change: true, remove: true };
    await page.evaluate(returnToPage);
    await expect(main(page)).not.toContainText("You can't view the branding");
    await expect(dialog(page)).toHaveCount(0);
    await expect(tab(page, "Colours")).toHaveCount(0);
    await page.unroute(path);
    await button(page, "Try again").click();
    await expect(field(page, "Background")).toHaveValue(TEAL.panel);
    await expect(pending(page)).toContainText("layout");
    await expect(main(page)).not.toContainText(KEPT_UNSEEN);
    await tab(page, "Layout").click();
    await expect(page.getByRole("radio", { name: "Centred" })).toBeChecked();
    expect(api.branding.changes).toHaveLength(1);
    await button(page, "Publish").click();
    await inDialog(page, "Publish").click();
    await expect(main(page)).toContainText(PUBLISHED);
    expect(api.branding.theme).toEqual(WANTED);
  });

  for (const [name, answer, toastText, text] of [
    ["is published", null, "Published", PUBLISHED],
    ["has no answer", unreachable, null, EARLIER],
    ["has an error", json("backend", 500), null, `${EARLIER} ${REPORT}`],
    ["is refused", json("backend", 403), null, "The server didn't accept your last request."],
    ["is a conflict", json(null, 409), null, "The server didn't accept your last request."],
  ] as const) {
    test(`loses access before the request ${name}`, async ({ page, api }) => {
      await begin(page);
      let finish = () => {};
      const isReady = new Promise<void>((resolve) => {
        finish = resolve;
      });
      api.branding.answers.push(async (route) => {
        // The server decides before the user loses access.
        const made = answer ?? api.branding.save(route.request().postDataJSON());
        await isReady;
        await made(route);
      });
      await inDialog(page, "Publish").click();
      await expect.poll(() => api.branding.changes.length).toBe(1);
      loseAccess(api);
      await page.evaluate(returnToPage);
      await expect(dialog(page)).toHaveCount(0);
      await expect(main(page)).toContainText("You can't view the branding");
      // The user has to see what becomes of it.
      await page.getByRole("link", { name: "Profile" }).click();
      await expect(page).toHaveURL(PATH);
      finish();
      if (toastText) {
        await expect(toast(page, toastText)).toBeVisible();
      }
      if (text) {
        await expect(main(page)).toContainText(text);
      }
      await expect(tab(page, "Colours")).toHaveCount(0);
      await expect(loadButton(page)).toHaveCount(0);
      // Only an answer that it is published ends the draft.
      await expect(main(page).getByText(KEPT_UNSEEN)).toHaveCount(toastText ? 0 : 1);
      await page.getByRole("link", { name: "Profile" }).click();
      if (!toastText) {
        await inDialog(page, "Discard").click();
      }
      await expect(heading(page)).toHaveText("Profile");
    });
  }

  for (const [name, theme, draft] of [
    ["the same", THEME, "layout"],
    ["what was sent", WANTED, null],
    ["something else", OTHER, "colours"],
  ] as const) {
    test(`is not confirmed, and the server has ${name}`, async ({ page, api }) => {
      await begin(page);
      api.branding.answers.push((route) => {
        api.branding.theme = theme;
        return unreachable(route);
      });
      await inDialog(page, "Publish").click();
      await expect(alert(page)).toHaveText(LOST);
      await expect(loadButton(page)).toBeFocused();
      await expect(loadButton(page)).toBeInViewport({ ratio: 1 });
      await expect(dialog(page)).toHaveCount(0);
      // The page also loads by itself, which changes nothing about that.
      await page.evaluate(returnToPage);
      await expectBlocked(page, draft ? ["Publish", "Reset branding"] : ["Reset branding"]);
      await expect(alert(page)).toHaveText(LOST);
      await expect(main(page)).toContainText("Last known version on the server that answered");
      await checkAccessibility(page);

      // No answer, so nothing has changed about that either.
      const path = "**/v1/domain/_branding";
      await page.route(path, unreachable);
      await loadButton(page).click();
      await expect(alert(page)).toContainText("Couldn't load the branding again. ");
      await expect(loadButton(page)).toBeEnabled();
      await expect(loadButton(page)).toBeFocused();
      await page.unroute(path);

      await loadAgain(page);
      await expect(alert(page)).toHaveCount(0);
      await expect(earlier(page)).toBeVisible();
      await expect(main(page)).not.toContainText(PUBLISHED);
      expect(api.branding.changes).toHaveLength(1);
      if (!draft) {
        await expect(matching(page)).toHaveText(MATCHES);
        // The draft is still there if the server has something else after that.
        api.branding.theme = OTHER;
        await page.evaluate(returnToPage);
      }
      await expect(pending(page)).toContainText(draft ?? "colours");
      await expect(page.getByRole("radio", { name: "Centred" })).toBeChecked();

      // Everything about the next one begins again, and says that the first can still arrive.
      await button(page, "Publish").click();
      await expect(earlier(dialog(page))).toBeVisible();
      await expect(dialog(page).getByRole("figure").first()).toBeVisible();
      const { revision } = api.branding;
      await inDialog(page, "Publish").click();
      await expect(main(page)).toContainText(PUBLISHED);
      await expect(pending(page)).toHaveCount(0);
      await expect(earlier(page)).toBeVisible();
      expect(api.branding.changes[1]).toMatchObject({ base_revision: revision });
      expect(api.branding.theme).toEqual(WANTED);
      await page.reload();
      await expect(tab(page, "Colours")).toBeVisible();
      await expect(earlier(page)).toHaveCount(0);
    });
  }

  for (const [name, status, body] of [
    ["an error of the server", 500, "backend"],
    ["an error without a reason", 503, null],
    ["an error that only looks like a refusal", 500, "temporarilyunavailable"],
  ] as const) {
    for (const isMade of [true, false]) {
      test(`has ${name}, ${isMade ? "after" : "without"} the change`, async ({ page, api }) => {
        await begin(page);
        api.branding.answers.push((route) => {
          if (isMade) {
            api.branding.theme = WANTED;
          }
          return json(body, status)(route);
        });
        await inDialog(page, "Publish").click();
        await expect(dialog(page)).toHaveCount(0);
        await expect(alert(page)).toHaveText(
          `The server didn't confirm your last requestIt may have taken effect, or may still. Load what the server has now before you publish or reset anything. ${REPORT}Load`,
        );
        await expect(loadButton(page)).toBeFocused();
        await expect(button(page, "Reset branding")).toBeDisabled();
        await checkAccessibility(page);
        await loadAgain(page);
        await expect(main(page)).toContainText(`${EARLIER} ${REPORT}`);
        await expect(isMade ? matching(page) : pending(page)).toBeVisible();
        expect(api.branding.changes).toHaveLength(1);
      });
    }
  }

  for (const isLost of [false, true]) {
    const name = isLost ? ", and access that came back" : "";
    test(`is confirmed only after the page has loaded something else${name}`, async ({
      page,
      api,
    }) => {
      await begin(page);
      const { isReady, finish } = held();
      api.branding.answers.push(async (route) => {
        const answer = api.branding.save(route.request().postDataJSON());
        await isReady;
        await answer(route);
      });
      await inDialog(page, "Publish").click();
      await expect.poll(() => api.branding.theme?.layout).toBe("centred");
      // Somebody else publishes this after that.
      api.branding.theme = OTHER;
      if (isLost) {
        const { readable } = api.directory;
        loseAccess(api);
        await page.evaluate(returnToPage);
        await expect(main(page)).toContainText("You can't view the branding");
        api.directory.readable = readable;
        api.branding.access = { view: true, change: true, remove: true };
      }
      await page.evaluate(returnToPage);
      const { revision } = api.branding;
      const version = `Version on the server that answered ${revision.slice(0, 4)} ${revision.slice(4, 8)}`;
      await expect(page.locator("main")).toContainText(version);
      // Without this, the page could only be right because it loads once more.
      let isReachable = false;
      await page.route(ADDRESS, (route) =>
        route.request().method() === "GET" && !isReachable ? unreachable(route) : route.fallback(),
      );
      finish();
      await expect(main(page)).toContainText(PUBLISHED);
      await expect(alert(page)).toContainText("Couldn't load the branding again");
      await expect(main(page)).toContainText(`Last known v${version.slice(1)}`);
      await expect(pending(page)).toHaveCount(0);
      await tab(page, "Colours").click();
      await button(page, "Choose colours").click();
      await button(page, "Publish").click();
      await expect(fact(page, "What changes").getByRole("listitem")).toHaveText([/^Colours/]);
      // Nothing can be sent before the page has loaded the branding, which is still the same.
      await expect(dialog(page)).toContainText(NO_BRANDING);
      await expect(inDialog(page, "Publish")).toBeDisabled();
      isReachable = true;
      await inDialog(page, "Try again").click();
      await inDialog(page, "Publish").click();
      await expect.poll(() => api.branding.changes.length).toBe(2);
      expect(api.branding.changes[1]).toMatchObject({ base_revision: revision });
    });
  }

  test("is confirmed, and the next server is behind", async ({ page, api }) => {
    await begin(page);
    api.branding.answers.push((route) => {
      const answer = api.branding.save(route.request().postDataJSON());
      api.branding.theme = THEME;
      return answer(route);
    });
    const before = api.branding.revision;
    const { isReady, finish } = held();
    await page.route("**/v1/domain/_branding", async (route) => {
      if (route.request().method() === "GET") {
        await isReady;
      }
      await route.fallback();
    });
    await inDialog(page, "Publish").click();
    await expect(main(page)).toContainText(PUBLISHED);
    // What the page has is from before that, until the next answer.
    await expect(main(page)).toContainText("Last known version on the server that answered");
    finish();
    await expect(main(page)).toContainText(
      `${PUBLISHED}Other servers receive this through replication and may show different branding for a while. This page may load that too.`,
    );
    await expect(pending(page)).toHaveCount(0);
    await expect(main(page)).toContainText(
      `Version on the server that answered ${before.slice(0, 4)} ${before.slice(4, 8)}`,
    );
    await expect(page.getByRole("radio", { name: "Side by side" })).toBeChecked();
    await expect(main(page)).toContainText(PUBLISHED);
  });

  test("is confirmed after another page has replaced this one", async ({ page, api }) => {
    await begin(page);
    const { isReady, finish } = held();
    let isAnswered = false;
    api.branding.answers.push(async (route) => {
      await isReady;
      await api.branding.save(route.request().postDataJSON())(route);
      isAnswered = true;
    });
    await inDialog(page, "Publish").click();
    await expect.poll(() => api.branding.changes.length).toBe(1);
    // The page blocks links and the button of the browser, but not this.
    await page.evaluate(() => window.history.pushState(null, "", "/ui/profile"));
    await expect(heading(page)).toHaveText("Profile");
    const says = page.evaluate(
      () =>
        new Promise<boolean>((resolve) => {
          new MutationObserver(() => {
            if (/Published/.test(document.body.textContent ?? "")) {
              resolve(true);
            }
          }).observe(document.body, { childList: true, characterData: true, subtree: true });
          setTimeout(() => resolve(false), 1500);
        }),
    );
    finish();
    await expect.poll(() => isAnswered).toBe(true);
    expect(await says).toBe(false);
  });

  for (const status of [403, 404]) {
    test(`is not confirmed, and loading is refused with ${status}`, async ({ page, api }) => {
      await begin(page);
      api.branding.answers.push(unreachable);
      await inDialog(page, "Publish").click();
      await expect(alert(page)).toHaveText(LOST);
      // Only the branding itself is refused, and the page does not know about that.
      const path = "**/v1/domain/_branding";
      const { isReady, finish } = held();
      let count = 0;
      await page.route(path, async (route) => {
        count += 1;
        if (count === 1) {
          await isReady;
          await json("accessdenied", status)(route);
        }
        // No other request says so as well.
      });
      await loadButton(page).click();
      await button(page, "Import").click();
      await choose(page, "branding.json", asFile(OTHER), "application/json");
      await expect(dialog(page)).toContainText("branding.json");
      finish();
      await expect(main(page)).toContainText("You can't view the branding");
      await expect(dialog(page)).toHaveCount(0);
      await expect(tab(page, "Colours")).toHaveCount(0);
      await expect(pending(page)).toHaveCount(0);
      await expect(earlier(page)).toBeVisible();

      await page.unroute(path);
      await page.evaluate(returnToPage);
      await expect(page.getByRole("radio", { name: "Side by side" })).toHaveCount(0);
      // The file that the user had only chosen is gone, and their draft is not.
      await expect(field(page, "Background")).toHaveValue(TEAL.panel);
      await expect(dialog(page)).toHaveCount(0);
      await expect(pending(page)).toContainText("layout");
      await expect(pending(page)).not.toContainText("colours");
      await expect(alert(page)).toHaveText(LOST);
      await loadAgain(page);
      expect(api.branding.changes).toHaveLength(1);
    });
  }

  test("is a conflict without access, which the next load settles", async ({ page, api }) => {
    await begin(page);
    const { isReady, finish } = held();
    api.branding.answers.push(async (route) => {
      await isReady;
      await json(null, 409)(route);
    });
    await inDialog(page, "Publish").click();
    await expect.poll(() => api.branding.changes.length).toBe(1);
    const { readable } = api.directory;
    loseAccess(api);
    await page.evaluate(returnToPage);
    await expect(main(page)).toContainText("You can't view the branding");
    finish();
    await expect(main(page)).toContainText("The server didn't accept your last request.");
    api.directory.readable = readable;
    api.branding.access = { view: true, change: true, remove: true };
    await page.evaluate(returnToPage);
    await expect(alert(page)).toHaveText(CONFLICT);
    await expect(main(page)).not.toContainText("The server didn't accept your last request.");
    await loadAgain(page);
    await expect(alert(page)).toHaveCount(0);
    await expect(main(page)).not.toContainText("The server didn't accept your last request.");
  });

  test("the logo also shows on the steps after the username", async ({ page, api }) => {
    await open(page);
    await tab(page, "Images").click();
    await button(page, "Change the logo").click();
    await choose(page, "logo.png", LOGO);
    await inDialog(page, "Use this file").click();
    await button(page, "Publish").click();
    const pages = dialog(page).getByRole("group", { name: "What to preview" });
    await expect(pages.getByRole("button")).toHaveText([
      "Password step",
      "Recovery page",
      "Goodbye page",
    ]);
    for (const name of ["Computer", "Phone"]) {
      await expect(previewInDialog(page, name)).toContainText("as maya.okafor");
      await expect(previewInDialog(page, name).locator("img")).toHaveAttribute(
        "src",
        `data:image/png;base64,${LOGO.toString("base64")}`,
      );
    }
    await checkAccessibility(page);
    await inDialog(page, "Cancel").click();

    // It is only another page if the first step can have a picture.
    const shown = main(page).getByRole("group", { name: "What to preview" });
    await button(shown, "Password step").click();
    await expect(preview(page, "Computer")).toContainText("as maya.okafor");
    await tab(page, "Layout").click();
    await page.getByRole("radio", { name: "Centred" }).check();
    await expect(button(shown, "Password step")).toHaveCount(0);
    await expect(button(shown, "Sign-in page")).toHaveAttribute("aria-pressed", "true");
    expect(api.branding.changes).toEqual([]);
  });

  test("is not confirmed, and what follows is refused", async ({ page, api }) => {
    await begin(page);
    api.branding.answers.push(unreachable);
    await inDialog(page, "Publish").click();
    await loadAgain(page);
    api.branding.answers.push(json(null, 413));
    await button(page, "Publish").click();
    await expect(earlier(dialog(page))).toBeVisible();
    await inDialog(page, "Publish").click();
    await expect(alert(page)).toContainText("This request changed nothing.");
    await expect(earlier(dialog(page))).toBeVisible();
    await inDialog(page, "Cancel").click();
    await expect(earlier(page)).toBeVisible();
    await expect(button(page, "Publish")).toBeEnabled();

    // The first one arrives only now, so the server refuses the next one.
    await button(page, "Publish").click();
    await expect(alert(page)).toHaveCount(0);
    api.branding.theme = WANTED;
    await inDialog(page, "Publish").click();
    await expect(alert(page)).toHaveText(CONFLICT_AFTER);
    await expect(earlier(page)).toBeVisible();
    await loadAgain(page);
    await expect(matching(page)).toBeVisible();
    await expect(earlier(page)).toBeVisible();
  });

  for (const [name, theme] of [
    ["something else", OTHER],
    ["the same again", THEME],
  ] as const) {
    test(`finds a conflict, and then ${name}`, async ({ page, api }) => {
      await begin(page);
      // Without this, the page also loads by itself.
      const path = "**/v1/domain/_branding";
      let isReachable = false;
      await page.route(path, (route) =>
        route.request().method() === "GET" && !isReachable ? unreachable(route) : route.fallback(),
      );
      api.branding.theme = OTHER;
      await inDialog(page, "Publish").click();
      await expect(alert(page)).toHaveText(CONFLICT);
      await expect(loadButton(page)).toBeFocused();
      await expect(
        page.getByText("Load what the server has now before you publish.", { exact: true }),
      ).toBeVisible();
      await page.getByRole("radio", { name: "Paper" }).check();
      await expectBlocked(page);
      await checkAccessibility(page);
      await loadButton(page).click();
      await expect(alert(page)).toContainText("Couldn't load the branding again. ");
      await expectBlocked(page);

      isReachable = true;
      api.branding.theme = theme;
      await loadAgain(page);
      await expect(alert(page)).toHaveCount(0);
      await expect(earlier(page)).toHaveCount(0);
      expect(api.branding.changes).toHaveLength(1);
      // The draft is the same. The user sees what it changes now.
      await expect(pending(page)).toContainText(theme === OTHER ? "colours" : "layout");
      await button(page, "Publish").click();
      await expect(fact(page, "What changes")).toContainText(
        theme === OTHER ? "Colours: background" : "Sign-in layout: centred",
      );
      await inDialog(page, "Publish").click();
      await expect(main(page)).toContainText(PUBLISHED);
      expect(api.branding.theme).toEqual({ ...WANTED, surface: "paper" });
    });
  }

  test("is about other branding than the page has by then", async ({ page, api }) => {
    await begin(page);
    api.branding.theme = OTHER;
    await page.evaluate(returnToPage);
    await expect(alert(page)).toHaveText(STALE);
    await expect(titleOf(page)).toBeFocused();
    await expect(inDialog(page, "Publish")).toHaveCount(0);
    await expect(dialog(page).getByRole("definition")).toHaveCount(0);
    await checkAccessibility(page);
    // It stays so if the page loads the first one again.
    api.branding.theme = THEME;
    await page.evaluate(returnToPage);
    await expect(
      page.locator("main output", { hasText: /^Draft differs from the last loadlayout$/ }),
    ).toBeAttached();
    await expect(alert(page)).toHaveText(STALE);
    await inDialog(page, "Close").click();
    await expect(button(page, "Publish")).toBeFocused();
    await expect(alert(page)).toHaveCount(0);
    await button(page, "Publish").click();
    await inDialog(page, "Publish").click();
    await expect(main(page)).toContainText(PUBLISHED);
    expect(api.branding.changes).toHaveLength(1);
  });

  for (const [opener, action] of [
    ["Publish", "Publish"],
    ["Reset branding", "Reset"],
  ] as const) {
    test(`waits for the branding to load again, ${action}`, async ({ page, api }) => {
      await begin(page);
      await inDialog(page, "Cancel").click();
      await button(page, opener).click();
      const finish = await hold(page, ADDRESS, json("backend", 500));
      await page.evaluate(returnToPage);
      await expect(inDialog(page, action)).toBeDisabled();
      await inDialog(page, action).click({ force: true });
      await expect(dialog(page)).not.toContainText(NO_BRANDING);
      finish();
      await expect(alert(page)).toContainText(NO_BRANDING);
      await expect(inDialog(page, action)).toBeDisabled();
      await inDialog(page, action).click({ force: true });
      await checkAccessibility(page);

      await page.unroute(ADDRESS);
      await inDialog(page, "Try again").click();
      // It is still the same, also when the user returns once more.
      await expect(inDialog(page, action)).toBeEnabled();
      const isRead = page.waitForResponse(ADDRESS);
      await page.evaluate(returnToPage);
      await isRead;
      await expect(inDialog(page, action)).toBeEnabled();
      await expect(alert(page)).toHaveCount(0);
      expect(api.branding.changes).toEqual([]);
      await inDialog(page, action).click();
      await expect(toast(page, action === "Reset" ? "Reset" : "Published")).toBeVisible();
      expect(api.branding.changes).toHaveLength(1);
    });
  }

  test("is still said to be so if the branding can't be loaded again", async ({ page }) => {
    await begin(page);
    await inDialog(page, "Publish").click();
    await expect(main(page)).toContainText(PUBLISHED);
    const path = "**/v1/domain/_branding";
    await page.route(path, json("backend", 500));
    await page.evaluate(returnToPage);
    await expect(alert(page)).toContainText("Couldn't load the branding again");
    // That is about the request, and not about what the server has now.
    await expect(main(page)).toContainText(PUBLISHED);
    await expect(main(page)).toContainText("Last known version on the server that answered");
    await page.unroute(path);
    await button(page, "Try again").click();
    await expect(alert(page)).toHaveCount(0);
    await expect(main(page)).toContainText(PUBLISHED);
    await page.getByRole("radio", { name: "Paper" }).check();
    await expect(main(page)).not.toContainText(PUBLISHED);
  });

  test("only once if the user presses the button twice", async ({ page, api }) => {
    await begin(page);
    let answer = () => {};
    const isReady = new Promise<void>((resolve) => {
      answer = resolve;
    });
    api.branding.answers.push(async (route) => {
      await isReady;
      await api.branding.save(route.request().postDataJSON())(route);
    });
    // These are all there before the page knows about the first.
    await inDialog(page, "Publish").evaluate((element: HTMLElement) => {
      element.click();
      element.click();
      element.click();
    });
    await inDialog(page, "Publish").dblclick({ force: true });
    await page.keyboard.press("Enter");
    await expect(inDialog(page, "Publish")).toBeDisabled();
    answer();
    await expect(main(page)).toContainText(PUBLISHED);
    expect(api.branding.changes).toHaveLength(1);
  });

  test("the whole result is shown before", async ({ page, api }) => {
    await open(page);
    await tab(page, "Images").click();
    await button(page, "Remove the help picture").click();
    await button(page, "Add the goodbye picture").click();
    await choose(page, "goodbye.png", PICTURES.signed_out);
    await inDialog(page, "Use this file").click();
    await button(page, "Publish").click();
    await expect(fact(page, "What changes").getByRole("listitem")).toHaveText([
      "Help picture: removed",
      "Goodbye picture: added",
    ]);
    await expect(fact(page, "What changes").locator("img")).toHaveCount(1);
    // Each page that looks different, as the pictures are going to be on it.
    const pages = dialog(page).getByRole("group", { name: "What to preview" });
    const pictures = (name: string) => previewInDialog(page, name).locator('img[src^="data:"]');
    await expect(pages.getByRole("button")).toHaveText(["Recovery page", "Goodbye page"]);
    for (const name of ["Computer", "Phone"]) {
      await expect(previewInDialog(page, name)).toContainText("Recover your account");
      await expect(pictures(name)).toHaveCount(1);
    }
    await button(pages, "Goodbye page").click();
    for (const name of ["Computer", "Phone"]) {
      await expect(previewInDialog(page, name)).toContainText("You're signed out");
      await expect(pictures(name)).toHaveCount(2);
    }
    await inDialog(page, "Cancel").click();

    await tab(page, "Layout").click();
    await page.getByLabel("Show the welcome card").check();
    await button(page, "Publish").click();
    await button(pages, "Applications").click();
    await expect(previewInDialog(page, "Computer")).toContainText("Welcome back, Maya Okafor");
    await expect(previewInDialog(page, "Menu").locator("img")).toHaveAttribute(
      "src",
      `data:image/png;base64,${ALL_PICTURES.sidebar_mark.data}`,
    );
    await expect(fact(page, "What changes").getByRole("listitem")).toHaveText([
      "Help picture: removed",
      "Goodbye picture: added",
      "Welcome card: shown",
      "Greeting: “Welcome back” and the person's name",
    ]);
    await inDialog(page, "Cancel").click();
    await field(page, "Greeting (optional)").fill("שלום, world");
    await button(page, "Publish").click();
    await expect(fact(page, "What changes")).toContainText("Greeting: “שלום, world”");
    await expect(fact(page, "What changes").locator("bdi")).toHaveText("שלום, world");
    await checkAccessibility(page);
    expect(api.branding.changes).toEqual([]);
  });

  for (const [size, viewport] of [
    ["computer", { width: 1280, height: 900 }],
    ["phone", NARROW],
  ] as const) {
    test(`everything at once, on a ${size}`, async ({ page, api }) => {
      await page.setViewportSize(viewport);
      // No space, so that it can only break inside of the word.
      const heading64 = "W".repeat(64);
      await open(page);
      await button(page, "Import").click();
      await choose(
        page,
        "branding.json",
        asFile({
          format: 1,
          palette: { panel: "#FFFFFF", lettering: "#000000", accent: "#3F1F3C" },
          layout: "centred",
          surface: "paper",
          welcome: { heading: heading64 },
          logo: ALL_PICTURES.sign_in_compact,
          sidebar_mark: asImage(noise(80)),
          icon: asImage(png(180, 180, () => [1, 2, 3, 255])),
          sign_in: ALL_PICTURES.help,
          sign_in_compact: ALL_PICTURES.help,
          help: ALL_PICTURES.sign_in,
          signed_out: ALL_PICTURES.signed_out,
        }),
        "application/json",
      );
      await inDialog(page, "Use this file").click();
      await button(page, "Publish").click();
      await expect(fact(page, "What changes").getByRole("listitem")).toHaveText([
        "Colours: background #FFFFFF, text #000000, highlight #3F1F3C",
        "Logo: changed",
        "Small logo: changed",
        "Icon: changed",
        "Small sign-in picture: changed",
        "Help picture: changed",
        "Goodbye picture: added",
        "Sign-in layout: centred",
        "Behind the pictures: paper",
        "Welcome card: shown",
        `Greeting: “${heading64}”`,
        "Sign-in picture: changed. Stored, but not shown with this layout.",
      ]);
      await expect(fact(page, "What changes").locator("img")).toHaveCount(7);
      const overflow = await dialog(page).evaluate(
        (element) => element.scrollWidth - element.clientWidth,
      );
      expect(overflow).toBe(0);
      for (const name of ["Applications", "Recovery page", "Goodbye page", "Sign-in page"]) {
        await inDialog(page, name).click();
        for (const figure of await dialog(page).getByRole("figure").all()) {
          const { x = 0, width = 0 } = (await figure.boundingBox()) ?? {};
          const box = await dialog(page).boundingBox();
          expect(x + width).toBeLessThanOrEqual((box?.x ?? 0) + (box?.width ?? 0));
        }
        // All of the page is there, and not only its middle.
        const isCut = await dialog(page)
          .locator("[inert] .bg-hero")
          .evaluateAll((heroes) =>
            heroes.some((hero) => {
              const inner = hero.lastElementChild;
              return inner !== null && inner.clientHeight > hero.clientHeight;
            }),
          );
        expect(isCut).toBe(false);
      }
      await checkAccessibility(page);
      await inDialog(page, "Publish").click();
      await expect(main(page)).toContainText(PUBLISHED);
      expect(api.branding.theme).toMatchObject({ welcome: { heading: heading64 } });
    });
  }

  test("says what the server didn't accept", async ({ page, api }) => {
    await begin(page);
    const answers: [unknown, number, string][] = [
      [
        "invalidvaluestate",
        400,
        "The server didn't accept this branding. This request changed nothing. Your draft is still here.",
      ],
      [
        { invalidbranding: { field: "theme", reason: "invalid" } },
        400,
        "The server didn't accept this branding. This request changed nothing. Your draft is still here.",
      ],
      [
        { invalidbranding: { field: "format", reason: "unsupported" } },
        400,
        "This server doesn't support the version of branding that this page makes. This request changed nothing. The server and this page can be of different versions, so note what your draft has and load the page again.",
      ],
      [
        null,
        413,
        "The whole request is too large. It can be at most 1100 KB, or less if something between you and the server has a lower limit. This request changed nothing. Pictures take more space while they're sent, so use smaller ones. Your draft is still here.",
      ],
      [
        null,
        415,
        "The server didn't understand the request. Something between you and the server can have changed it. This request changed nothing.",
      ],
      [
        "temporarilyunavailable",
        503,
        "This server can't publish branding before its upgrade is complete. This request changed nothing.",
      ],
    ];
    for (const [body, status, text] of answers) {
      api.branding.answers.push(json(body, status));
      await inDialog(page, "Publish").click();
      await expect(alert(page)).toHaveText(text);
    }
    await inDialog(page, "Cancel").click();
    await expect(pending(page)).toContainText("layout");

    // Without pictures, they are not why it is too large.
    await button(page, "Reset branding").click();
    for (const [status, text] of [
      [
        413,
        "The whole request is too large. It can be at most 1100 KB, or less if something between you and the server has a lower limit. This request changed nothing.",
      ],
      [400, "The server didn't accept this request, so it changed nothing."],
      // The server doesn't say this about a reset, so it has nothing to do with an upgrade.
      [503, "The server didn't accept this request, so it changed nothing."],
    ] as const) {
      api.branding.answers.push(json(status === 503 ? "temporarilyunavailable" : null, status));
      await inDialog(page, "Reset").click();
      await expect(alert(page)).toHaveText(text);
    }
    await inDialog(page, "Cancel").click();
    await tab(page, "Images").click();
    const remove = page.getByRole("button", { name: /^Remove the/ });
    for (let left = await remove.count(); left > 0; left -= 1) {
      await remove.first().click();
      await expect(remove).toHaveCount(left - 1);
    }
    await button(page, "Publish").click();
    api.branding.answers.push(json(null, 413));
    await inDialog(page, "Publish").click();
    await expect(alert(page)).toHaveText(
      "The whole request is too large. It can be at most 1100 KB, or less if something between you and the server has a lower limit. This request changed nothing. Your draft is still here.",
    );
  });

  test("shows what the server didn't accept beside its control", async ({ page, api }) => {
    api.branding.theme = { ...THEME, welcome: { heading: "Hello" } };
    await begin(page);
    await inDialog(page, "Cancel").click();
    await tab(page, "Colours").click();
    const radio = (name: string) => page.getByRole("radio", { name });
    const cases: [string, string, string, Locator, string][] = [
      [
        "sidebar_mark",
        "dimensions",
        "Images",
        button(page, "Change the small logo"),
        "The server didn't accept how wide or high this picture is. This is needed: Square PNG, 32 to 256 pixels wide, at most 32 KB.",
      ],
      [
        "help",
        "size",
        "Images",
        button(page, "Change the help picture"),
        "The server didn't accept the size of this file. This is needed: PNG or WebP, at most 1024 by 1024 pixels and 256 KB.",
      ],
      [
        "signed_out",
        "invalid",
        "Images",
        button(page, "Add the goodbye picture"),
        "The server couldn't use this picture. It can be damaged, or of a type that isn't allowed. This is needed: PNG or WebP, at most 1024 by 1024 pixels and 256 KB.",
      ],
      [
        "theme",
        "size",
        "Images",
        alert(page),
        "The server didn't accept this many images. Together they can be at most 768 KB. Remove one, or choose a smaller file.",
      ],
      [
        "palette.panel",
        "invalid",
        "Colours",
        field(page, "Background"),
        "The server didn't accept this colour. Choose another.",
      ],
      [
        "palette.accent",
        "contrast",
        "Colours",
        field(page, "Highlight"),
        "The server didn't accept this, because it's too hard to read on the background. Choose another colour, or another background.",
      ],
      [
        "surface",
        "unsupported",
        "Layout",
        radio("White"),
        "This server doesn't support this. Choose something else.",
      ],
      [
        "layout",
        "unsupported",
        "Layout",
        radio("Centred"),
        "This server doesn't support this. Choose something else.",
      ],
      [
        "welcome",
        "unsupported",
        "Layout",
        page.getByLabel("Show the welcome card"),
        "This server doesn't support this. Choose something else.",
      ],
      [
        "welcome.heading",
        "invalid",
        "Layout",
        field(page, "Greeting (optional)"),
        "The server didn't accept this greeting. Use at most 64 letters, numbers, spaces and . , ! ? ' & ( ) : - and no letters that are very new.",
      ],
    ];
    for (const [name, reason, where, control, text] of cases) {
      api.branding.answers.push(json({ invalidbranding: { field: name, reason } }, 400));
      await button(page, "Publish").click();
      await inDialog(page, "Publish").click();
      await expect(dialog(page)).toHaveCount(0);
      await expect(tab(page, where)).toHaveAttribute("aria-selected", "true");
      await expect(alert(page)).toHaveText(text);
      await expect(control).toBeFocused();
      await expect(control).toBeInViewport({ ratio: 1 });
      await expect(alert(page)).toBeInViewport({ ratio: 1 });
      if (name !== "theme") {
        await expect(control).toHaveAccessibleDescription(new RegExp(text.slice(0, 30)));
      }
      await expect(main(page)).toContainText(
        "The server didn't accept everything, so this request changed nothing.",
      );
    }
    await checkAccessibility(page);

    // It is about what the server got, and not about what the user corrects it to.
    await field(page, "Greeting (optional)").fill("Hi");
    await expect(alert(page)).toHaveCount(0);
    await expect(main(page)).not.toContainText("The server didn't accept everything");
    await button(page, "Publish").click();
    await inDialog(page, "Publish").click();
    await expect(main(page)).toContainText(PUBLISHED);
  });

  test("after editing has locked", async ({ page, api }) => {
    await begin(page);
    await inDialog(page, "Cancel").click();
    api.lock();
    await page.evaluate(returnToPage);
    await expect(button(page, "Unlock editing")).toBeVisible();
    // Changes stay, and the user can go on with them.
    await expect(pending(page)).toContainText("layout");
    await page.getByRole("radio", { name: "Paper" }).check();
    await button(page, "Publish").click();
    const unlocking = dialog(page, "Unlock editing");
    await unlocking.getByLabel("Password").fill(PASSWORD);
    await unlocking.getByLabel("Authenticator code").fill(CODE);
    await button(unlocking, "Unlock").click();
    await expect(dialog(page, "Publish this branding?")).toBeVisible();
    expect(api.branding.changes).toEqual([]);

    // It can also lock while the dialog is open. The client does not know until the server says so.
    api.lock();
    await inDialog(page, "Publish").click();
    await expect(dialog(page)).toContainText("Editing has locked again. Unlock, then try again.");
    expect(api.branding.theme).toEqual(THEME);
    await inDialog(page, "Publish").click();
    await unlock(page);
    await inDialog(page, "Publish").click();
    await expect(main(page)).toContainText(PUBLISHED);
    expect(api.branding.theme).toEqual({ ...WANTED, surface: "paper" });
  });

  test("without permission, which only shows after unlocking", async ({ page, api }) => {
    api.directory.changeable = [];
    api.lock();
    await begin(page);
    api.session = json(unlockedSession());
    api.isUnlocked = true;
    await page.evaluate(returnToPage);
    await expect(toast(page, CANNOT_PUBLISH)).toBeVisible();
    await expect(main(page)).toContainText(`${CANNOT} ${KEPT_SHOWN}`);
    await expect(pending(page)).toBeVisible();
    await expect(button(page, "Publish")).toHaveCount(0);
    await expect(button(page, "Import")).toHaveCount(0);
    await expect(dialog(page)).toHaveCount(0);
    expect(api.branding.changes).toEqual([]);
  });
});

test("leave with changes", async ({ page, api }) => {
  api.branding.theme = THEME;
  await open(page);
  await field(page, "Background").fill("#000000");
  await page.getByRole("link", { name: "Profile" }).click();
  await expect(dialog(page, "Discard your draft?")).toContainText(
    "This only removes your draft from this page. It doesn't change what is published.",
  );
  await inDialog(page, "Cancel").click();
  await expect(page).toHaveURL(PATH);
  await expect(field(page, "Background")).toHaveValue("#000000");

  await button(page, "Sign out").click();
  await inDialog(page, "Cancel").click();
  await button(page, "Discard").click();
  await inDialog(page, "Cancel").click();
  await expect(pending(page)).toBeVisible();
  await button(page, "Discard").click();
  await inDialog(page, "Discard").click();
  await expect(field(page, "Background")).toHaveValue(TEAL.panel);
  await expect(heading(page)).toBeFocused();

  await field(page, "Background").fill("#000000");
  await page.getByRole("link", { name: "Profile" }).click();
  await inDialog(page, "Discard").click();
  await expect(heading(page)).toHaveText("Profile");
  // The draft was only on that page.
  await page.goBack();
  await expect(field(page, "Background")).toHaveValue(TEAL.panel);
  expect(api.branding.changes).toEqual([]);
});

test("leave with changes while the branding can't be loaded", async ({ page, api }) => {
  api.branding.theme = THEME;
  await open(page);
  await field(page, "Background").fill("#000000");
  api.lock();
  await page.route("**/v1/domain/_branding", json("backend", 500));
  await page.evaluate(returnToPage);
  await expect(button(page, "Try again")).toBeVisible();
  // The last answer is still the last one after editing has locked.
  await expect(field(page, "Background")).toHaveValue("#000000");
  for (const control of [page.getByRole("link", { name: "Profile" }), button(page, "Sign out")]) {
    await control.click();
    await expect(dialog(page, "Discard your draft?")).toBeVisible();
    await inDialog(page, "Cancel").click();
    await expect(page).toHaveURL(PATH);
    await expect(control).toBeFocused();
  }
  await page.getByRole("link", { name: "Profile" }).click();
  await inDialog(page, "Discard").click();
  await expect(heading(page)).toHaveText("Profile");
});

for (const [name, leave] of [
  ["a link", (page: Page) => page.getByRole("link", { name: "Profile" })],
  ["signing out", (page: Page) => button(page, "Sign out")],
] as const) {
  test(`the access goes while the page asks about changes, after ${name}`, async ({
    page,
    api,
  }) => {
    api.branding.theme = THEME;
    await open(page);
    await field(page, "Background").fill("#000000");
    await leave(page).click();
    await expect(dialog(page, "Discard your draft?")).toBeVisible();
    const { readable } = api.directory;
    loseAccess(api);
    await page.evaluate(returnToPage);
    await expect(page.locator("main")).toContainText("You can't view the branding");
    await expect(dialog(page, "Discard your draft?")).toBeVisible();
    await inDialog(page, "Cancel").click();
    await expect(page).toHaveURL(PATH);
    await expect(main(page)).toContainText(KEPT_UNSEEN);
    // The page still asks, also while it can't show them.
    await leave(page).click();
    await inDialog(page, "Cancel").click();

    api.directory.readable = readable;
    api.branding.access = { view: true, change: true, remove: true };
    await page.evaluate(returnToPage);
    await expect(field(page, "Background")).toHaveValue("#000000");
    await expect(pending(page)).toBeVisible();
    await expect(dialog(page)).toHaveCount(0);
    await page.getByRole("link", { name: "Profile" }).click();
    await inDialog(page, "Discard").click();
    await expect(heading(page)).toHaveText("Profile");
  });
}

test("leave with changes through the menu of a phone", async ({ page, api }) => {
  api.branding.theme = THEME;
  await page.setViewportSize(NARROW);
  await open(page);
  await field(page, "Background").fill("#000000");
  const menu = page.locator("[data-slot=sheet-content]");
  for (const [role, name] of [
    ["link", "Profile"],
    ["button", "Sign out"],
  ] as const) {
    await button(page, "Open menu").click();
    await dialog(page).getByRole(role, { name, exact: true }).click();
    await expect(dialog(page, "Discard your draft?")).toBeVisible();
    await expect(dialog(page)).toHaveCount(1);
    await expect(inDialog(page, "Cancel")).toBeFocused();
    await expect(menu).toHaveCount(0);
    await inDialog(page, "Cancel").click();
    await expect(dialog(page)).toHaveCount(0);
    // The link and the button that the user pressed went with the menu.
    await expect(heading(page)).toBeFocused();
    await expect(field(page, "Background")).toHaveValue("#000000");
  }
});

test("changes come back after the branding could not be loaded", async ({ page, api }) => {
  api.branding.theme = THEME;
  await open(page);
  await field(page, "Background").fill("#000000");
  api.lock();
  const path = "**/v1/domain/_branding";
  await page.route(path, json("backend", 500));
  await page.evaluate(returnToPage);
  await expect(alert(page)).toContainText("The server couldn't complete the request.");
  await page.unroute(path);
  await button(page, "Try again").click();
  await expect(field(page, "Background")).toHaveValue("#000000");
  await expect(pending(page)).toBeVisible();
});

test.describe("resetting", () => {
  test.beforeEach(({ api }) => {
    api.branding.theme = THEME;
  });

  test("brings back the look of Kanidm", async ({ page, api }) => {
    await open(page);
    const before = api.branding.revision;
    await expect(sidebar(page)).toHaveCSS("background-color", PANEL);
    await button(page, "Reset branding").click();
    await expect(dialog(page, "Reset the branding?")).toContainText("You can't undo this.");
    await expect(dialog(page).getByRole("img", { name: "Kanidm's logo" })).toBeVisible();
    await expect(titleOf(page)).toBeFocused();
    await page.keyboard.press("Enter");
    await inDialog(page, "Cancel").click();
    await expect(button(page, "Reset branding")).toBeFocused();
    expect(api.branding.changes).toEqual([]);

    await button(page, "Reset branding").click();
    await inDialog(page, "Reset").click();
    await expect(toast(page, "Reset")).toBeVisible();
    expect(api.branding.changes).toEqual([{ base_revision: before, theme: null }]);
    await expect(sidebar(page)).toHaveCSS("background-color", STOCK);
    await expect(main(page)).toContainText("Kanidm's own colours are used.");
    await expect(button(page, "Reset branding")).toHaveCount(0);
    await expect(main(page)).not.toContainText(PUBLISHED);
  });

  test("brings back the image of the site", async ({ page, api }) => {
    api.site = (route) => json({ ...SITE, has_image: true, ...api.branding.site })(route);
    await open(page);
    await button(page, "Reset branding").click();
    await expect(dialog(page).getByRole("img", { name: "The image of the site" })).toHaveAttribute(
      "src",
      "/v1/site/image",
    );
  });

  test("is not confirmed", async ({ page, api }) => {
    await open(page);
    await button(page, "Reset branding").click();
    api.branding.answers.push(unreachable);
    await inDialog(page, "Reset").click();
    await expect(alert(page)).toHaveText(LOST);
    await expect(loadButton(page)).toBeFocused();
    await expectBlocked(page, ["Reset branding"]);
    await loadAgain(page);

    await button(page, "Reset branding").click();
    await expect(earlier(dialog(page))).toBeVisible();
    api.branding.theme = OTHER;
    await inDialog(page, "Reset").click();
    await expect(alert(page)).toHaveText(CONFLICT_AFTER);
    expect(api.branding.theme).toEqual(OTHER);
    await loadAgain(page);
    await expect(main(page)).toContainText("Kanidm's own colours are used.");

    await button(page, "Reset branding").click();
    api.branding.answers.push((route) => {
      api.branding.theme = null;
      return unreachable(route);
    });
    await inDialog(page, "Reset").click();
    await loadAgain(page);
    await expect(main(page)).toContainText("Nothing is published on the server that answered.");
    await expect(main(page)).toContainText(
      "The server didn't confirm 2 earlier requests. Each of them may have taken effect, or may still.",
    );
    await expect(button(page, "Export")).toHaveCount(0);
    await expect(button(page, "Reset branding")).toHaveCount(0);
  });
});

test.describe("resetting with changes", () => {
  test.beforeEach(({ api }) => {
    api.branding.theme = THEME;
  });

  const KEPT = "It stays on this page.";
  const DARK: Theme = { ...THEME, palette: { ...TEAL, panel: "#000000" } };

  test("says that they stay", async ({ page, api }) => {
    await open(page);
    await button(page, "Reset branding").click();
    await expect(fact(page, "Address")).toHaveText(new URL(page.url()).origin);
    await expect(fact(page, "Your draft")).toHaveCount(0);
    await inDialog(page, "Cancel").click();
    await field(page, "Background").fill("#000000");
    await button(page, "Reset branding").click();
    await expect(fact(page, "Your draft")).toHaveText(KEPT);
    await inDialog(page, "Reset").click();
    await expect(toast(page, "Reset")).toBeVisible();
    expect(api.branding.theme).toBeNull();
    await expect(main(page)).toContainText("Nothing is published on the server that answered.");
    await expect(field(page, "Background")).toHaveValue("#000000");
    await expect(pending(page)).toHaveText(
      "Draft differs from the last loadcolours, 6 images, layout",
    );
    await button(page, "Publish").click();
    await inDialog(page, "Publish").click();
    await expect(main(page)).toContainText(PUBLISHED);
    expect(api.branding.theme).toEqual(DARK);
  });

  test("keeps an import that the server has for a while", async ({ page, api }) => {
    await open(page);
    await button(page, "Reset branding").click();
    api.branding.answers.push(unreachable);
    await inDialog(page, "Reset").click();
    await expect(alert(page)).toHaveText(LOST);
    const imported: Theme = { format: 1, layout: "split", surface: "paper" };
    await button(page, "Import").click();
    await choose(page, "branding.json", asFile(imported), "application/json");
    await inDialog(page, "Use this file").click();
    await expect(pending(page)).toBeVisible();
    // Somebody else publishes the same.
    api.branding.theme = imported;
    await page.evaluate(returnToPage);
    await expect(matching(page)).toHaveText(MATCHES);
    // The page still has it, so the user must not lose it without knowing.
    await page.getByRole("link", { name: "Profile" }).click();
    await expect(dialog(page, "Discard your draft?")).toBeVisible();
    await inDialog(page, "Cancel").click();
    // The reset takes effect only now.
    api.branding.theme = null;
    await loadAgain(page);
    await expect(pending(page)).toHaveText(
      "Draft differs from the last loadlayout. Not shown for now: background of the pictures",
    );
    await button(page, "Publish").click();
    await inDialog(page, "Publish").click();
    await expect(main(page)).toContainText(PUBLISHED);
    expect(api.branding.theme).toEqual(imported);
  });
});

test.describe("one answer at a time", () => {
  test.beforeEach(({ api }) => {
    api.branding.theme = THEME;
  });

  /** Publishes something without an answer, so that the user has to load the branding. */
  const lose = async (page: Page, api: MockApi) => {
    await field(page, "Background").fill("#000000");
    await button(page, "Publish").click();
    api.branding.answers.push(unreachable);
    await inDialog(page, "Publish").click();
    await expect(alert(page)).toHaveText(LOST);
  };

  test("another one takes the place of what the user has loaded", async ({ page, api }) => {
    // A change on another page that has no answer yet.
    const answerOther = await hold(page, "**/scim/v1/Entry", json("backend", 500));
    await page.goto("/ui/settings");
    await button(page, "Turn on").click();
    const isSent = page.waitForRequest("**/scim/v1/Entry");
    await inDialog(page, "Turn on").click();
    await isSent;
    await page.evaluate((path) => window.history.pushState(null, "", path), PATH);
    await expect(tab(page, "Colours")).toBeVisible();
    await lose(page, api);
    await expect(loadButton(page)).toBeEnabled();

    const reads: ReturnType<typeof held>[] = [];
    await page.route(ADDRESS, async (route) => {
      const read = held();
      reads.push(read);
      await read.isReady;
      // The page does not wait for the first one any more.
      await route.fallback().catch(() => null);
    });
    await loadButton(page).click();
    await expect.poll(() => reads.length).toBe(1);
    answerOther();
    await expect.poll(() => reads.length).toBe(2);
    api.branding.theme = OTHER;
    const { revision } = api.branding;
    reads.forEach(({ finish }) => finish());
    await expect(main(page)).toContainText(`${revision.slice(0, 4)} ${revision.slice(4, 8)}`);
    await expect(loadButton(page)).toBeEnabled();
    await expect(alert(page)).toHaveText(LOST);
    await expect(toast(page, "Loaded")).toHaveCount(0);
    await expectBlocked(page);

    await page.unroute(ADDRESS);
    await loadAgain(page);
    await button(page, "Publish").click();
    await inDialog(page, "Publish").click();
    await expect.poll(() => api.branding.changes.length).toBe(2);
    expect(api.branding.changes[1]).toMatchObject({ base_revision: revision });
  });

  test("every request without an answer stays known", async ({ page, api }) => {
    const ids = ["11111111-aaaa-4000-8000-000000000001", "11111111-aaaa-4000-8000-000000000002"];
    const answer = (id: string) => (route: Route) =>
      route.fulfill({ status: 500, json: "backend", headers: { "X-KANIDM-OPID": id } });
    await open(page);
    await field(page, "Background").fill("#000000");
    for (const [index, next] of [
      answer(ids[0] ?? ""),
      unreachable,
      answer(ids[1] ?? ""),
    ].entries()) {
      api.branding.answers.push(next);
      await button(page, "Publish").click();
      await inDialog(page, "Publish").click();
      await expect(alert(page)).toBeVisible();
      // The alert has all of them, and says once what to do with them.
      await expect(alert(page).getByText(ids[0] ?? "")).toHaveCount(1);
      await expect(main(page).getByText(ids[0] ?? "")).toHaveCount(1);
      await expect(main(page).getByText("If it keeps happening")).toHaveCount(1);
      if (index < 2) {
        await loadAgain(page);
      }
    }
    await expect(alert(page)).toContainText(ids[1] ?? "");
    await expect(alert(page)).toContainText("The server didn't confirm 2 earlier requests.");
    await checkAccessibility(page);
    // What fails next has its own, which goes with the others.
    await page.route(ADDRESS, json("backend", 500));
    await loadButton(page).click();
    await expect(alert(page)).toContainText(
      `these operation IDs:${[...ids, OPERATION_ID].join("")}Load`,
    );
    await expect(main(page).getByText("If it keeps happening")).toHaveCount(1);
    await expect(loadButton(page)).toBeEnabled();
    await page.unroute(ADDRESS);
    await loadAgain(page);
    const note = `The server didn't confirm 3 earlier requests. Each of them may have taken effect, or may still. If it keeps happening, give your administrator these operation IDs:${ids.join("")}`;
    await expect(main(page)).toContainText(note);
    for (const opener of ["Publish", "Reset branding"]) {
      await button(page, opener).click();
      await expect(dialog(page)).toContainText(note);
      await checkAccessibility(page);
      await inDialog(page, "Cancel").click();
    }
    // It is about what this page has sent.
    await page.getByRole("link", { name: "Profile" }).click();
    await inDialog(page, "Discard").click();
    await expect(heading(page)).toHaveText("Profile");
    await page.goBack();
    await expect(tab(page, "Colours")).toBeVisible();
    await expect(main(page)).not.toContainText("The server didn't confirm");
  });

  for (const [name, refuse] of [
    [
      "by the branding",
      async (page: Page) => {
        await page.route(ADDRESS, json("accessdenied", 403));
        await loadButton(page).click();
      },
    ],
    [
      "by the settings",
      async (page: Page, api: MockApi) => {
        loseAccess(api);
        // This alone would keep what had loaded.
        await page.route(ADDRESS, json("backend", 500));
        await page.evaluate(returnToPage);
      },
    ],
  ] as const) {
    test(`nothing from before a refusal comes back after editing locks, ${name}`, async ({
      page,
      api,
    }) => {
      api.lock();
      await open(page);
      await expect(field(page, "Background")).toHaveValue(TEAL.panel);
      api.unlock();
      await page.evaluate(returnToPage);
      await expect(main(page)).toContainText("Version on the server that answered");
      await lose(page, api);
      const { readable } = api.directory;
      await refuse(page, api);
      await expect(main(page)).toContainText("You can't view the branding");

      // Editing locks again, which is how the page knew the branding first.
      await page.unroute(ADDRESS);
      const { isReady, finish } = held();
      await page.route(ADDRESS, async (route) => {
        await isReady;
        await route.fallback();
      });
      api.directory.readable = readable;
      api.branding.access = { view: true, change: true, remove: true };
      api.branding.theme = OTHER;
      api.lock();
      await page.evaluate(returnToPage);
      await expect(main(page)).not.toContainText("You can't view the branding");
      await page.waitForTimeout(300);
      await expect(tab(page, "Colours")).toHaveCount(0);
      await expect(main(page)).not.toContainText("Version on the server");
      // The user still has to know that.
      await expect(earlier(page)).toBeVisible();
      finish();
      await expect(tab(page, "Colours")).toBeVisible();
      await expect(alert(page)).toHaveText(LOST);
      await expect(earlier(page)).toHaveCount(0);
      // The draft is now compared with what has just loaded, and nothing else.
      await expect(field(page, "Background")).toHaveValue("#000000");
      await expect(pending(page)).toContainText("colours, 6 images");
      await button(page, "Discard").click();
      await inDialog(page, "Discard").click();
      await expect(button(page, "Choose colours")).toBeVisible();
    });
  }

  test("a request without an answer is known while the access comes back", async ({
    page,
    api,
  }) => {
    await open(page);
    await field(page, "Background").fill("#000000");
    await button(page, "Publish").click();
    api.branding.answers.push(json("backend", 500));
    await inDialog(page, "Publish").click();
    await expect(alert(page)).toContainText(REPORT);
    const { readable } = api.directory;
    loseAccess(api);
    await page.evaluate(returnToPage);
    await expect(main(page)).toContainText("You can't view the branding");
    await expect(main(page)).toContainText(`${EARLIER} ${REPORT}`);

    const { isReady, finish } = held();
    await page.route(ADDRESS, async (route) => {
      await isReady;
      await json("backend", 500)(route);
    });
    api.directory.readable = readable;
    api.branding.access = { view: true, change: true, remove: true };
    await page.evaluate(returnToPage);
    await expect(main(page)).toContainText("Loading");
    await expect(main(page)).toContainText(`${EARLIER} ${REPORT}`);
    finish();
    await expect(button(page, "Try again")).toBeVisible();
    await expect(main(page)).toContainText(`${EARLIER} ${REPORT}`);
    await checkAccessibility(page);
    await page.unroute(ADDRESS);
    await button(page, "Try again").click();
    await expect(alert(page)).toContainText("The server didn't confirm your last request");
    await expect(earlier(page)).toHaveCount(0);
  });

  test("resetting, and the user can't publish any more", async ({ page, api }) => {
    await open(page);
    await field(page, "Background").fill("#000000");
    await button(page, "Reset branding").click();
    await expect(fact(page, "Your draft")).toHaveText("It stays on this page.");
    api.directory.changeable = [];
    api.directory.removable = [BRANDING];
    api.branding.access.change = false;
    const finish = await hold(page, ADDRESS);
    await page.evaluate(returnToPage);
    await expect(page.locator("main")).toContainText(CANNOT_PUBLISH);
    await expect(inDialog(page, "Reset")).toBeDisabled();
    finish();
    await expect(dialog(page)).not.toContainText("This account can't");
    await inDialog(page, "Reset").click();
    await expect(toast(page, "Reset")).toBeVisible();
    // What the dialog has said about the draft is still so.
    await expect(pending(page)).toBeVisible();
    await expect(main(page)).toContainText(`${CANNOT_PUBLISH} ${KEPT_SHOWN}`);
    await expect(button(page, "Export draft")).toBeVisible();
    expect(api.branding.changes).toHaveLength(1);
  });

  test("and other branding while the user confirms the next one", async ({ page, api }) => {
    await open(page);
    await field(page, "Background").fill("#000000");
    await button(page, "Publish").click();
    api.branding.answers.push(json("backend", 500));
    await inDialog(page, "Publish").click();
    await loadAgain(page);
    await button(page, "Publish").click();
    await expect(inDialog(page, "Publish")).toBeEnabled();
    api.branding.theme = OTHER;
    await page.evaluate(returnToPage);
    await expect(dialog(page)).toContainText(STALE);
    await expect(dialog(page)).toContainText(`${EARLIER} ${REPORT}`);
    await checkAccessibility(page);
  });

  for (const isLocked of [false, true]) {
    test(`the session has to be checked, and editing ${isLocked ? "has locked" : "is still unlocked"}`, async ({
      page,
      api,
    }) => {
      await page.clock.install();
      await open(page);
      await field(page, "Background").fill("#000000");
      await button(page, "Publish").click();
      await expect(inDialog(page, "Publish")).toBeEnabled();
      // Nothing that loads every minute is about the branding.
      const finish = await hold(page, SESSION, json("backend", 500));
      const isChecking = page.waitForRequest(SESSION);
      await page.clock.runFor(61_000);
      await isChecking;
      await page.waitForTimeout(300);
      await expect(inDialog(page, "Publish")).toBeDisabled();
      await inDialog(page, "Publish").click({ force: true });
      finish();
      await expect(dialog(page)).toContainText(NO_ACCESS);
      await expect(inDialog(page, "Publish")).toBeDisabled();
      await inDialog(page, "Publish").click({ force: true });
      expect(api.branding.changes).toEqual([]);

      await page.unroute(SESSION);
      if (isLocked) {
        api.lock();
      }
      await inDialog(page, "Try again").click();
      await expect(dialog(page)).not.toContainText(NO_ACCESS);
      if (isLocked) {
        await expect(dialog(page)).toContainText("Editing has locked again.");
        await inDialog(page, "Publish").click();
        await button(dialog(page, "Unlock editing"), "Not now").click();
        await inDialog(page, "Cancel").click();
        await expect(field(page, "Background")).toHaveValue("#000000");
        expect(api.branding.changes).toEqual([]);
      } else {
        await inDialog(page, "Publish").click();
        await expect(main(page)).toContainText(PUBLISHED);
      }
    });
  }

  for (const status of [401, 403]) {
    test(`nothing can be sent before the session is checked after ${status}`, async ({
      page,
      api,
    }) => {
      await open(page);
      await field(page, "Background").fill("#000000");
      await button(page, "Publish").click();
      const finish = await hold(page, SESSION, json("backend", 500));
      api.branding.answers.push(json("sessionexpired", status));
      await inDialog(page, "Publish").click();
      if (status === 401) {
        // Everything else has loaded by then.
        await expect(alert(page)).toBeVisible();
        await page.waitForTimeout(300);
        await expect(inDialog(page, "Publish")).toBeDisabled();
        await inDialog(page, "Publish").click({ force: true });
      }
      finish();
      await expect(dialog(page)).toContainText(NO_ACCESS);
      await expect(inDialog(page, "Publish")).toBeDisabled();
      await inDialog(page, "Publish").click({ force: true });
      expect(api.branding.changes).toHaveLength(1);
      await page.unroute(SESSION);
      await inDialog(page, "Try again").click();
      await inDialog(page, "Publish").click();
      await expect(main(page)).toContainText(PUBLISHED);
      expect(api.branding.changes).toHaveLength(2);
    });
  }

  test("the same again while the user chooses a picture", async ({ page, api }) => {
    await open(page);
    await button(page, "Reset branding").click();
    api.branding.answers.push(unreachable);
    await inDialog(page, "Reset").click();
    await expect(alert(page)).toHaveText(LOST);
    await tab(page, "Images").click();
    const { isReady, finish } = held();
    await page.route(ADDRESS, async (route) => {
      await isReady;
      await route.fallback();
    });
    await loadButton(page).click();
    await button(page, "Change the logo").click();
    finish();
    // The dialog hides this from `toast`.
    await expect(page.locator("output", { hasText: /^Loaded$/ })).toBeVisible();
    await expect(dialog(page).locator(":focus")).toHaveCount(1);
    await expect(dialog(page)).not.toContainText("This page has loaded other branding");
    await inDialog(page, "Cancel").click();
    await expect(loadButton(page)).toHaveCount(0);
  });
});

for (const [width, height] of [
  [390, 844],
  [1280, 800],
  [320, 480],
] as const) {
  test(`what the user confirms begins at the top at ${width} by ${height}`, async ({
    page,
    api,
  }) => {
    await page.setViewportSize({ width, height });
    api.branding.theme = THEME;
    await open(page);
    await field(page, "Background").fill("#000000");
    await tab(page, "Images").click();
    await button(page, "Remove the small logo").click();
    for (const [opener, action] of [
      ["Publish", "Publish"],
      ["Reset branding", "Reset"],
    ] as const) {
      await button(page, opener).click();
      await expect(titleOf(page)).toBeFocused();
      await expect(titleOf(page)).toBeInViewport({ ratio: 1 });
      const top = () => dialog(page).evaluate((element) => element.getBoundingClientRect().top);
      expect(await top()).toBeGreaterThanOrEqual(0);
      const order = ["Cancel", action];
      if (action === "Publish") {
        await expect(dialog(page).getByRole("figure").first()).toBeInViewport();
        order.unshift(
          "Sign-in page",
          "Password step",
          "Applications",
          "Recovery page",
          "Goodbye page",
        );
      }
      // The focus goes around, and stays inside of the dialog.
      for (const name of [...order, ...order]) {
        await page.keyboard.press("Tab");
        await expect(inDialog(page, name)).toBeFocused();
      }
      for (const name of [...order, ...order].toReversed().slice(1)) {
        await page.keyboard.press("Shift+Tab");
        await expect(inDialog(page, name)).toBeFocused();
      }
      await inDialog(page, action).focus();
      await expectInside(inDialog(page, action), dialog(page));

      // What the user has to do next is on the screen.
      api.branding.answers.push(unreachable);
      await page.keyboard.press("Enter");
      await expect(loadButton(page)).toBeFocused();
      await expect(loadButton(page)).toBeInViewport({ ratio: 1 });
      await loadAgain(page);
    }
  });
}

test("other branding loads while the user chooses a picture", async ({ page, api }) => {
  const NOTE =
    "This page has loaded other branding since you opened this dialog. Your picture goes into that.";
  api.branding.theme = THEME;
  await open(page);
  await tab(page, "Images").click();
  await button(page, "Change the logo").click();
  await choose(page, "logo.png", LOGO);
  await page.evaluate(returnToPage);
  await expect(alert(page)).toHaveCount(0);
  // Screen readers only announce what changes in something that was there before.
  const region = dialog(page).locator("output:empty");
  await expect(region).toHaveCount(1);
  await region.evaluate((element) => element.setAttribute("data-before", ""));
  api.branding.theme = OTHER;
  await page.evaluate(returnToPage);
  const note = dialog(page).getByRole("status").filter({ hasText: NOTE });
  await expect(note).toBeVisible();
  await expect(note).toHaveAttribute("data-before");
  await expect(alert(page)).toHaveCount(0);
  await expect(dialog(page, "Add the logo")).toContainText("logo.png");
  await checkAccessibility(page);
  await inDialog(page, "Use this file").click();
  await expect(pending(page)).toHaveText("Draft differs from the last loadlogo");
  await button(page, "Change the logo").click();
  await expect(dialog(page)).toBeVisible();
  await expect(note).toHaveCount(0);
});

test.describe("access that changes while a dialog is open", () => {
  for (const [name, opener, file, type] of [
    ["importing", "Import", asFile(OTHER), "application/json"],
    ["a picture", "Change the logo", LOGO, "image/png"],
  ] as const) {
    test(name, async ({ page, api }) => {
      api.branding.theme = THEME;
      await open(page);
      await tab(page, "Images").click();
      await button(page, opener).click();
      await choose(page, "chosen", file, type);
      await expect(dialog(page)).toContainText("chosen");
      // The user can still look at the branding, and what they have chosen is theirs.
      const { changeable, readable } = api.directory;
      api.directory.changeable = [];
      await page.evaluate(returnToPage);
      await expect(page.locator("main")).toContainText(CANNOT);
      await expect(dialog(page)).toContainText("chosen");
      // They can't see what it would go into any more.
      loseAccess(api);
      await page.evaluate(returnToPage);
      await expect(main(page)).toContainText("You can't view the branding");
      await expect(dialog(page)).toHaveCount(0);
      await expect(main(page)).not.toContainText(KEPT_UNSEEN);
      // Nothing of the file comes back together with the access.
      api.directory.changeable = changeable;
      api.directory.readable = readable;
      api.branding.access = { view: true, change: true, remove: true };
      await page.evaluate(returnToPage);
      await expect(tab(page, "Colours")).toBeVisible();
      await expect(dialog(page)).toHaveCount(0);
      await expect(pending(page)).toHaveCount(0);
      await tab(page, "Images").click();
      await button(page, opener).click();
      await expect(dialog(page)).toContainText("No file chosen");
    });
  }

  for (const [name, action, title, cannot] of [
    ["publishing", "Publish", "Publish this branding?", CANNOT_PUBLISH],
    ["resetting", "Reset", "Reset the branding?", CANNOT_RESET],
  ] as const) {
    test(name, async ({ page, api }) => {
      await page.clock.install();
      api.branding.theme = THEME;
      await open(page);
      await field(page, "Background").fill("#000000");
      await button(page, action === "Reset" ? "Reset branding" : action).click();
      await lock(page, api);

      // Editing is unlocked again, but not what the user may do with it.
      const answer = await hold(page, ACCESS);
      api.directory.changeable = [];
      await inDialog(page, action).click();
      await unlock(page);
      await expect(dialog(page, title)).not.toContainText("Editing has locked again.");
      await expect(inDialog(page, action)).toBeDisabled();
      await inDialog(page, action).click({ force: true });
      answer();
      await expect(dialog(page, title)).toContainText(cannot);
      await expect(inDialog(page, action)).toBeDisabled();
      await inDialog(page, action).click({ force: true });
      await checkAccessibility(page);
      await inDialog(page, "Cancel").click();
      await expect(main(page)).not.toContainText("The server didn't accept your last request.");
      await expect(main(page)).toContainText(`${CANNOT} ${KEPT_SHOWN}`);
      await expect(pending(page)).toBeVisible();
      expect(api.branding.changes).toEqual([]);
      expect(api.branding.theme).toEqual(THEME);
    });
  }

  for (const [action, title, cannot] of [
    ["Publish", "Publish this branding?", CANNOT_PUBLISH],
    ["Reset", "Reset the branding?", CANNOT_RESET],
  ] as const) {
    test(`without unlocking again, ${action}`, async ({ page, api }) => {
      api.branding.theme = THEME;
      await open(page);
      await field(page, "Background").fill("#000000");
      await button(page, action === "Reset" ? "Reset branding" : action).click();
      await expect(inDialog(page, action)).toBeEnabled();

      // The session stays the same, and the page still has the earlier answer.
      const access = ACCESS;
      const fail = await hold(page, access, json("backend", 500));
      const finish = await hold(page, ADDRESS);
      api.directory.changeable = [];
      await page.evaluate(returnToPage);
      await expect(inDialog(page, action)).toBeDisabled();
      await inDialog(page, action).click({ force: true });
      fail();
      await expect(dialog(page, title)).toContainText(
        "Couldn't find out whether you can still change the branding.",
      );
      await expect(inDialog(page, action)).toBeDisabled();
      await inDialog(page, action).click({ force: true });
      const width = (await inDialog(page, "Try again").boundingBox())?.width;
      expect(width).toBeLessThan(120);
      await page.unroute(access);
      await inDialog(page, "Try again").click();
      await expect(dialog(page, title)).toContainText(cannot);
      await expect(inDialog(page, action)).toBeDisabled();
      await inDialog(page, action).click({ force: true });
      finish();
      await page.waitForTimeout(300);
      await expect(inDialog(page, action)).toBeDisabled();
      expect(api.branding.changes).toEqual([]);

      // It is about the same branding and the same draft, so the user can still confirm it.
      api.directory.changeable = [BRANDING];
      await page.evaluate(returnToPage);
      await expect(inDialog(page, action)).toBeEnabled();
      await expect(dialog(page)).not.toContainText(cannot);
      await inDialog(page, "Cancel").click();
      await expect(field(page, "Background")).toHaveValue("#000000");
      expect(api.branding.changes).toEqual([]);
    });
  }

  test("and can't be loaded", async ({ page, api }) => {
    await page.clock.install();
    api.branding.theme = THEME;
    await open(page);
    await field(page, "Background").fill("#000000");
    await button(page, "Publish").click();
    await lock(page, api);
    const access = ACCESS;
    await page.route(access, json("backend", 500));
    await inDialog(page, "Publish").click();
    await unlock(page);
    await expect(alert(page)).toContainText(
      "Couldn't find out whether you can still change the branding.",
    );
    await expect(inDialog(page, "Publish")).toBeDisabled();
    await page.unroute(access);
    await inDialog(page, "Try again").click();
    await expect(inDialog(page, "Try again")).toHaveCount(0);
    await expect(titleOf(page)).toBeFocused();
    await inDialog(page, "Publish").click();
    await expect(main(page)).toContainText(PUBLISHED);
  });

  for (const [action, opener] of [
    ["Publish", "Publish"],
    ["Reset", "Reset branding"],
  ] as const) {
    for (const [width, height] of [
      [390, 844],
      [1280, 800],
    ] as const) {
      test(`and the user presses Enter twice, ${action}, at ${width} by ${height}`, async ({
        page,
        api,
      }) => {
        await page.clock.install();
        await page.setViewportSize({ width, height });
        api.branding.theme = THEME;
        await open(page);
        await field(page, "Background").fill("#000000");
        await button(page, opener).click();
        const access = "**/v1/self/_administration";
        await page.route(access, json("backend", 500));
        await page.clock.runFor(61_000);
        await expect(inDialog(page, "Try again")).toBeVisible();
        await page.unroute(access);
        await inDialog(page, "Try again").focus();
        await page.keyboard.press("Enter");
        await page.keyboard.press("Enter");
        await expect(inDialog(page, "Try again")).toHaveCount(0);
        await expect(inDialog(page, action)).toBeEnabled();
        await page.keyboard.press("Enter");
        await expect(titleOf(page)).toBeFocused();
        await expect(titleOf(page)).toBeInViewport({ ratio: 1 });
        await expect(dialog(page)).toBeVisible();
        expect(api.branding.changes).toEqual([]);
      });
    }

    test(`and only what the user can administer is loaded again, ${action}`, async ({
      page,
      api,
    }) => {
      await page.clock.install();
      api.branding.theme = THEME;
      await open(page);
      await field(page, "Background").fill("#000000");
      await button(page, opener).click();
      await expect(inDialog(page, action)).toBeEnabled();
      // This is the only part that loads again every minute.
      const administration = "**/v1/self/_administration";
      let others = 0;
      page.on("request", (request) => {
        others += request.url().includes("extAccessCheck") ? 1 : 0;
      });
      let fail = () => {};
      const isReady = new Promise<void>((resolve) => {
        fail = resolve;
      });
      await page.route(administration, async (route) => {
        await isReady;
        await json("backend", 500)(route);
      });
      await page.clock.runFor(61_000);
      await expect(inDialog(page, action)).toBeDisabled();
      await inDialog(page, action).click({ force: true });
      fail();
      await expect(alert(page)).toContainText("Couldn't find out whether you can still change");
      await expect(inDialog(page, action)).toBeDisabled();
      expect(others).toBe(0);
      await page.unroute(administration);
      await inDialog(page, "Try again").click();
      await expect(inDialog(page, action)).toBeEnabled();
      expect(api.branding.changes).toEqual([]);
    });
  }
});

for (const [name, isLocked, hasFailed] of [
  ["has locked", true, false],
  ["has locked, as it could not find out", true, true],
  ["is still unlocked", false, false],
] as const) {
  test(`the page knows that nothing is permitted before it knows that editing ${name}`, async ({
    page,
    api,
  }) => {
    api.branding.theme = THEME;
    await open(page);
    await field(page, "Background").fill("#000000");
    await button(page, "Publish").click();
    const finish = await hold(page, SESSION, hasFailed ? json("backend", 500) : undefined);
    if (isLocked) {
      api.lock();
    } else {
      api.directory.changeable = [];
    }
    const isKnown = page.waitForResponse(ACCESS);
    await page.evaluate(returnToPage);
    await isKnown;
    await page.waitForTimeout(300);
    await expect(inDialog(page, "Publish")).toBeDisabled();
    finish();
    if (hasFailed) {
      await expect(dialog(page)).toContainText(NO_ACCESS);
      await expect(inDialog(page, "Publish")).toBeDisabled();
      await page.unroute(SESSION);
      await inDialog(page, "Try again").click();
    }
    if (isLocked) {
      await expect(dialog(page)).toContainText("Editing has locked again.");
      await inDialog(page, "Publish").click();
      await unlock(page);
      await inDialog(page, "Publish").click();
      await expect(main(page)).toContainText(PUBLISHED);
    } else {
      await expect(dialog(page)).toContainText(CANNOT_PUBLISH);
      await expect(inDialog(page, "Publish")).toBeDisabled();
      await inDialog(page, "Cancel").click();
      await expect(pending(page)).toBeVisible();
      expect(api.branding.changes).toEqual([]);
    }
  });
}

test.describe("access never takes the draft away", () => {
  const begin = async (page: Page, api: MockApi, opener?: string) => {
    await page.clock.install();
    api.branding.theme = THEME;
    await open(page);
    await field(page, "Background").fill("#000000");
    if (opener) {
      await button(page, opener).click();
      await expect(dialog(page)).toBeVisible();
    }
  };
  /** Everything loads again, also what only does after a minute. */
  const loadAll = async (page: Page) => {
    await page.clock.runFor(61_000);
    await page.evaluate(returnToPage);
  };
  const expectPublished = async (page: Page, api: MockApi) => {
    await inDialog(page, "Publish").click();
    await expect(main(page)).toContainText(PUBLISHED);
    expect(api.branding.changes).toHaveLength(1);
    expect(api.branding.theme?.palette?.panel).toBe("#000000");
  };

  test("if a check of the session fails after one that had succeeded", async ({ page, api }) => {
    await begin(page, api, "Publish");
    const { changeable } = api.directory;
    const finish = await hold(page, ADMINISTRATION);
    const isAsked = page.waitForRequest(ADMINISTRATION);
    await page.clock.runFor(61_000);
    await isAsked;
    // The first check succeeds, and the user can't change anything.
    api.directory.changeable = [];
    const isChecked = Promise.all([page.waitForResponse(SESSION), page.waitForResponse(ACCESS)]);
    await page.evaluate(returnToPage);
    await isChecked;
    await expect(dialog(page)).toContainText(CANNOT_PUBLISH);
    // The next one fails, and so does what the user can do.
    await page.route(SESSION, json("backend", 500));
    await page.route(ACCESS, json("backend", 500));
    const hasFailed = Promise.all([page.waitForResponse(SESSION), page.waitForResponse(ACCESS)]);
    await page.evaluate(returnToPage);
    await hasFailed;
    finish();
    await expect(dialog(page)).toContainText(NO_ACCESS);
    await expect(inDialog(page, "Publish")).toBeDisabled();
    await page.waitForTimeout(300);
    await inDialog(page, "Publish").click({ force: true });
    await expect(dialog(page)).toContainText("Colours: background");
    await expect(page.locator("main")).toContainText("Draft differs from the last load");
    expect(api.branding.changes).toEqual([]);

    await page.unroute(SESSION);
    await page.unroute(ACCESS);
    api.directory.changeable = changeable;
    await inDialog(page, "Try again").click();
    await expectPublished(page, api);
  });

  for (const status of [403, 404]) {
    test(`if what the user can administer is refused with ${status}`, async ({ page, api }) => {
      await begin(page, api, "Publish");
      await page.route(ADMINISTRATION, json("accessdenied", status));
      await page.clock.runFor(61_000);
      await expect(dialog(page)).toContainText(NO_ACCESS);
      await expect(inDialog(page, "Publish")).toBeDisabled();
      await inDialog(page, "Publish").click({ force: true });
      await inDialog(page, "Cancel").click();
      // That is no answer about the branding, which is still there.
      await expect(main(page)).not.toContainText("You can't view the branding");
      await expect(main(page)).toContainText("Version on the server that answered");
      await expect(field(page, "Background")).toHaveValue("#000000");
      await expect(alert(page)).toContainText(NO_ACCESS);
      await checkAccessibility(page);
      expect(api.branding.changes).toEqual([]);

      await page.unroute(ADMINISTRATION);
      await button(page, "Try again").click();
      await expect(alert(page)).toHaveCount(0);
      await button(page, "Publish").click();
      await expectPublished(page, api);
    });
  }

  for (const [name, address, statuses] of [
    ["the session", SESSION, [500, null]],
    ["what the user can administer", ADMINISTRATION, [500, null]],
    ["what the user can do", ACCESS, [403, 404, 500, null]],
    ["the branding", ADDRESS, [403, 404, 500, null]],
  ] as const) {
    for (const status of statuses) {
      test(`if loading ${name} ends with ${status ?? "no answer"}`, async ({ page, api }) => {
        await begin(page, api, "Publish");
        await page.route(address, status ? json("accessdenied", status) : unreachable);
        const isRefused = status === 403 || status === 404;
        await loadAll(page);
        // Without an answer, the client tries again after a second.
        await page.waitForTimeout(100);
        await page.clock.runFor(2000);
        if (isRefused) {
          await expect(main(page)).toContainText("You can't view the branding");
          await expect(main(page)).toContainText(KEPT_UNSEEN);
          await expect(main(page)).not.toContainText("#000000");
          await expect(dialog(page)).toHaveCount(0);
        } else {
          await expect(dialog(page)).toContainText(address === ADDRESS ? NO_BRANDING : NO_ACCESS);
          await expect(inDialog(page, "Publish")).toBeDisabled();
          await inDialog(page, "Publish").click({ force: true });
        }
        expect(api.branding.changes).toEqual([]);

        await page.unroute(address);
        await loadAll(page);
        if (isRefused) {
          await expect(field(page, "Background")).toHaveValue("#000000");
          await button(page, "Publish").click();
        }
        await expect(inDialog(page, "Publish")).toBeEnabled();
        await expectPublished(page, api);
      });
    }
  }

  for (const isLocked of [true, false]) {
    const why = isLocked ? "editing has locked" : "the user has lost that";
    test(`if nothing is permitted, as ${why}`, async ({ page, api }) => {
      await begin(page, api);
      const finish = await hold(page, SESSION);
      const { changeable } = api.directory;
      if (isLocked) {
        api.lock();
      } else {
        api.directory.changeable = [];
      }
      await page.evaluate(returnToPage);
      // The page does not know why yet. It only says what the user can't do for now.
      await expect(main(page)).toContainText(`${CANNOT} ${KEPT_SHOWN}`);
      await expect(main(page)).toContainText("#000000");
      await expect(pending(page)).toBeVisible();
      for (const name of ["Publish", "Reset branding", "Import"]) {
        await expect(button(page, name)).toHaveCount(0);
      }
      await expect(button(page, "Export")).toBeVisible();
      await expect(field(page, "Background")).toHaveCount(0);
      await checkAccessibility(page);
      finish();
      if (isLocked) {
        await expect(button(page, "Unlock editing")).toBeVisible();
        await expect(main(page)).not.toContainText(CANNOT);
      } else {
        await page.waitForTimeout(300);
        await expect(main(page)).toContainText(CANNOT);
        api.directory.changeable = changeable;
        await page.evaluate(returnToPage);
      }
      await expect(field(page, "Background")).toHaveValue("#000000");
      await button(page, "Publish").click();
      if (isLocked) {
        await unlock(page);
      }
      await expectPublished(page, api);
    });
  }

  test("and the user can export or discard it", async ({ page, api }) => {
    await begin(page, api);
    await expect(button(page, "Export draft")).toHaveCount(0);
    const { changeable } = api.directory;
    for (const [background, text] of [
      ["#000000", "Exported your draft"],
      [
        "#FFFFFF",
        "Exported your draft. Before it can be imported, its colours or greeting have to be corrected in the file.",
      ],
    ] as const) {
      await field(page, "Background").fill(background);
      api.directory.changeable = [];
      await page.evaluate(returnToPage);
      const [file] = await Promise.all([
        page.waitForEvent("download"),
        button(page, "Export draft").click(),
      ]);
      expect(file.suggestedFilename()).toBe("localhost-branding-draft.json");
      const theme: unknown = JSON.parse(await readFile(await file.path(), "utf8"));
      expect(theme).toEqual({ ...THEME, palette: { ...TEAL, panel: background } });
      await expect(toast(page, text)).toBeVisible();
      for (const size of [
        { width: 1280, height: 720 },
        { width: 360, height: 640 },
      ]) {
        await page.setViewportSize(size);
        const [over, under] = await Promise.all([
          toast(page, text).locator("span").boundingBox(),
          main(page).locator("[data-bottom-bar]").boundingBox(),
        ]);
        expect((over?.y ?? 0) + (over?.height ?? 0)).toBeLessThanOrEqual(under?.y ?? 0);
      }
      await page.setViewportSize({ width: 1280, height: 720 });
      // The user can't correct that now.
      await expect(main(page)).not.toContainText("before you publish");
      api.directory.changeable = changeable;
      await page.evaluate(returnToPage);
      await expect(button(page, "Export draft")).toHaveCount(0);
    }
    api.directory.changeable = [];
    await page.evaluate(returnToPage);
    await expect(main(page)).toContainText(CANNOT);
    await button(page, "Discard").click();
    await inDialog(page, "Discard").click();
    await expect(main(page)).not.toContainText(KEPT_SHOWN);
    await expect(main(page)).toContainText(TEAL.panel);
    await expect(button(page, "Export draft")).toHaveCount(0);
    expect(api.branding.changes).toEqual([]);
  });

  test("if the session is read-only", async ({ page, api }) => {
    await begin(page, api, "Publish");
    api.session = json({ ...ALICE, privilege: { state: "read_only" } });
    api.isUnlocked = false;
    await page.evaluate(returnToPage);
    await expect(dialog(page)).toContainText("This session is read-only.");
    await expect(inDialog(page, "Publish")).toHaveCount(0);
    await checkAccessibility(page);
    await inDialog(page, "Close").click();
    await expect(main(page)).toContainText(
      `This session is read-only. Sign in again to make changes. ${KEPT_SHOWN}`,
    );
    await expect(pending(page)).toBeVisible();
    await expect(button(page, "Export draft")).toBeVisible();
  });
});

test("the check of the session is paused while nothing is permitted", async ({ page, api }) => {
  api.branding.theme = THEME;
  await open(page);
  await field(page, "Background").fill("#000000");
  api.lock();
  const fail = await hold(page, SESSION, unreachable);
  const answer = await hold(page, ACCESS);
  let checks = 0;
  page.on("request", (request) => {
    checks += request.url().endsWith("/v1/session") ? 1 : 0;
  });
  await page.evaluate(returnToPage);
  await expect.poll(() => checks).toBe(1);
  await setVisible(page, false);
  fail();
  // It would try again after a second.
  await page.waitForTimeout(1500);
  expect(checks).toBe(1);
  const isKnown = page.waitForResponse(ACCESS);
  answer();
  await isKnown;
  await expect(main(page)).toContainText(`${CANNOT} ${KEPT_SHOWN}`);
  await expect(main(page)).toContainText("#000000");
  await expect(pending(page)).toBeVisible();

  await page.unroute(SESSION);
  await setVisible(page, true);
  await expect(button(page, "Unlock editing")).toBeVisible();
  await expect(field(page, "Background")).toHaveValue("#000000");
  await button(page, "Publish").click();
  await unlock(page);
  await inDialog(page, "Publish").click();
  await expect(main(page)).toContainText(PUBLISHED);
});

for (const [name, address] of [
  ["the session", SESSION],
  ["what the user can administer", "**/v1/self/_administration"],
  ["what the user can do", ACCESS],
  ["the branding", ADDRESS],
] as const) {
  test(`nothing can be confirmed while loading ${name} is paused`, async ({ page, api }) => {
    await page.clock.install();
    api.branding.theme = THEME;
    await open(page);
    await field(page, "Background").fill("#000000");
    await button(page, "Publish").click();
    await expect(inDialog(page, "Publish")).toBeEnabled();
    const fail = await hold(page, address, unreachable);
    let count = 0;
    page.on("requestfailed", () => {
      count += 1;
    });
    const isSent = page.waitForRequest(address);
    // Some of this only loads again after a minute.
    await page.clock.runFor(61_000);
    await page.evaluate(returnToPage);
    await isSent;
    await setVisible(page, false);
    fail();
    await expect.poll(() => count).toBeGreaterThan(0);
    await page.clock.runFor(3000);
    await page.waitForTimeout(300);
    await expect(inDialog(page, "Publish")).toBeDisabled();
    await expect(dialog(page)).toContainText(CHECKING_FIRST);
    await inDialog(page, "Publish").click({ force: true });
    await expect(alert(page)).toHaveCount(0);
    expect(api.branding.changes).toEqual([]);

    await page.unroute(address);
    await setVisible(page, true);
    await expect(inDialog(page, "Publish")).toBeEnabled();
    await inDialog(page, "Publish").click();
    await expect(main(page)).toContainText(PUBLISHED);
  });
}

test.describe("what the page shows is older than what the client has", () => {
  const puts = (page: Page) => {
    const sent: string[] = [];
    page.on("request", (request) => {
      if (request.method() === "PUT") {
        sent.push(request.url());
      }
    });
    return sent;
  };
  test.beforeEach(async ({ page, api }) => {
    api.branding.theme = THEME;
    // The client tells the page about its queries with timers that have no delay.
    await page.addInitScript(() => {
      const start = window.setTimeout.bind(window);
      const later = (run: () => void, delay?: number) =>
        start(run, !delay && document.documentElement.dataset.slow ? 2000 : delay);
      Object.defineProperty(window, "setTimeout", { value: later });
    });
    await open(page);
    await field(page, "Background").fill("#000000");
  });

  for (const [opener, action] of [
    ["Publish", "Publish"],
    ["Reset branding", "Reset"],
  ] as const) {
    test(`the user returns and confirms in the same moment, ${action}`, async ({ page, api }) => {
      const sent = puts(page);
      await button(page, opener).click();
      await expect(inDialog(page, action)).toBeEnabled();
      const finish = await hold(page, ACCESS);
      await page.evaluate((name) => {
        const control = [...document.querySelectorAll("[role=dialog] button")].find(
          ({ textContent }) => textContent === name,
        );
        window.dispatchEvent(new Event("visibilitychange"));
        if (control instanceof HTMLElement) {
          control.click();
        }
      }, action);
      await expect(dialog(page)).toContainText(CHECKING_FIRST);
      await expect(inDialog(page, action)).toBeDisabled();
      await page.waitForTimeout(300);
      expect(sent).toEqual([]);
      finish();
      await expect(inDialog(page, action)).toBeEnabled();
      await expect(dialog(page)).not.toContainText(CHECKING_FIRST);
      await page.waitForTimeout(300);
      expect(sent).toEqual([]);
      await inDialog(page, action).click();
      await expect(dialog(page)).toHaveCount(0);
      expect(api.branding.changes).toHaveLength(1);
    });

    test(`other branding has loaded, ${action}`, async ({ page, api }) => {
      const sent = puts(page);
      await button(page, opener).click();
      await expect(inDialog(page, action)).toBeEnabled();
      api.branding.theme = OTHER;
      await page.evaluate(() => {
        document.documentElement.dataset.slow = "true";
      });
      const areLoaded = Promise.all(
        [SESSION, ACCESS, ADDRESS].map(async (address) => {
          const response = await page.waitForResponse(address);
          await response.finished();
        }),
      );
      await page.evaluate(returnToPage);
      await areLoaded;
      await page.waitForTimeout(200);
      // Nothing is loading any more, and the page does not know of any of this.
      await expect(dialog(page)).not.toContainText(STALE);
      await expect(inDialog(page, action)).toBeEnabled();
      await inDialog(page, action).click();
      await expect(dialog(page)).toContainText(STALE);
      await expect(inDialog(page, action)).toHaveCount(0);
      expect(sent).toEqual([]);
      expect(api.branding.theme).toEqual(OTHER);
    });
  }
});

test.describe("an answer without the settings of the whole server", () => {
  const withoutSettings = async (page: Page) => {
    const response = await page.waitForResponse(ADMINISTRATION);
    const answer: Record<string, unknown> = await response.json();
    const { domain: _domain, ...other } = answer;
    await page.route(ADMINISTRATION, json(other));
  };

  test("while the user confirms something", async ({ page, api }) => {
    await page.clock.install();
    api.branding.theme = THEME;
    await Promise.all([withoutSettings(page), open(page)]);
    await field(page, "Background").fill("#000000");
    await button(page, "Publish").click();
    await expect(inDialog(page, "Publish")).toBeEnabled();
    await page.clock.runFor(61_000);
    await expect(dialog(page)).toContainText(NO_ACCESS);
    await expect(inDialog(page, "Publish")).toBeDisabled();
    await inDialog(page, "Publish").click({ force: true });
    const content = page.locator("main");
    await expect(content).toContainText(NO_ACCESS);
    await expect(content).toContainText("Version on the server that answered");
    await expect(content).not.toContainText("You can't view the branding");
    expect(api.branding.changes).toEqual([]);

    await page.unroute(ADMINISTRATION);
    await inDialog(page, "Try again").click();
    await inDialog(page, "Publish").click();
    await expect(main(page)).toContainText(PUBLISHED);
  });

  test("from the beginning", async ({ page, api }) => {
    api.branding.theme = THEME;
    await Promise.all([withoutSettings(page), page.goto("/ui/settings")]);
    await open(page);
    await expect(main(page)).not.toContainText("You can't view the branding");
    await expect(alert(page)).toContainText(NO_ACCESS);
    await checkAccessibility(page);
    await field(page, "Background").fill("#000000");
    await button(page, "Publish").click();
    await expect(inDialog(page, "Publish")).toBeDisabled();
    await inDialog(page, "Cancel").click();
    await page.unroute(ADMINISTRATION);
    await button(page, "Try again").click();
    await expect(alert(page)).toHaveCount(0);
    await button(page, "Publish").click();
    await inDialog(page, "Publish").click();
    await expect(main(page)).toContainText(PUBLISHED);
  });
});

for (const state of ["loading", "paused", "failed"] as const) {
  test(`nothing was permitted, and the next answer about that is ${state}`, async ({
    page,
    api,
  }) => {
    api.branding.theme = THEME;
    await open(page);
    await field(page, "Background").fill("#000000");
    await button(page, "Publish").click();
    const { changeable } = api.directory;
    api.directory.changeable = [];
    await page.evaluate(returnToPage);
    const content = page.locator("main");
    await expect(dialog(page)).toContainText(CANNOT_PUBLISH);
    await expect(content).toContainText(`${CANNOT} ${KEPT_SHOWN}`);

    const finish = await hold(
      page,
      ACCESS,
      state === "paused" ? unreachable : json("backend", 500),
    );
    const isAsked = page.waitForRequest(ACCESS);
    await page.evaluate(returnToPage);
    await isAsked;
    const expectWaiting = async () => {
      await expect(dialog(page)).toContainText(CHECKING_FIRST);
      await expect(content).toContainText(CHECKING);
      // It is too early for that advice.
      await expect(content).not.toContainText(KEPT_SHOWN);
    };
    await expectWaiting();
    await checkAccessibility(page);
    if (state === "paused") {
      await setVisible(page, false);
      finish();
      // It would try again after a second.
      await page.waitForTimeout(1500);
      await expectWaiting();
    } else if (state === "failed") {
      finish();
      await expect(dialog(page)).toContainText(NO_ACCESS);
      await expect(content).toContainText(NO_ACCESS);
    }
    for (const place of [dialog(page), content]) {
      await expect(place).not.toContainText("can't publish");
    }
    await expect(inDialog(page, "Publish")).toBeDisabled();
    // That stays away until an answer permits it.
    await expect(content.locator("input")).toHaveCount(0);
    await expect(content).toContainText("Export draft");
    await inDialog(page, "Publish").click({ force: true });
    expect(api.branding.changes).toEqual([]);

    api.directory.changeable = changeable;
    if (state === "loading") {
      // Returning does not end a request that is still on its way.
      finish();
      await expect(dialog(page)).toContainText(NO_ACCESS);
    }
    await page.unroute(ACCESS);
    if (state !== "paused") {
      await inDialog(page, "Try again").click();
    } else {
      await setVisible(page, true);
    }
    await expect(inDialog(page, "Publish")).toBeEnabled();
    await inDialog(page, "Publish").click();
    await expect(main(page)).toContainText(PUBLISHED);
  });
}

for (const [width, height] of [
  [1280, 1400],
  [360, 640],
] as const) {
  test(`nothing above the buttons moves while the dialog waits, at ${width} by ${height}`, async ({
    page,
    api,
  }) => {
    api.branding.theme = THEME;
    await page.setViewportSize({ width, height });
    await open(page);
    await field(page, "Background").fill("#000000");
    for (const [opener, action] of [
      ["Publish", "Publish"],
      ["Reset branding", "Reset"],
    ] as const) {
      await button(page, opener).click();
      await expect(inDialog(page, action)).toBeEnabled();
      const places = async () => {
        const boxes = await Promise.all(
          [
            dialog(page).getByRole("heading", { level: 2 }),
            dialog(page).getByRole("term").first(),
            dialog(page).getByRole("term").last(),
            inDialog(page, action),
          ].map((place) => place.boundingBox()),
        );
        return boxes.map((box) => box?.y ?? null);
      };
      const before = await places();
      expect(before).not.toContain(null);
      const finish = await hold(page, ACCESS);
      await page.evaluate(returnToPage);
      const line = dialog(page).getByText(CHECKING_FIRST);
      await expect(line).toBeVisible();
      const during = await places();
      expect(during.slice(0, 3)).toEqual(before.slice(0, 3));
      if (width > 1000) {
        // The line has the space beside the buttons.
        expect(during).toEqual(before);
        const [text, cancel] = await Promise.all(
          [line, inDialog(page, "Cancel")].map((place) => place.boundingBox()),
        );
        expect((text?.x ?? 0) + (text?.width ?? 0)).toBeLessThan(cancel?.x ?? 0);
      }
      await checkAccessibility(page);
      finish();
      await expect(line).toHaveCount(0);
      await page.unroute(ACCESS);
      await inDialog(page, "Cancel").click();
    }
  });
}

test("what the user can do can't be loaded after unlocking", async ({ page, api }) => {
  api.branding.theme = THEME;
  api.lock();
  await open(page);
  await field(page, "Background").fill("#000000");
  await page.route(ACCESS, json("backend", 500));
  await button(page, "Publish").click();
  await unlock(page);
  // Without this, the button would seem to do nothing.
  await expect(alert(page)).toContainText(NO_ACCESS);
  await expect(alert(page)).toContainText(OPERATION_ID);
  await expect(dialog(page)).toHaveCount(0);
  await expect(field(page, "Background")).toHaveValue("#000000");
  await checkAccessibility(page);
  await page.unroute(ACCESS);
  await button(page, "Try again").click();
  await expect(dialog(page, "Publish this branding?")).toBeVisible();
  await expect(alert(page)).toHaveCount(0);
  await inDialog(page, "Publish").click();
  await expect(main(page)).toContainText(PUBLISHED);
});

test.describe("access that goes while the page asks to unlock editing", () => {
  const prompt = (page: Page) => dialog(page, "Unlock editing");
  /** The user can't see the branding any more, and later can again. */
  const lose = (api: MockApi) => {
    const { readable } = api.directory;
    loseAccess(api);
    return () => {
      api.directory.readable = readable;
      api.branding.access = { view: true, change: true, remove: true };
    };
  };
  test.beforeEach(({ api }) => {
    api.branding.theme = THEME;
  });

  for (const [name, isSending] of [
    ["for the page", false],
    ["for the page, with the password on its way", true],
  ] as const) {
    test(name, async ({ page, api }) => {
      api.lock();
      await open(page);
      await button(page, "Reset branding").click();
      await expect(prompt(page).getByLabel("Password")).toBeVisible();
      let finish = () => {};
      if (isSending) {
        finish = await hold(page, /\/v1\/auth\?/, (route) => route.abort().catch(() => null));
        await prompt(page).getByLabel("Password").fill(PASSWORD);
        await prompt(page).getByLabel("Authenticator code").fill(CODE);
        const isSent = page.waitForRequest(/\/v1\/auth\?/);
        await button(prompt(page), "Unlock").click();
        await isSent;
        // The server unlocks editing only after the page has checked the session on return.
        let checks = 0;
        await page.route(SESSION, async (route) => {
          checks += 1;
          if (checks > 1) {
            api.unlock();
          }
          await route.fallback();
        });
      }
      const giveBack = lose(api);
      await page.evaluate(returnToPage);
      await expect(main(page)).toContainText("You can't view the branding");
      await expect(dialog(page)).toHaveCount(0);
      await expect(heading(page)).toBeFocused();
      if (isSending) {
        // The page has checked that again.
        await expect(button(page, "Unlock editing")).toHaveCount(0);
      }
      finish();

      // What the user wanted does not begin later.
      giveBack();
      await page.evaluate(returnToPage);
      await expect(tab(page, "Colours")).toBeVisible();
      if (!isSending) {
        await button(page, "Unlock editing").click();
        await unlock(page);
      }
      await expect(button(page, "Unlock editing")).toHaveCount(0);
      await page.waitForTimeout(300);
      await expect(dialog(page)).toHaveCount(0);
      expect(api.branding.changes).toEqual([]);
    });
  }

  test("after unlocking, but before the page knows what the user can do", async ({ page, api }) => {
    api.lock();
    await open(page);
    await button(page, "Reset branding").click();
    const finish = await hold(page, ACCESS);
    const giveBack = lose(api);
    await unlock(page);
    finish();
    await expect(main(page)).toContainText("You can't view the branding");
    giveBack();
    await page.evaluate(returnToPage);
    await expect(tab(page, "Colours")).toBeVisible();
    await page.waitForTimeout(300);
    await expect(dialog(page)).toHaveCount(0);
  });

  test("for an open dialog", async ({ page, api }) => {
    await page.clock.install();
    await open(page);
    await button(page, "Reset branding").click();
    await lock(page, api);
    await inDialog(page, "Reset").click();
    await expect(prompt(page)).toBeVisible();
    lose(api);
    await page.evaluate(returnToPage);
    await expect(main(page)).toContainText("You can't view the branding");
    await expect(dialog(page)).toHaveCount(0);
  });

  test("but not if the user wants that for something else", async ({ page, api }) => {
    api.lock();
    await open(page);
    // The user has wanted something here before.
    await button(page, "Reset branding").click();
    await button(prompt(page), "Not now").click();
    await button(page, "Unlock editing").click();
    await expect(prompt(page)).toBeVisible();
    lose(api);
    await page.evaluate(returnToPage);
    await expect(page.locator("main")).toContainText("You can't view the branding");
    await expect(prompt(page)).toBeVisible();
    await unlock(page);
  });
});

test("the branding can't be loaded again", async ({ page, api }) => {
  api.branding.theme = THEME;
  await open(page);
  const path = "**/v1/domain/_branding";
  await page.route(path, json("backend", 500));
  await page.evaluate(returnToPage);
  await expect(alert(page)).toContainText(
    "Couldn't load the branding againThis is what the server that answered had when this last loaded. It may have changed since.",
  );
  await expect(main(page)).toContainText("Last known version on the server that answered");
  await expect(main(page)).toContainText("What the server had when this page last loaded it.");
  await expect(main(page).getByText("Published", { exact: true })).toHaveCount(0);
  await checkAccessibility(page);
  await button(page, "Export last known").click();
  await expect(toast(page, "Exported the last known branding")).toBeVisible();

  await page.getByRole("link", { name: "Settings" }).first().click();
  await expect(alert(page)).toContainText("Couldn't load the branding again");
  await expect(main(page)).toContainText(
    "When this last loaded: Published on the server that answered.",
  );
  await checkAccessibility(page);
  await page.unroute(path);
  await button(page, "Try again").click();
  await expect(alert(page)).toHaveCount(0);
  await expect(main(page)).not.toContainText("When this last loaded");
  await page.getByRole("link", { name: "Change the branding" }).click();
  await expect(main(page).getByText("Published", { exact: true })).toBeVisible();
  await expect(button(page, "Export")).toBeVisible();
});

test("branding that the server can't show", async ({ page, api }) => {
  api.branding.isUnavailable = true;
  await page.goto("/ui/settings");
  await expect(main(page)).toContainText("The server that answered can't show its branding.");
  await page.getByRole("link", { name: "Change the branding" }).click();
  await expect(main(page)).toContainText("Can't be shown");
  await expect(alert(page)).toContainText(
    "The server that answered can't show the published branding",
  );
  await expect(button(page, "Export")).toHaveCount(0);
  await button(page, "Import").click();
  await choose(page, "branding.json", asFile(THEME), "application/json");
  await inDialog(page, "Use this file").click();
  await button(page, "Publish").click();
  await inDialog(page, "Publish").click();
  await expect(main(page)).toContainText(PUBLISHED);
  await expect(alert(page)).toHaveCount(0);
  expect(api.branding.changes).toEqual([{ base_revision: "f".repeat(64), theme: THEME }]);

  await expect(button(page, "Export")).toBeVisible();
  await button(page, "Reset branding").click();
  await expect(dialog(page)).toContainText(EXPORT_FIRST);
  await inDialog(page, "Cancel").click();

  api.branding.isUnavailable = true;
  await page.reload();
  await button(page, "Reset branding").click();
  await expect(dialog(page)).toContainText("You can't undo this.");
  await expect(dialog(page)).not.toContainText(EXPORT_FIRST);
  await inDialog(page, "Reset").click();
  await expect(main(page)).toContainText(
    "Nothing is published on the server that answered. It shows Kanidm's own look.",
  );
});

test.describe("access", () => {
  test.beforeEach(({ api }) => {
    api.branding.theme = { ...THEME, welcome: { heading: "Hello" } };
  });

  const expectReadOnly = async (page: Page) => {
    await expect(field(page, "Background")).toHaveCount(0);
    await expect(main(page)).toContainText(TEAL.accent);
    await tab(page, "Images").click();
    await expect(main(page)).toContainText("224 by 224 pixels, 2 KB");
    await expect(page.getByRole("button", { name: /^(Add|Change|Remove) the/ })).toHaveCount(0);
    await tab(page, "Layout").click();
    await expect(page.getByRole("radio")).toHaveCount(0);
    await expect(main(page).getByRole("definition")).toHaveText(["Side by side", "White", "Shown"]);
    await expect(button(page, "Import")).toHaveCount(0);
    await expect(button(page, "Reset branding")).toHaveCount(0);
    await expect(button(page, "Export")).toBeVisible();
  };

  test("only seeing it", async ({ page, api }) => {
    api.directory.changeable = [];
    await page.goto("/ui/settings");
    await page.getByRole("link", { name: "View the branding" }).click();
    await expect(main(page)).toContainText(CANNOT);
    await expectReadOnly(page);
  });

  test("only resetting it", async ({ page, api }) => {
    api.directory.changeable = [];
    api.directory.removable = [BRANDING];
    api.branding.access.change = false;
    await open(page);
    await expect(main(page)).toContainText(CANNOT_PUBLISH);
    await expect(field(page, "Background")).toHaveCount(0);
    await expect(button(page, "Import")).toHaveCount(0);
    await button(page, "Reset branding").click();
    await inDialog(page, "Reset").click();
    await expect(toast(page, "Reset")).toBeVisible();
    await expect(button(page, "Reset branding")).toHaveCount(0);
    expect(api.branding.theme).toBeNull();
  });

  test("a read-only session", async ({ page, api }) => {
    api.session = json({ ...ALICE, privilege: { state: "read_only" } });
    api.isUnlocked = false;
    await open(page);
    await expect(main(page)).toContainText(
      "This session is read-only. Sign in again to make changes.",
    );
    await expectReadOnly(page);
  });

  test("only the branding, and not the other settings", async ({ page, api }) => {
    api.directory.readable = api.directory.readable.filter((name) => name !== EMAIL);
    api.directory.changeable = [BRANDING];
    await page.goto("/ui/settings");
    await expect(page.getByRole("heading", { level: 2 })).toHaveText("Branding");
    await expect(main(page)).not.toContainText("You can't view the settings");
    await page.getByRole("link", { name: "Change the branding" }).click();
    await button(page, "Remove the colours").click();
    await button(page, "Publish").click();
    await inDialog(page, "Publish").click();
    await expect(main(page)).toContainText(PUBLISHED);
  });

  test("only the other settings", async ({ page, api }) => {
    api.directory.readable = api.directory.readable.filter((name) => name !== BRANDING);
    await page.goto("/ui/settings");
    await expect(page.getByRole("heading", { level: 2 })).toHaveText(
      "Sign in with an email address",
    );
    await page.goto(PATH);
    await expect(main(page)).toContainText("You can't view the branding");
    await expect(button(page, "Import")).toHaveCount(0);
  });

  test("no settings at all", async ({ page, api }) => {
    api.directory.canViewSettings = false;
    await page.goto(PATH);
    await expect(heading(page)).toHaveText("Branding");
    await expect(main(page)).toContainText("You can't view the branding");
  });
});

test("the branding can't be loaded", async ({ page, api }) => {
  api.branding.theme = THEME;
  const path = "**/v1/domain/_branding";
  await page.route(path, json("backend", 500));
  await page.goto("/ui/settings");
  await expect(alert(page)).toContainText("Couldn't load the branding");
  await page.goto(PATH);
  await expect(alert(page)).toContainText("The server couldn't complete the request.");
  await expect(heading(page)).toHaveText("Branding");
  await page.unroute(path);
  await button(page, "Try again").click();
  await expect(field(page, "Background")).toHaveValue(TEAL.panel);
});

for (const colorScheme of ["light", "dark"] as const) {
  test(`accessibility, ${colorScheme}`, async ({ page, api }) => {
    api.branding.theme = { ...THEME, welcome: {} };
    await page.emulateMedia({ colorScheme });
    await page.goto("/ui/settings");
    await page.getByRole("link", { name: "Change the branding" }).waitFor();
    await checkAccessibility(page);
    await open(page);
    await checkAccessibility(page);
    await field(page, "Text").fill("#4A5A66");
    await checkAccessibility(page);
    await field(page, "Text").fill("#FFFFFF");
    await tab(page, "Images").click();
    await checkAccessibility(page);
    await tab(page, "Layout").click();
    await button(page, "Applications").click();
    await checkAccessibility(page);
    await tab(page, "Images").click();
    await page.setViewportSize(NARROW);
    await button(page, "Add the goodbye picture").click();
    await choose(page, "goodbye.png", PICTURES.signed_out);
    await expect(dialog(page)).toContainText("300 by 300");
    await checkAccessibility(page);
    await choose(page, "goodbye.png", Buffer.from("no"));
    await expect(alert(page)).toBeVisible();
    await checkAccessibility(page);
    await inDialog(page, "Cancel").click();
    await button(page, "Publish").click();
    await expect(dialog(page, "Publish this branding?")).toBeVisible();
    await checkAccessibility(page);
    api.branding.theme = OTHER;
    await inDialog(page, "Publish").click();
    await expect(alert(page)).toHaveText(CONFLICT);
    await checkAccessibility(page);
    await loadAgain(page);
    await button(page, "Reset branding").click();
    await expect(dialog(page, "Reset the branding?")).toBeVisible();
    await checkAccessibility(page);
  });
}
