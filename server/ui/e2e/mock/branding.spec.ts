import type { Locator, Page, Route } from "@playwright/test";
import { once } from "node:events";
import { createServer } from "node:http";
import {
  ALICE,
  OPERATION_ID,
  PASSWORD,
  SITE,
  denied,
  expect,
  expectSignedIn,
  json,
  loginStep,
  returnToPage,
  state,
  test,
  TX,
  unlockedSession,
  unreachable,
} from "./api.ts";
import { Authenticator } from "../authenticator.ts";
import { NARROW, checkAccessibility } from "./accessibility.ts";
import { INTENT_CODE } from "./credentials.ts";
import { ALL_PICTURES, TEAL, digestOf, type Theme } from "./branding.ts";

const heading = (page: Page) => page.getByRole("heading", { level: 1 });
const username = (page: Page) => page.getByLabel("Username");
const main = (page: Page) => page.getByRole("main");
const logo = (page: Page) => main(page).getByRole("img", { name: "Example" });
/** A picture of the theme. Screen readers do not have these. */
const picture = (page: Page, name: Parameters<typeof digestOf>[0]) =>
  page.locator(`img[src="/v1/site/branding/${digestOf(name)}"]`);
const button = (page: Page, name: string) => page.getByRole("button", { name, exact: true });

const PANEL = "rgb(5, 44, 54)";
const LETTERING = "rgb(255, 247, 227)";
const ACCENT = "rgb(246, 206, 128)";
const STOCK = "rgb(42, 52, 85)";
const WHITE = "rgb(255, 255, 255)";

const THEME: Theme = { format: 1, palette: TEAL, ...ALL_PICTURES };
const SPLIT: Theme = { ...THEME, layout: "split" };
const LOOKS: [string, Theme][] = [
  ["plain", { ...SPLIT, surface: "plain" }],
  ["paper", { ...SPLIT, surface: "paper" }],
];

/** The background that is visible behind an element. */
const backdrop = (element: Locator) =>
  element.evaluate((node) => {
    let current: Element | null = node.parentElement;
    while (current && getComputedStyle(current).backgroundColor === "rgba(0, 0, 0, 0)") {
      current = current.parentElement;
    }
    return current && getComputedStyle(current).backgroundColor;
  });

/** Whether the card is beside or below a picture, and not in the middle. */
const expectSplit = async (page: Page, isSplit: boolean) => {
  await expect(logo(page)).toHaveCount(isSplit ? 0 : 1);
  await expect(picture(page, "sign_in")).toHaveCount(isSplit ? 1 : 0);
};

/** Mark an element, to see whether it is still the same one later. */
const mark = (element: Locator) => element.evaluate((node) => node.setAttribute("data-same", ""));

/** Something that happens when the test decides. */
function later() {
  let answer: () => void = () => undefined;
  const isReady = new Promise<void>((resolve) => {
    answer = resolve;
  });
  return { isReady, answer };
}

async function signOut(page: Page) {
  await button(page, "Sign out").click();
  await expect(heading(page)).toHaveText("You're signed out");
}

test.describe("before signing in", () => {
  test.beforeEach(({ api }) => {
    api.session = json({ state: "anonymous" });
  });

  test("colours and logo", async ({ page, api }) => {
    api.branding.theme = THEME;
    await page.goto("/ui/login");
    await expect(main(page)).toHaveCSS("background-color", PANEL);
    await expect(logo(page)).toHaveAttribute("src", `/v1/site/branding/${digestOf("logo")}`);
    await expect(logo(page)).toHaveCSS("background-color", "rgba(0, 0, 0, 0)");
    await expect(logo(page)).toHaveCSS("height", "112px");
    // The card keeps its colours.
    await expect(button(page, "Continue")).toHaveCSS("background-color", STOCK);
    expect(await backdrop(username(page))).toBe(WHITE);
    // Only what this page shows, and the icon.
    expect(new Set(api.branding.pictures)).toEqual(
      new Set([digestOf("logo"), digestOf("icon")].map((digest) => `/v1/site/branding/${digest}`)),
    );
    await checkAccessibility(page);
  });

  test("icons of the page", async ({ page, api }) => {
    const icon = page.locator('link[rel="icon"]');
    const touchIcon = page.locator('link[rel="apple-touch-icon"]');
    await page.goto("/ui/login");
    await expect(icon).toHaveAttribute("type", "image/svg+xml");

    api.branding.theme = THEME;
    await page.reload();
    for (const link of [icon, touchIcon]) {
      await expect(link).toHaveAttribute("href", `/v1/site/branding/${digestOf("icon")}`);
      await expect(link).toHaveAttribute("type", "image/png");
    }

    api.branding.missing.add("icon");
    await page.reload();
    await expect(heading(page)).toBeVisible();
    await expect(icon).toHaveAttribute("href", /\/assets\/logo-[^/]*\.svg$/);
    await expect(icon).toHaveAttribute("type", "image/svg+xml");
  });

  test("logos that are missing", async ({ page, api }) => {
    api.branding.theme = THEME;
    api.branding.missing.add("logo");
    api.site = (route) => json({ ...SITE, has_image: true, ...api.branding.site })(route);
    await page.goto("/ui/login");
    // The image of the site can need a light background.
    await expect(logo(page)).toHaveAttribute("src", "/v1/site/image");
    await expect(logo(page)).toHaveCSS("background-color", WHITE);
    await expect(logo(page)).toHaveCSS("color", STOCK);

    await page.route("/v1/site/image", (route) => route.fulfill({ status: 404 }));
    await page.reload();
    await expect(logo(page)).toHaveAttribute("src", /logo.*\.svg$/);
    await expect(logo(page)).toHaveCSS("background-color", WHITE);

    await page.route("**/assets/logo*", (route) => route.fulfill({ status: 404 }));
    await page.reload();
    const name = main(page).getByText("Example", { exact: true }).first();
    await expect(name).toHaveCSS("color", LETTERING);
    expect(await backdrop(name)).toBe(PANEL);
    await expect(main(page).getByRole("img")).toHaveCount(0);
    await checkAccessibility(page);
  });

  test("pictures without colours", async ({ page, api }) => {
    api.branding.theme = { format: 1, logo: ALL_PICTURES.logo };
    await page.goto("/ui/login");
    await expect(main(page)).toHaveCSS("background-color", STOCK);
    await expect(logo(page)).toHaveCSS("background-color", "rgba(0, 0, 0, 0)");
    // The decoration of Kanidm stays.
    await expect(main(page).locator("svg ellipse").first()).toBeAttached();
  });

  for (const [name, branding] of [
    ["an unknown format", { format: 2, revision: "a".repeat(64), palette: TEAL }],
    ["something that is not valid", { format: 1, revision: "x", palette: TEAL }],
    ["a theme with another key", { format: 1, revision: "a".repeat(64), palette: TEAL, css: "" }],
    ["a list as its welcome card", { format: 1, revision: "a".repeat(64), welcome: [] }],
  ] as const) {
    test(`${name} looks like Kanidm`, async ({ page, api }) => {
      api.site = json({ ...SITE, recovery_enabled: true, branding });
      await page.goto("/ui/login");
      await expect(main(page)).toHaveCSS("background-color", STOCK);
      await expect(heading(page)).toHaveText("Sign in to Example");
      // The rest of the answer is used.
      await expect(page.getByRole("link", { name: "Can't sign in?" })).toBeVisible();
    });
  }

  for (const path of [
    "login",
    "login/external-failed",
    "signup",
    "signup/verify?token=synthetic",
    "recover",
    "reset?token=synthetic",
    "revoke?token=synthetic",
    "authorise",
    `authorise?tx=${TX}`,
    "authorise/failed",
  ]) {
    test(`waiting for the look of /ui/${path}`, async ({ page, api }) => {
      api.branding.theme = THEME;
      api.authorise.next = loginStep();
      let requests = 0;
      const { isReady, answer } = later();
      api.site = async (route) => {
        requests += 1;
        await isReady;
        const site = { ...SITE, signup_enabled: true, recovery_enabled: true };
        await json({ ...site, ...api.branding.site })(route);
      };
      await page.goto(`/ui/${path}`);
      // Nothing of Kanidm shows, and no token is in the address.
      await expect(page.getByRole("status")).toHaveText("Loading…");
      await expect(page.getByRole("img")).toHaveCount(0);
      await expect(main(page)).toHaveCount(0);
      expect(page.url()).not.toContain("token");
      expect(requests).toBe(1);

      answer();
      await expect(heading(page)).toBeVisible();
      await expect(main(page)).toHaveCSS("background-color", PANEL);
    });

    test(`without an answer for /ui/${path}`, async ({ page, api }) => {
      let attempts = 0;
      api.authorise.next = loginStep();
      api.site = async (route) => {
        attempts += 1;
        // A later answer does not change the look of an open page.
        await (attempts === 1 ? unreachable : json({ ...SITE, ...api.branding.site }))(route);
      };
      api.branding.theme = THEME;
      await page.goto(`/ui/${path}`);
      await expect(heading(page)).toBeVisible();
      await expect(main(page)).toHaveCSS("background-color", STOCK);
      await expect(main(page).getByRole("img")).toHaveAccessibleName("Kanidm");
    });
  }

  test("an answer that is not JSON", async ({ page, api }) => {
    api.site = (route) =>
      route.fulfill({
        contentType: "application/json",
        headers: { "X-KANIDM-OPID": OPERATION_ID },
        body: '{"display_name":"Exa',
      });
    await page.goto("/ui/login");
    await expect(heading(page)).toHaveText("Sign in to Kanidm");
    await expect(main(page)).toHaveCSS("background-color", STOCK);
  });

  for (const sent of ["nothing", "the beginning of its answer"]) {
    test(`a server that sends ${sent}`, async ({ page, api }) => {
      // The deadline itself would only make this slow.
      await page.addInitScript(() => {
        const timeout = AbortSignal.timeout.bind(AbortSignal);
        const deadlines: number[] = [];
        Object.assign(window, { deadlines });
        AbortSignal.timeout = (time) => {
          deadlines.push(time);
          return timeout(500);
        };
      });
      const server = createServer((_, response) => {
        if (sent !== "nothing") {
          response.writeHead(200, { "Content-Type": "application/json" });
          response.write('{"display_name":');
        }
      }).listen(0, "localhost");
      await once(server, "listening");
      const address = server.address();
      const port = typeof address === "object" ? address?.port : null;
      let requests = 0;
      api.site = async (route) => {
        requests += 1;
        await (requests === 1
          ? route.continue({ url: `http://localhost:${port}/v1/site` })
          : json({ ...SITE, ...api.branding.site })(route));
      };
      await page.goto("/ui/login");
      await expect(page.getByRole("status")).toHaveText("Loading…");
      await expect(heading(page)).toHaveText("Sign in to Kanidm");
      await expect(main(page)).toHaveCSS("background-color", STOCK);
      expect(await page.evaluate("deadlines[0]")).toBe(15_000);
      server.closeAllConnections();
      server.close();
    });
  }

  test("a link is forgotten if the user leaves while waiting", async ({ page, api }) => {
    const { isReady, answer } = later();
    api.site = async (route) => {
      await isReady;
      await json(SITE)(route);
    };
    await page.goto("/ui/reset?token=synthetic");
    await expect(page.getByRole("status")).toHaveText("Loading…");
    await page.evaluate(() => window.dispatchEvent(new PageTransitionEvent("pagehide")));
    answer();
    await expect(heading(page)).toBeVisible();
    await expect(page.getByRole("textbox")).toHaveValue("");
  });

  test.describe("split layout", () => {
    test("only the username has a picture beside it", async ({ page, api }) => {
      api.branding.theme = SPLIT;
      api.login.methods = ["password"];
      await page.goto("/ui/login");
      await expectSplit(page, true);
      await expect(picture(page, "sign_in")).toBeVisible();
      await expect(username(page)).toBeFocused();
      const card = await button(page, "Continue").boundingBox();
      expect(card?.x).toBeGreaterThan(1280 * 0.54);

      await username(page).fill("alice");
      await page.keyboard.press("Enter");
      await expect(page.getByLabel("Password", { exact: true })).toBeFocused();
      await expectSplit(page, false);

      await button(page, "Not you?").click();
      await expectSplit(page, true);
      await expect(username(page)).toHaveValue("alice");
      await expect(username(page)).toBeFocused();

      await page.keyboard.press("Enter");
      await page.getByLabel("Password", { exact: true }).fill(PASSWORD);
      await page.keyboard.press("Enter");
      await expectSignedIn(page);
    });

    test("waiting for the first attempt", async ({ page, api }) => {
      api.branding.theme = SPLIT;
      const { isReady, answer } = later();
      api.login.answers.push(async (route) => {
        await isReady;
        await json("nomatchingentries", 404)(route);
      });
      await page.goto("/ui/login");
      await username(page).fill("nobody");
      await mark(username(page));
      await page.keyboard.press("Enter");
      await expect(button(page, "Continue")).toBeDisabled();
      await expectSplit(page, true);
      answer();
      await expect(username(page)).toHaveAccessibleDescription(/^Username not found/);
      await expectSplit(page, false);
      // It is still the same field, with what the user has entered.
      await expect(username(page)).toHaveAttribute("data-same");
      await expect(username(page)).toBeFocused();
      await expect(username(page)).toHaveValue("nobody");
      expect(await username(page).evaluate((i: HTMLInputElement) => i.selectionEnd)).toBe(6);
    });

    for (const [problem, fail] of [
      ["an unknown username", json("nomatchingentries", 404)],
      ["an error of the server", json("invalidstate", 500)],
      ["nothing entered", null],
    ] as const) {
      test(`trying again after ${problem}`, async ({ page, api }) => {
        api.branding.theme = SPLIT;
        await page.goto("/ui/login");
        await expectSplit(page, true);
        await mark(username(page));
        if (fail) {
          api.login.answers.push(fail);
          await username(page).fill("nobody");
        }
        await page.keyboard.press("Enter");
        await expect(page.getByRole("alert")).toBeVisible();
        await expectSplit(page, false);

        const { isReady, answer } = later();
        api.login.answers.push(async (route) => {
          await isReady;
          await json("nomatchingentries", 404)(route);
        });
        await username(page).fill("alice");
        await page.keyboard.press("Enter");
        await expect(button(page, "Continue")).toBeDisabled();
        await expect(page.getByRole("alert")).toHaveCount(0);
        // The form does not move while the user waits.
        await expectSplit(page, false);
        answer();
        await expect(page.getByRole("alert")).toBeVisible();
        await expectSplit(page, false);
        await expect(username(page)).toHaveAttribute("data-same");
        await expect(username(page)).toBeFocused();
      });
    }

    test("blocked accounts, and a page that the browser kept", async ({ page, api }) => {
      api.branding.theme = SPLIT;
      await page.goto("/ui/login");
      api.login.answers.push(denied("account expired"));
      await username(page).fill("alice");
      await page.keyboard.press("Enter");
      await expect(heading(page)).toHaveText("This account isn't active");
      await expect(heading(page)).toBeFocused();
      await expectSplit(page, false);
      await expect(main(page)).toHaveCSS("background-color", PANEL);
      await checkAccessibility(page);

      await page.evaluate(() =>
        window.dispatchEvent(new PageTransitionEvent("pageshow", { persisted: true })),
      );
      await expect(username(page)).toBeVisible();
      await expect(page.getByRole("alert")).toHaveCount(0);
      await expectSplit(page, true);
    });

    test("nothing entered, and a page that the browser kept", async ({ page, api }) => {
      api.branding.theme = SPLIT;
      await page.goto("/ui/login");
      await username(page).press("Enter");
      await expect(page.getByRole("alert")).toBeVisible();
      await expectSplit(page, false);
      await page.evaluate(() =>
        window.dispatchEvent(new PageTransitionEvent("pageshow", { persisted: true })),
      );
      await expect(page.getByRole("alert")).toHaveCount(0);
      await expectSplit(page, true);
    });

    test("back", async ({ page, api }) => {
      api.branding.theme = SPLIT;
      api.site = (route) => json({ ...SITE, recovery_enabled: true, ...api.branding.site })(route);
      await page.goto("/ui/login");
      await page.getByRole("link", { name: "Can't sign in?" }).click();
      await expect(heading(page)).not.toHaveText("Sign in to Example");
      await page.goBack();
      await expect(heading(page)).toHaveText("Sign in to Example");
      await expectSplit(page, true);
    });

    for (const [name, theme] of LOOKS) {
      test(`${name} surface, with and without its picture`, async ({ page, api }) => {
        const surface = name === "paper" ? "rgb(255, 247, 227)" : WHITE;
        api.branding.theme = theme;
        await page.goto("/ui/login");
        await expect(picture(page, "sign_in")).toBeVisible();
        expect(await backdrop(picture(page, "sign_in"))).toBe(surface);
        await checkAccessibility(page);

        // Without the picture, its surface goes, as the logo is made for the panel.
        api.branding.missing.add("sign_in").add("sign_in_compact");
        await page.reload();
        await expect(logo(page)).toHaveAttribute("src", `/v1/site/branding/${digestOf("logo")}`);
        await expect(logo(page)).toHaveCSS("height", "112px");
        expect(await backdrop(logo(page))).toBe(PANEL);
        const width = page.viewportSize()?.width ?? 0;
        const box = await logo(page).boundingBox();
        expect((box?.x ?? width) + (box?.width ?? 0)).toBeLessThan(width * 0.54);

        api.branding.missing.add("logo");
        await page.reload();
        await expect(logo(page)).toHaveAttribute("src", /logo.*\.svg$/);
        await expect(logo(page)).toHaveCSS("background-color", WHITE);
        await expect(logo(page)).toHaveCSS("color", STOCK);
        await checkAccessibility(page);

        const { sign_in: _wide, sign_in_compact: _compact, ...rest } = theme;
        api.branding.theme = rest;
        api.branding.missing.clear();
        await page.reload();
        await expect(logo(page)).toBeVisible();
        expect(await backdrop(logo(page))).toBe(PANEL);
      });
    }

    test("waiting for a security key", async ({ page, api }) => {
      const authenticator = await Authenticator.create(page);
      api.login.keyId = await authenticator.addKey();
      api.login.methods = ["passwordsecuritykey"];
      await authenticator.setPresent(false);
      api.branding.theme = SPLIT;
      await page.goto("/ui/login");
      await username(page).fill("alice");
      await page.keyboard.press("Enter");
      await expect(page.getByText("Waiting for your security key")).toBeVisible();
      await expectSplit(page, false);
      await expect(main(page)).toHaveCSS("background-color", PANEL);
      await checkAccessibility(page);
      await button(page, "Cancel").click();
      await expect(page.getByRole("alert")).toBeVisible();
      await expectSplit(page, false);
    });

    test("leaving for an external provider", async ({ page, api, problems }) => {
      const location = "https://provider.example/authorise";
      await page.route(location, (route) => route.fulfill({ status: 204 }));
      api.branding.theme = SPLIT;
      await page.goto("/ui/login");
      api.login.answers.push(state({ choose: ["oauth2trust"] }), state({ external: { location } }));
      await username(page).fill("alice");
      await page.keyboard.press("Enter");
      await expect(main(page)).toContainText("Taking you to your login provider…");
      await expectSplit(page, false);
      await expect(main(page)).toHaveCSS("background-color", PANEL);
      await checkAccessibility(page);
      expect(problems).toEqual(["Request to another origin: https://provider.example"]);
      problems.length = 0;
    });

    test("the field stays visible if the screen becomes too short", async ({ page, api }) => {
      await page.setViewportSize({ width: 390, height: 844 });
      api.branding.theme = SPLIT;
      await page.goto("/ui/login");
      await expect(picture(page, "sign_in_compact")).toBeVisible();
      await expect(username(page)).toBeFocused();
      for (const height of [460, 200]) {
        await page.setViewportSize({ width: 390, height });
        await expect(picture(page, "sign_in_compact")).toHaveCount(0);
        await expect(logo(page)).toBeAttached();
      }
      await page.setViewportSize({ width: 390, height: 844 });
      await expect(picture(page, "sign_in_compact")).toBeVisible();
      await page.setViewportSize({ width: 390, height: 260 });
      await expect(picture(page, "sign_in_compact")).toHaveCount(0);
      await expect(username(page)).toBeInViewport({ ratio: 1 });
      await expect(username(page)).toBeFocused();
    });

    for (const [name, path, theme] of [
      ["without branding", "/ui/login", null],
      ["for an application", `/ui/authorise?tx=${TX}`, SPLIT],
    ] as const) {
      test(`an error does not scroll the page ${name}`, async ({ page, api }) => {
        // The client would call this. The browser itself does not when it moves the focus.
        await page.addInitScript(() => {
          const calls: unknown[] = [];
          Object.assign(window, { calls });
          window.scrollBy = (...args: unknown[]) => void calls.push(args);
        });
        await page.setViewportSize({ width: 320, height: 256 });
        api.branding.theme = theme;
        api.authorise.next = loginStep();
        await page.goto(path);
        await username(page).press("Enter");
        await expect(page.getByRole("alert")).toBeVisible();
        expect(await page.evaluate("calls")).toEqual([]);
      });
    }

    test("narrow screens have the small picture above the form", async ({ page, api }) => {
      await page.setViewportSize({ width: 390, height: 844 });
      api.branding.theme = SPLIT;
      await page.goto("/ui/login");
      await expect(picture(page, "sign_in_compact")).toBeVisible();
      await expect(picture(page, "sign_in")).toHaveCount(0);
      expect(api.branding.pictures).not.toContain(`/v1/site/branding/${digestOf("sign_in")}`);
      await expect(button(page, "Continue")).toBeInViewport({ ratio: 1 });

      // The form needs a short screen for itself.
      await page.setViewportSize({ width: 390, height: 460 });
      await expect(picture(page, "sign_in_compact")).toHaveCount(0);
      await expect(logo(page)).toBeVisible();
    });

    for (const [name, size] of [
      ["320 pixels", NARROW],
      // What is left of 1280 by 1024.
      ["400% zoom", { width: 320, height: 256 }],
      ["an open keyboard", { width: 320, height: 300 }],
    ] as const) {
      test(`the field and its error stay visible with ${name}`, async ({ page, api }) => {
        await page.setViewportSize(size);
        api.branding.theme = SPLIT;
        await page.goto("/ui/login");
        await expect(username(page)).toBeFocused();
        await page.keyboard.press("Enter");
        await expect(page.getByRole("alert")).toBeInViewport({ ratio: 1 });
        await expect(username(page)).toBeInViewport({ ratio: 1 });
        await username(page).fill("nobody");
        await page.keyboard.press("Enter");
        await expect(username(page)).toHaveAccessibleDescription(/^Username not found/);
        await expect(page.getByRole("alert")).toBeInViewport({ ratio: 1 });
        await expect(username(page)).toBeInViewport({ ratio: 1 });
      });
    }

    test("signing in to an application stays in the middle", async ({ page, api }) => {
      api.branding.theme = SPLIT;
      api.authorise.next = loginStep();
      await page.goto(`/ui/authorise?tx=${TX}`);
      await expect(username(page)).toBeVisible();
      await expectSplit(page, false);
      await expect(main(page)).toHaveCSS("background-color", PANEL);
    });
  });

  test("recovery", async ({ page, api }) => {
    api.branding.theme = THEME;
    api.site = (route) => json({ ...SITE, recovery_enabled: true, ...api.branding.site })(route);
    await page.goto("/ui/recover");
    await expect(picture(page, "help")).toBeVisible();
    await expect(logo(page)).toHaveCount(1);
    await checkAccessibility(page);

    // What is wrong with the form is not an error of the page.
    await page.getByRole("textbox").press("Enter");
    await expect(page.getByRole("alert")).toBeVisible();
    await expect(picture(page, "help")).toBeVisible();

    api.accountRequests.answers.push(json("invalidstate", 500));
    await page.getByRole("textbox").fill("erin@example.com");
    await page.keyboard.press("Enter");
    await expect(page.getByRole("alert")).toBeVisible();
    await expect(picture(page, "help")).toHaveCount(0);

    await page.keyboard.press("Enter");
    await expect(heading(page)).toHaveText("Check your email");
    await expect(picture(page, "help")).toBeVisible();

    api.branding.missing.add("help");
    await page.reload();
    await expect(page.getByRole("textbox")).toBeVisible();
    await expect(picture(page, "help")).toHaveCount(0);

    api.branding.missing.clear();
    api.site = (route) => json({ ...SITE, ...api.branding.site })(route);
    await page.reload();
    await expect(heading(page)).toBeVisible();
    await expect(page.getByRole("textbox")).toHaveCount(0);
    await expect(picture(page, "help")).toHaveCount(0);
  });

  for (const [name, path, missing] of [
    ["the help picture", "/ui/recover", "help"],
    ["the logo", "/ui/login", "logo"],
  ] as const) {
    test(`a form does not move if ${name} turns out to be missing`, async ({ page, api }) => {
      await page.setViewportSize({ width: 1280, height: 1000 });
      api.branding.theme = THEME;
      api.site = (route) => json({ ...SITE, recovery_enabled: true, ...api.branding.site })(route);
      const { isReady, answer } = later();
      const notFound = async (route: Route) => {
        await isReady;
        await route.fulfill({ status: 404 });
      };
      await page.route(`**/v1/site/branding/${digestOf(missing)}`, notFound);
      // Not even the logo of Kanidm.
      await page.route("**/assets/logo*", notFound);
      await page.goto(path);
      const input = page.getByRole("textbox");
      await input.fill("alice");
      const before = await input.boundingBox();
      answer();
      await expect(picture(page, missing)).toHaveCount(0);
      if (missing === "logo") {
        await expect(main(page).getByText("Example", { exact: true }).first()).toBeVisible();
      }
      expect(await input.boundingBox()).toEqual(before);
      await expect(input).toBeFocused();

      if (missing === "help") {
        // The next page knows from the beginning.
        await page.getByRole("link", { name: "Back to sign in" }).click();
        await expect(heading(page)).toHaveText("Sign in to Example");
      }
    });
  }

  const { help, signed_out } = THEME;
  for (const [name, hasImage, theme] of [
    ["the logos of the site and of Kanidm", true, THEME],
    ["the logo of Kanidm", false, THEME],
    ["both, if the theme only has a surface", true, { format: 1, surface: "paper" }],
    ["the logo of Kanidm, if the theme only has a layout", false, { format: 1, layout: "centred" }],
    ["both, if the theme only has other pictures", true, { format: 1, help, signed_out }],
  ] as const) {
    test(`a long name does not move the form in place of ${name}`, async ({ page, api }) => {
      await page.setViewportSize({ width: 320, height: 900 });
      const display_name =
        "The Synthetic Institute for Applied Examples and Extraordinarily Long Organisation Names of the Southern Hemisphere";
      api.branding.theme = theme;
      api.site = (route) =>
        json({ ...SITE, has_image: hasImage, ...api.branding.site, display_name })(route);
      const { isReady, answer } = later();
      const notFound = async (route: Route) => {
        await isReady;
        await route.fulfill({ status: 404 });
      };
      await page.route(`**/v1/site/branding/${digestOf("logo")}`, notFound);
      await page.route("**/v1/site/image", notFound);
      await page.route("**/assets/logo*", notFound);
      await page.goto("/ui/login");
      await username(page).fill("alice");
      const before = await username(page).boundingBox();
      const text = main(page).locator("p").getByText(display_name, { exact: true });
      await expect(text).toBeHidden();
      await checkAccessibility(page);
      answer();
      await expect(text).toBeVisible();
      await expect(main(page).getByRole("img")).toHaveCount(0);
      // It is taller than any logo.
      expect((await text.boundingBox())?.height).toBeGreaterThan(112);
      expect(await username(page).boundingBox()).toEqual(before);
      await expect(username(page)).toBeFocused();
    });
  }

  test("consent", async ({ page, api }) => {
    api.session = json(ALICE);
    api.branding.theme = SPLIT;
    await page.goto(`/ui/authorise?tx=${TX}`);
    await expect(heading(page)).toHaveText("Continue to Forgejo?");
    await expect(main(page)).toContainText(ALICE.spn);
    await expectSplit(page, false);
    await expect(logo(page)).toHaveAttribute("src", `/v1/site/branding/${digestOf("logo")}`);
    await expect(main(page)).toHaveCSS("background-color", PANEL);
    await expect(button(page, "Continue")).toHaveCSS("background-color", STOCK);
    await checkAccessibility(page);
  });

  test("names with another direction, and with markup", async ({ page, api }) => {
    api.site = json({ ...SITE, display_name: "\u202E<b>شركة</b>\u2069 & Co" });
    await page.goto("/ui/login");
    await expect(heading(page)).toHaveText("Sign in to <b>شركة</b> & Co");
    await expect(heading(page).locator("bdi")).toHaveText("<b>شركة</b> & Co");
    const name = "\u2068<b>شركة</b> & Co\u2069";
    await expect(page).toHaveTitle(`Sign in to ${name} – ${name}`);

    api.site = json({ ...SITE, display_name: "\u202E" });
    await page.reload();
    await expect(heading(page)).toHaveText("Sign in to Kanidm");
  });
});

test.describe("with a session", () => {
  const sidebar = (page: Page) => page.getByRole("navigation", { name: "Main menu" });
  const item = (page: Page, name: string) => sidebar(page).getByRole("link", { name });

  test("menu", async ({ page, api }) => {
    api.branding.theme = THEME;
    await page.goto("/ui/");
    const [current, other] = [item(page, "Applications"), item(page, "Profile")];
    expect(await backdrop(other)).toBe(PANEL);
    await expect(other).toHaveCSS("color", LETTERING);
    await expect(current).toHaveCSS("background-color", ACCENT);
    await expect(current).toHaveCSS("color", PANEL);
    await expect(picture(page, "sidebar_mark")).toBeVisible();

    await current.hover();
    await expect(current).toHaveCSS("background-color", ACCENT);
    await expect(current).toHaveCSS("text-decoration-line", "underline");
    await other.hover();
    await expect(other).toHaveCSS("background-color", PANEL);
    await expect(other).toHaveCSS("text-decoration-line", "underline");

    // The outline is 5 pixels wide with the gap.
    const boxes = await sidebar(page)
      .getByRole("link")
      .evaluateAll((links) => links.map((link) => link.getBoundingClientRect().toJSON()));
    for (const [index, { y }] of boxes.slice(1).entries()) {
      expect(y - boxes[index].bottom).toBeGreaterThanOrEqual(6);
    }
    await other.focus();
    await page.keyboard.press("Shift+Tab");
    await expect(current).toHaveCSS("outline-color", LETTERING);

    await page.keyboard.press("Shift+Tab");
    const skip = page.getByRole("link", { name: "Skip to content" });
    await expect(skip).toBeFocused();
    await expect(skip).toHaveCSS("background-color", ACCENT);
    await expect(skip).toHaveCSS("color", PANEL);

    for (const theme of ["Dark", "Light"]) {
      await button(page, theme).click();
      await expect(button(page, theme)).toHaveCSS("background-color", ACCENT);
      expect(await backdrop(other)).toBe(PANEL);
      await checkAccessibility(page);
    }

    // This is not on the panel.
    await other.click();
    await expect(heading(page)).toHaveText("Profile");
    await expect(main(page).getByText("A", { exact: true }).first()).toHaveCSS("color", STOCK);
  });

  test("menu on a narrow screen", async ({ page, api }) => {
    await page.setViewportSize(NARROW);
    api.branding.theme = THEME;
    await page.goto("/ui/");
    await expect(page.getByRole("banner")).toHaveCSS("background-color", WHITE);
    await button(page, "Open menu").click();
    const close = button(page, "Close menu");
    await expect(close).toHaveCSS("color", LETTERING);
    expect(await backdrop(close)).toBe(PANEL);
    await close.hover();
    await expect(close).toHaveCSS("background-color", PANEL);
    await expect(close).toHaveCSS("box-shadow", /rgb\(255, 247, 227\).*inset/);
  });

  test("signing out on a narrow screen", async ({ page, api }) => {
    await page.setViewportSize(NARROW);
    api.branding.theme = THEME;
    await page.goto("/ui/");
    for (const isRefused of [true, false]) {
      const { isReady, answer } = later();
      const { logout } = api;
      api.logout = async (route) => {
        await isReady;
        await (isRefused ? json("backend", 500) : logout)(route);
      };
      await button(page, "Open menu").click();
      await button(page, "Sign out").click();
      await expect(button(page, "Signing out…")).toBeDisabled();
      await expect(button(page, "Signing out…")).toBeFocused();
      answer();
      if (isRefused) {
        await expect(page.getByRole("alert")).toBeVisible();
        await expect(page.getByRole("dialog")).toHaveCount(0);
        await expect(button(page, "Open menu")).toBeFocused();
      }
      api.logout = logout;
    }
    await expect(heading(page)).toHaveText("You're signed out");
  });

  for (const [name, theme] of [
    ["without branding", null],
    ["with colours", THEME],
  ] as const) {
    test(`a menu that the user opens while signing out, ${name}`, async ({ page, api }) => {
      await page.setViewportSize(NARROW);
      api.branding.theme = theme;
      const { isReady, answer } = later();
      api.logout = async (route) => {
        await isReady;
        await json("backend", 500)(route);
      };
      await page.goto("/ui/");
      const menu = page.getByRole("dialog");
      await button(page, "Open menu").click();
      await button(page, "Sign out").click();
      if (theme) {
        await expect(button(page, "Signing out…")).toBeFocused();
        await page.keyboard.press("Escape");
      }
      await expect(menu).toHaveCount(0);
      await button(page, "Open menu").click();
      await expect(menu).toBeVisible();
      answer();
      await expect(button(page, "Sign out")).toBeEnabled();
      // The menu covers the page, so it says so as well.
      const error = menu.getByRole("alert");
      await expect(error).toHaveText(/^Signing out didn't finish/);
      await expect(error).toBeInViewport({ ratio: 1 });
      await checkAccessibility(page);
      await page.keyboard.press("Escape");
      await expect(menu).toHaveCount(0);
      await expect(page.getByRole("alert")).toBeVisible();
      // By the next time, the user has seen it on the page.
      await button(page, "Open menu").click();
      await expect(menu).toBeVisible();
      await expect(error).toHaveCount(0);
    });
  }

  test("unlocking editing", async ({ page, api }) => {
    api.branding.theme = SPLIT;
    await page.goto("/ui/profile");
    await button(page, "Unlock editing").click();
    const unlocking = page.getByRole("dialog", { name: "Unlock editing" });
    await expect(unlocking.getByLabel("Password")).toBeVisible();
    // A warning about security has no branding.
    await expect(unlocking).toHaveCSS("background-color", WHITE);
    await expect(unlocking.getByRole("img")).toHaveCount(0);
    await expect(button(page, "Unlock").last()).toHaveCSS("background-color", STOCK);
    await checkAccessibility(page);
    await page.keyboard.press("Escape");
    api.session = json(unlockedSession());
    await page.evaluate(returnToPage);
    await expect(page.getByRole("banner")).toContainText("Editing unlocked");
    await expect(page.getByRole("banner")).toHaveCSS("background-color", WHITE);
    await checkAccessibility(page);
  });

  test("without a mark, the menu has the logo", async ({ page, api }) => {
    const { sidebar_mark: _mark, ...theme } = THEME;
    api.branding.theme = theme;
    await page.goto("/ui/");
    await expect(picture(page, "logo")).toBeVisible();
    api.branding.missing.add("logo");
    await page.reload();
    const packaged = page.locator('img[src*="/assets/logo"]');
    await expect(packaged).toBeVisible();
    expect(await backdrop(packaged)).toBe(WHITE);
  });

  test("signing out", async ({ page, api }) => {
    api.branding.theme = SPLIT;
    await page.goto("/ui/");
    const { isReady, answer } = later();
    const { logout } = api;
    api.logout = async (route) => {
      await isReady;
      await logout(route);
    };
    await button(page, "Sign out").click();
    const busy = button(page, "Signing out…");
    await expect(busy).toBeDisabled();
    await expect(busy).toBeFocused();
    await expect(busy).toHaveCSS("opacity", "1");
    answer();
    await expect(heading(page)).toHaveText("You're signed out");
    await expect(picture(page, "signed_out")).toBeVisible();
    await expect(logo(page)).toHaveCount(1);
    await checkAccessibility(page);
  });

  test("a session that ends by itself", async ({ page, api }) => {
    api.branding.theme = THEME;
    for (const ended of ["expired", "anonymous"]) {
      api.session = json(ALICE);
      await page.goto("/ui/");
      await expect(heading(page)).toHaveText("Applications");
      api.session = json({ state: ended });
      await page.evaluate(() => window.dispatchEvent(new Event("visibilitychange")));
      await expect(heading(page)).not.toHaveText("Applications");
      await expect(picture(page, "signed_out")).toHaveCount(0);
      await expect(logo(page)).toBeVisible();
    }
  });

  test("welcome", async ({ page, api }) => {
    const card = page.getByRole("heading", { level: 2, name: /Welcome|Hello/ });
    api.branding.theme = { ...THEME, welcome: {} };
    await page.goto("/ui/");
    await expect(card).toHaveText("Welcome back, Alice");
    await expect(picture(page, "sign_in_compact")).toBeVisible();
    // People hear it after the heading and before the search.
    expect(
      await main(page)
        .locator("h1, h2, input")
        .evaluateAll((nodes) => nodes.map(({ tagName }) => tagName)),
    ).toEqual(["H1", "H2", "INPUT"]);
    const search = page.getByRole("searchbox");
    const [above, below] = [await card.boundingBox(), await search.boundingBox()];
    expect(below?.y).toBeGreaterThan((above?.y ?? 0) + (above?.height ?? 0));
    await checkAccessibility(page);

    api.branding.theme = { ...THEME, welcome: { heading: "Hello, everybody!" } };
    api.applications = json([]);
    api.branding.missing.add("sign_in_compact");
    await page.reload();
    await expect(card).toHaveText("Hello, everybody!");
    await expect(search).toHaveCount(0);
    await expect(picture(page, "sign_in_compact")).toHaveCount(0);

    api.branding.theme = THEME;
    await page.reload();
    await expect(heading(page)).toHaveText("Applications");
    await expect(card).toHaveCount(0);
  });

  test("a new look appears on the next page, and not before", async ({ page, api }) => {
    await page.goto("/ui/");
    const link = item(page, "Profile");
    await expect(link).toBeVisible();
    api.branding.theme = THEME;
    await link.click();
    await expect(heading(page)).toHaveText("Profile");
    expect(await backdrop(link)).toBe(STOCK);
    await item(page, "Applications").click();
    await expect.poll(() => backdrop(link)).toBe(PANEL);

    api.branding.theme = null;
    await signOut(page);
    await expect(main(page)).toHaveCSS("background-color", PANEL);
    await page.getByRole("link", { name: "Sign in again" }).click();
    await expect(heading(page)).toHaveText("Sign in to Example");
    await expect(main(page)).toHaveCSS("background-color", STOCK);
  });

  for (const [problem, fail] of [
    ["no answer", unreachable],
    ["an error", json("backend", 500)],
    ["an answer that is not JSON", (route: Route) => route.fulfill({ body: "{" })],
  ] as const) {
    test(`${problem} on the way back to the applications`, async ({ page, api }) => {
      api.branding.theme = { ...THEME, welcome: {} };
      await page.goto("/ui/");
      const welcome = page.getByRole("heading", { level: 2, name: "Welcome back, Alice" });
      await expect(welcome).toBeVisible();
      const icon = page.locator('link[rel="icon"]');
      await expect(icon).toHaveAttribute("type", "image/png");
      const link = item(page, "Profile");
      await link.click();
      await expect(heading(page)).toHaveText("Profile");

      const { site } = api;
      api.site = fail;
      await item(page, "Applications").click();
      await expect.poll(() => backdrop(link)).toBe(STOCK);
      await expect(heading(page)).toHaveText("Applications");
      await expect(welcome).toHaveCount(0);
      await expect(icon).toHaveAttribute("type", "image/svg+xml");

      api.site = site;
      await link.click();
      await item(page, "Applications").click();
      await expect.poll(() => backdrop(link)).toBe(PANEL);
      await expect(icon).toHaveAttribute("type", "image/png");
    });
  }

  test("a question to the server that the next page cancels", async ({ page, api }) => {
    api.branding.theme = { ...THEME, welcome: {} };
    await page.goto("/ui/");
    await expect(heading(page)).toHaveText("Applications");
    const link = item(page, "Profile");
    const { site } = api;
    const answers = [later(), later()];
    let requests = 0;
    const cancelled: string[] = [];
    page.on("requestfailed", (request) => cancelled.push(new URL(request.url()).pathname));
    api.site = async (route) => {
      const answer = answers[requests];
      requests += 1;
      await answer?.isReady;
      // The page does not wait for the first one any more.
      await site(route);
    };
    await link.click();
    await item(page, "Applications").click();
    await expect.poll(() => requests).toBe(1);
    await link.click();
    await item(page, "Applications").click();
    await expect.poll(() => requests).toBe(2);
    await expect.poll(() => cancelled).toEqual(["/v1/site"]);
    await expect(heading(page)).toHaveText("Applications");
    const expectLook = async () => {
      expect(await backdrop(link)).toBe(PANEL);
      await expect(page.getByRole("heading", { name: "Welcome back, Alice" })).toBeVisible();
      await expect(page.locator('link[rel="icon"]')).toHaveAttribute("type", "image/png");
    };
    await expectLook();
    answers[0]?.answer();
    await expectLook();
    // The second one still counts.
    api.branding.theme = null;
    answers[1]?.answer();
    await expect.poll(() => backdrop(link)).toBe(STOCK);
  });

  test("no answer while somebody signs in", async ({ page, api }) => {
    api.session = json({ state: "anonymous" });
    api.branding.theme = THEME;
    await page.goto("/ui/login");
    await username(page).fill("nobody");
    api.site = unreachable;
    api.login.answers.push(json("nomatchingentries", 404));
    // This also asks for what people can do here.
    await page.keyboard.press("Enter");
    await expect(page.getByRole("alert")).toBeVisible();
    await expect(main(page)).toHaveCSS("background-color", PANEL);
    await expect(heading(page)).toHaveText("Sign in to Example");
  });

  test("an icon that another server has", async ({ page, api }) => {
    api.branding.theme = THEME;
    api.branding.missing.add("icon");
    await page.goto("/ui/");
    const icon = page.locator('link[rel="icon"]');
    const address = `/v1/site/branding/${digestOf("icon")}`;
    const requests = () => api.branding.pictures.filter((path) => path === address).length;
    await expect.poll(requests).toBe(1);
    await expect(icon).toHaveAttribute("type", "image/svg+xml");
    // Each page tries once more.
    await item(page, "Profile").click();
    await expect.poll(requests).toBe(2);
    await expect(icon).toHaveAttribute("type", "image/svg+xml");
    api.branding.missing.clear();
    await item(page, "Credentials").click();
    await expect(icon).toHaveAttribute("href", address);
    expect(requests()).toBe(3);
    await item(page, "Profile").click();
    await expect(heading(page)).toHaveText("Profile");
    expect(requests()).toBe(3);
  });

  test("a new look does not disturb signing in", async ({ page, api }) => {
    api.session = json({ state: "anonymous" });
    await page.goto("/ui/login");
    await username(page).fill("ali");
    api.branding.theme = SPLIT;
    await username(page).press("Enter");
    await expect(page.getByRole("alert")).toBeVisible();
    await username(page).fill("alice");
    await page.keyboard.press("Enter");
    await button(page, "Use password and code").click();
    await expect(main(page)).toHaveCSS("background-color", STOCK);
    // Somebody else begins.
    await button(page, "Not you?").click();
    await expect(main(page)).toHaveCSS("background-color", PANEL);
    await expectSplit(page, true);
  });

  test("pictures that another server has", async ({ page, api }) => {
    api.branding.theme = THEME;
    api.branding.missing.add("sidebar_mark");
    await page.goto("/ui/");
    await expect(sidebar(page)).toBeVisible();
    await expect(picture(page, "logo")).toBeVisible();
    expect(
      api.branding.pictures.filter((path) => path.endsWith(digestOf("sidebar_mark"))),
    ).toHaveLength(1);
    api.branding.missing.clear();
    await item(page, "Profile").click();
    await expect(picture(page, "sidebar_mark")).toBeVisible();
  });

  test("credential editor", async ({ page, api }) => {
    const open = async () => {
      await page.goto(`/ui/reset?token=${INTENT_CODE}`);
      await button(page, "Continue").click();
    };
    api.branding.theme = { format: 1, sidebar_mark: ALL_PICTURES.sidebar_mark };
    await open();
    const image = page.getByRole("banner").locator("img");
    // The mark is made for the menu, whose colour depends on the theme without a palette.
    await expect(image).toHaveAttribute("src", `/v1/site/branding/${digestOf("sidebar_mark")}`);
    expect(await backdrop(image)).toBe(STOCK);
    await checkAccessibility(page);

    api.branding.theme = THEME;
    await open();
    await expect(image).toBeVisible();
    expect(await backdrop(image)).toBe(PANEL);

    api.branding.theme = { format: 1, palette: TEAL };
    await open();
    await expect(image).toHaveAttribute("src", /logo/);
    expect(await backdrop(image)).toBe(WHITE);
  });
});

for (const forcedColors of ["active", "none"] as const) {
  test(`focus with forced colours ${forcedColors}`, async ({ page, api }) => {
    await page.emulateMedia({ forcedColors });
    api.branding.theme = THEME;
    await page.goto("/ui/");
    await expect(heading(page)).toBeVisible();
    await page.keyboard.press("Tab");
    const skip = page.getByRole("link", { name: "Skip to content" });
    await expect(skip).toBeFocused();
    await expect(skip).toHaveCSS("outline-style", "solid");
    await expect(skip).toHaveCSS("outline-width", "3px");
  });
}
