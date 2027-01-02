import type { Page } from "@playwright/test";
import { CONTENT_SECURITY_POLICY } from "../../dev/settings.ts";
import { NARROW, checkAccessibility as check } from "./accessibility.ts";
import { ALICE, SITE, expect, expectSignedIn, json, test, unreachable } from "./api.ts";

const heading = (page: Page) => page.getByRole("heading", { level: 1 });
const navigation = (page: Page) => page.getByRole("navigation", { name: "Main menu" });

test("the policy is enforced", async ({ page, problems }) => {
  const response = await page.goto("/ui/");
  expect(await response?.headerValue("Content-Security-Policy")).toBe(CONTENT_SECURITY_POLICY);
  await page.evaluate(() => {
    const style = document.createElement("style");
    style.textContent = "body { color: red }";
    document.body.append(style);
  });
  await expect.poll(() => problems).toEqual([expect.stringContaining("style-src")]);
  problems.length = 0;
});

test("navigation", async ({ page }) => {
  await page.goto("/ui/");
  await expect(navigation(page).getByRole("link", { name: "Applications" })).toHaveAttribute(
    "aria-current",
    "page",
  );
  await navigation(page).getByRole("link", { name: "Credentials" }).click();
  await expect(page).toHaveURL("/ui/credentials");
  await expect(heading(page)).toHaveText("Credentials");
  await expect(heading(page)).toBeFocused();
  await expect(page).toHaveTitle("Credentials – \u2068Example\u2069");

  await page.reload();
  await expect(heading(page)).toHaveText("Credentials");
  await page.goBack();
  await expectSignedIn(page);

  await page.goto("/ui/credentials");
  await navigation(page).getByRole("link", { name: "Applications" }).click();
  await expect(page).toHaveURL(/\/ui\/?$/);
  await page.reload();
  await expectSignedIn(page);
});

test("navigation shows only what the session supports", async ({ page, api }) => {
  // Including hints that this client doesn't know.
  api.session = json({ ...ALICE, ui_hints: ["experimentalfeatures", "posixaccount", "future"] });
  await page.goto("/ui/");
  await expect(navigation(page).getByRole("link")).toHaveText([
    "Applications",
    "Profile",
    "Sessions",
  ]);
});

for (const access of [
  { view: false, create: false },
  { view: true, create: false },
  { view: false, create: true },
]) {
  test(`provisioning is offered to who can use it (view=${access.view}, create=${access.create})`, async ({
    page,
    api,
  }) => {
    api.directory.provisioning.administration = access;
    const administration = page.waitForResponse("**/v1/self/_administration");
    await page.goto("/ui/");
    await administration;
    const provisioning = navigation(page).getByRole("link", { name: "Provisioning" });
    if (access.view || access.create) {
      await expect(provisioning).toBeVisible();
      await expect(navigation(page).getByText("Administration")).toBeVisible();
      await expect(provisioning).toHaveAttribute("href", "/ui/provisioning");
    } else {
      await expect(provisioning).toHaveCount(0);
    }
  });
}

test("address without a trailing slash", async ({ page }) => {
  expect((await page.goto("/ui"))?.status()).toBe(200);
  await expectSignedIn(page);
});

test("page not found", async ({ page }) => {
  await page.goto("/ui/missing/page");
  await expect(heading(page)).toHaveText("Page not found");
  await page.getByRole("link", { name: "Go to applications" }).click();
  await expectSignedIn(page);
});

test("theme", async ({ page }) => {
  const background = () =>
    page.evaluate(() => getComputedStyle(document.body).backgroundColor.replaceAll(" ", ""));
  const choose = async (name: string) => {
    const button = page.getByRole("group", { name: "Theme" }).getByRole("button", { name });
    await button.click();
    await expect(button).toHaveAttribute("aria-pressed", "true");
  };

  await page.emulateMedia({ colorScheme: "light" });
  await page.goto("/ui/");
  await expect(heading(page)).toBeVisible();
  const light = await background();
  await page.emulateMedia({ colorScheme: "dark" });
  await expect.poll(background).not.toBe(light);
  const dark = await background();

  await choose("Light");
  await expect.poll(background).toBe(light);
  await page.reload();
  await expect(heading(page)).toBeVisible();
  expect(await background()).toBe(light);

  await page.emulateMedia({ colorScheme: "light" });
  await choose("Dark");
  await expect.poll(background).toBe(dark);
  await choose("System");
  await expect.poll(background).toBe(light);

  // The theme is all that the client stores.
  expect(
    await page.evaluate(() =>
      [localStorage, sessionStorage].flatMap((storage) => Object.keys(storage)),
    ),
  ).toEqual(["kanidm-theme"]);
});

test("keyboard", async ({ page }) => {
  await page.goto("/ui/");
  await expect(heading(page)).toBeVisible();
  await page.keyboard.press("Tab");
  await expect(page.getByRole("link", { name: "Skip to content" })).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("main")).toBeFocused();

  const signOut = page.getByRole("button", { name: "Sign out" });
  await signOut.focus();
  await page.keyboard.press("Shift+Tab");
  const system = page.getByRole("button", { name: "System" });
  await expect(system).toBeFocused();
  await expect(system).toHaveCSS("outline-style", "solid");
  await page.keyboard.press("Tab");
  await page.keyboard.press("Enter");
  await expect(heading(page)).toHaveText("You're signed out");
});

test("navigation on a narrow screen", async ({ page, api }) => {
  await page.setViewportSize(NARROW);
  await page.goto("/ui/");
  await expect(navigation(page)).toBeHidden();

  const button = page.getByRole("button", { name: "Open menu" });
  await button.press("Enter");
  await expect(page.getByRole("dialog", { name: "Main menu" })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(button).toBeFocused();

  await button.press("Enter");
  await page.getByRole("button", { name: "Close menu" }).press("Enter");
  await expect(page.getByRole("dialog")).toHaveCount(0);

  await button.press("Enter");
  await page.getByRole("dialog").getByRole("link", { name: "Credentials" }).press("Enter");
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(heading(page)).toHaveText("Credentials");
  await expect(heading(page)).toBeFocused();

  // This is already the current page.
  await button.press("Enter");
  await page.getByRole("dialog").getByRole("link", { name: "Credentials" }).press("Enter");
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(heading(page)).toBeFocused();

  // The menu closes, so that the error can be seen.
  api.logout = unreachable;
  await button.press("Enter");
  await page.getByRole("dialog").getByRole("button", { name: "Sign out" }).press("Enter");
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(page.getByRole("alert")).toBeVisible();
  await expect(button).toBeFocused();
});

test("logo", async ({ page, api }) => {
  const logo = page.getByRole("main").getByRole("img");
  const width = () => logo.evaluate((image: HTMLImageElement) => image.naturalWidth);
  api.session = json({ state: "anonymous" });
  await page.goto("/ui/login");
  await expect(logo).toHaveAccessibleName("Example");
  await expect(logo).toHaveAttribute("src", /logo.*\.svg$/);
  await expect.poll(width).toBeGreaterThan(0);

  api.site = json({ ...SITE, has_image: true });
  await page.reload();
  await expect(logo).toHaveAttribute("src", "/v1/site/image");
  await expect.poll(width).toBeGreaterThan(0);
});

test("fonts come from the client", async ({ page, api }) => {
  // The time that is left uses the monospaced font.
  const expires_at = new Date(Date.now() + 600_000).toISOString();
  api.session = json({ ...ALICE, privilege: { state: "active", expires_at } });
  await page.goto("/ui/");
  await expect(page.getByRole("timer")).toBeVisible();
  const loaded = () =>
    page.evaluate(() =>
      [...document.fonts].filter((font) => font.status === "loaded").map((font) => font.family),
    );
  for (const family of ["IBM Plex Sans Variable", "IBM Plex Mono"]) {
    await expect.poll(loaded).toContainEqual(expect.stringContaining(family));
  }
});

for (const colorScheme of ["light", "dark"] as const) {
  test.describe(`accessibility in the ${colorScheme} theme`, () => {
    test.use({ colorScheme });

    test("home", async ({ page, api }) => {
      const long = "a-very-long-name-without-any-spaces".repeat(4);
      api.session = json({ ...ALICE, display_name: long, spn: `${long}@example.com` });
      await page.goto("/ui/");
      await expect(heading(page)).toBeVisible();
      await check(page);
    });

    test("menu", async ({ page }) => {
      await page.setViewportSize(NARROW);
      await page.goto("/ui/");
      await page.getByRole("button", { name: "Open menu" }).click();
      await expect(page.getByRole("dialog")).toBeVisible();
      // Colours are only final once the menu has faded in.
      await expect(page.getByRole("dialog")).toHaveCSS("opacity", "1");
      await check(page);
    });

    test("editing unlocked", async ({ page, api }) => {
      const expires_at = new Date(Date.now() + 3_600_000).toISOString();
      api.session = json({ ...ALICE, privilege: { state: "active", expires_at } });
      await page.goto("/ui/credentials");
      await expect(page.getByRole("timer")).toBeVisible();
      await check(page);
    });

    test("read-only session", async ({ page, api }) => {
      api.session = json({ ...ALICE, privilege: { state: "read_only" } });
      await page.goto("/ui/");
      await expect(page.getByText("Read-only session")).toBeVisible();
      await check(page);
    });

    test("page not found", async ({ page }) => {
      await page.goto("/ui/missing");
      await expect(heading(page)).toBeVisible();
      await check(page);
    });

    test("server error", async ({ page, api }) => {
      api.session = json("invalidstate", 500);
      await page.goto("/ui/");
      await expect(heading(page)).toBeVisible();
      await check(page);
    });

    test("signed out", async ({ page, api }) => {
      api.session = json({ state: "expired" });
      await page.goto("/ui/");
      await expect(heading(page)).toBeVisible();
      await check(page);
    });

    test("server unreachable", async ({ page, api }) => {
      api.session = unreachable;
      await page.goto("/ui/");
      await expect(heading(page)).toBeVisible();
      await check(page);
    });

    test("failed to sign out", async ({ page, api }) => {
      api.logout = unreachable;
      await page.goto("/ui/");
      await page.getByRole("button", { name: "Sign out" }).click();
      await expect(page.getByRole("alert")).toBeVisible();
      await check(page);
    });
  });
}
