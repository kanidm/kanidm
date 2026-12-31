import type { Page } from "@playwright/test";
import { CONTENT_SECURITY_POLICY } from "../../dev/settings.ts";
import { expect, logins, test } from "./accounts.ts";
import { button, enterUsername, field, heading, signIn } from "./pages.ts";

/** How kanidmd serves the client. The tests of the server have the details of its responses. */

/** The built-in group of this name. */
const IDM_ADMINS = "00000000-0000-0000-0000-000000000001";

const PAGES = {
  "/ui": "Applications",
  "/ui/": "Applications",
  "/ui/profile": "Profile",
  "/ui/credentials": "Credentials",
  "/ui/sessions": "Sessions",
  "/ui/people": "People",
  "/ui/groups": "Groups",
  [`/ui/groups/${IDM_ADMINS}`]: "idm_admins",
  "/ui/oauth2-clients": "OAuth2 clients",
  "/ui/service-accounts": "Service accounts",
};

const PUBLIC_PAGES = {
  "/ui/recover": "Recover your account",
  "/ui/signup": "Request an account",
  "/ui/authorise": "This sign-in can't continue",
  "/ui/authorise/failed": "This application can't sign you in",
  "/ui/login/external-failed": "Signing in didn't finish",
};

/** Pages of earlier versions, and an address that never had one. */
const MISSING_PAGES = [
  "/ui/apps",
  "/ui/oauth2",
  "/ui/enrol",
  "/ui/update_credentials",
  "/ui/admin/persons",
  "/ui/missing/page",
];

/** Open the address and load it again. Both have to show the page. */
async function openTwice(page: Page, address: string, title: string) {
  for (const load of [() => page.goto(address), () => page.reload()]) {
    const response = await load();
    expect(response?.status()).toBe(200);
    expect(response?.headers()).toMatchObject({
      "content-security-policy": CONTENT_SECURITY_POLICY,
      "cache-control": expect.stringContaining("no-store"),
    });
    await expect(heading(page)).toHaveText(title);
  }
}

test("direct links to pages", async ({ page }) => {
  await signIn(page, logins().administrator);
  for (const [address, title] of Object.entries(PAGES)) {
    await openTwice(page, address, title);
  }
});

test("direct links to pages without a session", async ({ page }) => {
  for (const [address, title] of Object.entries(PUBLIC_PAGES)) {
    await openTwice(page, address, title);
  }
});

test("a direct link leads through the login", async ({ page }) => {
  const { username, password } = logins().administrator;
  await page.goto(`/ui/groups/${IDM_ADMINS}`);
  await enterUsername(page, username);
  await field(page, "Password").fill(password);
  await button(page, "Sign in").click();
  await expect(heading(page)).toHaveText("idm_admins");
  await expect(page).toHaveURL(`/ui/groups/${IDM_ADMINS}`);
});

test("addresses without a page", async ({ page }) => {
  await signIn(page, logins().administrator);
  for (const address of MISSING_PAGES) {
    await openTwice(page, address, "Page not found");
    await expect(page).toHaveURL(address);
  }
  await page.getByRole("link", { name: "Go to applications" }).click();
  await expect(heading(page)).toHaveText("Applications");
});

test("the root of the site", async ({ page }) => {
  await page.goto("/");
  await expect(heading(page)).toHaveText("Sign in to Kanidm localhost");
});

test("the links of the login", async ({ page }) => {
  for (const [name, address, title] of [
    ["Can't sign in?", "/ui/recover", "Recover your account"],
    ["Request an account", "/ui/signup", "Request an account"],
  ] as const) {
    await page.goto("/ui/login");
    await page.getByRole("link", { name, exact: true }).click();
    await expect(heading(page)).toHaveText(title);
    await expect(page).toHaveURL(address);
  }
});

test("the icons of the page", async ({ page }) => {
  await page.goto("/ui/login");
  for (const [name, type] of [
    ["icon", "image/svg+xml"],
    ["apple-touch-icon", "image/png"],
  ] as const) {
    const icon = (await page.locator(`link[rel="${name}"]`).getAttribute("href")) ?? "none";
    expect(icon).toMatch(/^\/ui\/assets\//);
    const response = await page.request.get(icon);
    expect(response.status()).toBe(200);
    expect(response.headers()["content-type"]).toBe(type);
  }
});
