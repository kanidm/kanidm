import type { Page } from "@playwright/test";
import {
  CODE,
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
import { DOMAIN } from "./directory.ts";

const SETTING = "domain_allow_email_login";

/** The user can change the settings, and has unlocked editing. */
const test = base.extend<{ admin: void }>({
  admin: [
    async ({ api }, use) => {
      const { directory } = api;
      const domain = structuredClone(DOMAIN);
      directory.entries.push(domain);
      directory.canViewSettings = true;
      directory.readable = [...directory.readable, SETTING];
      directory.changeable = [...directory.changeable, SETTING];
      api.site = (route) => json({ ...SITE, email_login_enabled: domain[SETTING] === true })(route);
      api.unlock();
      await use();
    },
    { auto: true },
  ],
});

const button = (page: Page, name: string) => page.getByRole("button", { name, exact: true });
const heading = (page: Page) => page.getByRole("heading", { level: 1 });
const main = (page: Page) => page.getByRole("main");
const alert = (page: Page) => page.getByRole("alert");
const dialog = (page: Page, name?: string) => page.getByRole("dialog", name ? { name } : {});
const inDialog = (page: Page, name: string) =>
  dialog(page).getByRole("button", { name, exact: true });
const navigation = (page: Page) =>
  page.getByRole("navigation", { name: "Main menu" }).getByRole("link");
const toast = (page: Page, text: string) =>
  page.getByRole("status").filter({ hasText: new RegExp(`^${text}$`) });

const PATH = "/ui/settings";
const ON = "On. People can enter their username or an email address of their account.";
const OFF = "Off. People can only enter their username.";
const TURN_ON = "Let people sign in with an email address?";
const TURN_OFF = "Turn off sign-in with an email address?";
const REFUSED = "You don't have permission to change this setting. Nothing was changed.";

const change = (value: boolean) => [
  "PUT",
  "/scim/v1/Entry",
  { id: DOMAIN.id, extAccessCheck: true, [SETTING]: value },
];

test("turn sign-in with an email address on and off", async ({ page, api }) => {
  await page.goto("/ui/");
  await expect(navigation(page).last()).toHaveText("Settings");
  await navigation(page).last().click();
  await expect(page).toHaveURL(PATH);
  await expect(heading(page)).toHaveText("Settings");
  await expect(page).toHaveTitle("Settings – \u2068Example\u2069");
  await expect(main(page)).toContainText("These apply to everybody who uses this server.");
  await expect(page.getByRole("heading", { level: 2 })).toHaveText("Sign in with an email address");
  await expect(main(page)).toContainText(OFF);

  await button(page, "Turn on").click();
  await expect(dialog(page, TURN_ON)).toContainText(
    "On the sign-in page, people can then enter their username or any email address of their account.",
  );
  await expect(dialog(page).getByRole("term")).toHaveText([
    "Privacy",
    "Usernames first",
    "Other sign-ins",
  ]);
  await expect(dialog(page).getByRole("definition")).toHaveText([
    "Anyone who can open the sign-in page can check whether an email address has an account here. They can already do this with usernames.",
    "If what somebody enters is a username, with or without the domain, it always means that account.",
    "LDAP and UNIX logins still need the username.",
  ]);
  await inDialog(page, "Cancel").click();
  await expect(button(page, "Turn on")).toBeFocused();
  expect(api.directory.changes).toEqual([]);

  await button(page, "Turn on").click();
  await inDialog(page, "Turn on").click();
  await expect(toast(page, "Turned on")).toBeVisible();
  await expect(dialog(page)).toHaveCount(0);
  await expect(main(page)).toContainText(ON);

  // The sign-in page knows without loading everything again.
  await button(page, "Sign out").click();
  await page.getByRole("link", { name: "Sign in again" }).click();
  await expect(page.getByLabel("Username or email address")).toBeVisible();

  api.unlock();
  await page.goto(PATH);
  await button(page, "Turn off").click();
  await expect(dialog(page, TURN_OFF)).toContainText(
    "People then need their username on the sign-in page. If an app fills in their email address, they have to replace it. Nobody is signed out.",
  );
  await inDialog(page, "Turn off").click();
  await expect(toast(page, "Turned off")).toBeVisible();
  await expect(main(page)).toContainText(OFF);
  expect(api.directory.changes).toEqual([change(true), change(false)]);
});

test("unlock editing first", async ({ page, api }) => {
  api.lock();
  await page.goto(PATH);
  await button(page, "Turn on").click();
  const unlocking = dialog(page, "Unlock editing");
  await unlocking.getByLabel("Password").fill(PASSWORD);
  await unlocking.getByLabel("Authenticator code").fill(CODE);
  await unlocking.getByRole("button", { name: "Unlock", exact: true }).click();
  await expect(dialog(page, TURN_ON)).toBeVisible();
  await inDialog(page, "Turn on").click();
  await expect(main(page)).toContainText(ON);
  expect(api.directory.changes).toEqual([change(true)]);
});

test("changes that fail", async ({ page, api }) => {
  await page.goto(PATH);
  await button(page, "Turn on").click();
  api.directory.answers.push(json("accessdenied", 403));
  await inDialog(page, "Turn on").click();
  await expect(alert(page)).toHaveText(REFUSED);
  await inDialog(page, "Cancel").click();
  await expect(main(page)).toContainText(OFF);

  await button(page, "Turn on").click();
  api.directory.answers.push(unreachable);
  await inDialog(page, "Turn on").click();
  await expect(alert(page)).toHaveText(
    "The server didn't confirm the change. Reload this page to see whether the setting changed.",
  );
  await inDialog(page, "Cancel").click();
  await expect(main(page)).toContainText(OFF);
});

test("the settings can't be loaded after a change", async ({ page }) => {
  await page.goto(PATH);
  await button(page, "Turn on").click();
  let failed = 0;
  await page.route(/\/scim\/v1\/Entry\/[^/]+$/, (route) => {
    failed += 1;
    return json("backend", 500)(route);
  });
  await inDialog(page, "Turn on").click();
  await expect(toast(page, "Turned on")).toBeVisible();
  await expect.poll(() => failed).toBeGreaterThan(0);
  await expect(main(page)).toContainText(ON);
  await expect(button(page, "Turn off")).toBeVisible();
});

test("seeing something else of the entry", async ({ page, api }) => {
  api.directory.readable = api.directory.readable.filter((name) => name !== SETTING);
  await page.goto(PATH);
  await expect(main(page)).toContainText("You can't view the settings");
  await expect(main(page)).not.toContainText(OFF);
});

test("losing access while the dialog is open", async ({ page, api }) => {
  await page.goto(PATH);
  await button(page, "Turn on").click();
  api.directory.canViewSettings = false;
  api.directory.answers.push(json("nomatchingentries", 404));
  await inDialog(page, "Turn on").click();
  // The page behind it has lost the settings.
  await expect(page.getByText("You can't view the settings")).toBeAttached();
  await expect(alert(page)).toHaveText(REFUSED);
  await inDialog(page, "Cancel").click();
  await expect(main(page)).toContainText("You can't view the settings");
  await expect(button(page, "Turn on")).toHaveCount(0);
});

test("only seeing the settings", async ({ page, api }) => {
  api.directory.changeable = [];
  await page.goto(PATH);
  await expect(main(page)).toContainText(OFF);
  await expect(button(page, "Turn on")).toHaveCount(0);

  // This only shows after unlocking.
  api.lock();
  await page.reload();
  await button(page, "Turn on").click();
  api.session = json(unlockedSession());
  api.isUnlocked = true;
  await page.evaluate(returnToPage);
  await expect(toast(page, "You don't have permission to change this setting.")).toBeVisible();
  await expect(button(page, "Turn on")).toHaveCount(0);
  expect(api.directory.changes).toEqual([]);
});

test("without access", async ({ page, api }) => {
  api.directory.canViewSettings = false;
  await page.goto(PATH);
  await expect(main(page)).toContainText("You can't view the settings");
  await expect(button(page, "Turn on")).toHaveCount(0);
  await expect(navigation(page).filter({ hasText: "Settings" })).toHaveCount(0);
});

test("the settings can't be loaded", async ({ page }) => {
  const path = `**/scim/v1/Entry/${DOMAIN.id}?*`;
  await page.route(path, json("backend", 500));
  await page.goto(PATH);
  await expect(alert(page)).toContainText("Couldn't load the settings");
  await page.unroute(path);
  await button(page, "Try again").click();
  await expect(main(page)).toContainText(OFF);
});

for (const colorScheme of ["light", "dark"] as const) {
  test(`accessibility, ${colorScheme}`, async ({ page }) => {
    await page.emulateMedia({ colorScheme });
    await page.goto(PATH);
    await expect(main(page)).toContainText(OFF);
    await checkAccessibility(page);
    await button(page, "Turn on").click();
    await page.setViewportSize(NARROW);
    await checkAccessibility(page);
    await inDialog(page, "Turn on").click();
    await button(page, "Turn off").click();
    await expect(dialog(page, TURN_OFF)).toBeVisible();
    await checkAccessibility(page);
  });
}
