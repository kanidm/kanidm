import type { Page } from "@playwright/test";
import { randomBytes } from "node:crypto";
import { readFile } from "node:fs/promises";
import { ALL_PICTURES, PICTURES, TEAL } from "../mock/branding.ts";
import type { Login } from "../../dev/settings.ts";
import { expect, test, uniqueName } from "./accounts.ts";
import {
  button,
  enterUsername,
  expectSignedIn,
  field,
  heading,
  signIn,
  unlock,
  unlockDialog,
  usernameField,
} from "./pages.ts";

const APP_ORIGIN = "https://app.example";

test("sign in with an email address, once this is on", async ({
  page,
  accounts,
  administrator,
  browser,
}) => {
  const card = page.getByRole("main");
  const saved = (text: string) =>
    expect(page.getByRole("status").filter({ hasText: new RegExp(`^${text}$`) })).toBeVisible();
  const user = await accounts.createWithPassword(uniqueName(), "Synthetic Administrator");
  await administrator.addToGroup(user, "domain_admins");
  const maya = await accounts.createWithPassword(uniqueName(), "Maya Okafor");
  const address = `Maya.${maya.username}@example.com`;
  await accounts.setMail(maya, address);
  const app = {
    name: `app_${randomBytes(6).toString("hex")}`,
    displayName: "Synthetic Mail",
    address: `${APP_ORIGIN}/callback`,
  };
  await accounts.addApplication(app, maya, ["openid"], "public");

  const context = await browser.newContext({ ignoreHTTPSErrors: true });
  const visitor = await context.newPage();
  await visitor.goto("/ui/");
  await expect(field(visitor, "Username")).toBeVisible();
  await enterUsername(visitor, address);
  await expect(usernameField(visitor)).toHaveAccessibleDescription(
    "Username not found. Check it, then try again.",
  );

  await signIn(page, user);
  await page.getByRole("link", { name: "Settings", exact: true }).click();
  await expect(card).toContainText("Off. People can only enter their username.");
  await button(page, "Turn on").click();
  await unlock(page, user);
  await page.getByRole("dialog").getByRole("button", { name: "Turn on" }).click();
  await saved("Turned on");
  await expect(card).toContainText("On. People can enter their username or an email address");

  // An app can fill in the address, and the server ignores its case.
  const query = new URLSearchParams({
    response_type: "code",
    client_id: app.name,
    redirect_uri: app.address,
    scope: "openid",
    code_challenge: randomBytes(32).toString("base64url"),
    code_challenge_method: "S256",
    login_hint: address.toUpperCase(),
  });
  await visitor.goto(`/oauth2/authorise?${query}`);
  await expect(field(visitor, "Username or email address")).toHaveValue(address.toUpperCase());
  await button(visitor, "Continue").click();
  await expect(visitor.getByText(`as ${address.toUpperCase()}`)).toBeVisible();
  await expect(visitor.getByRole("main")).not.toContainText(`as ${maya.username}`);
  await field(visitor, "Password").fill(maya.password);
  await button(visitor, "Sign in").click();
  await expect(heading(visitor)).toHaveText("Continue to Synthetic Mail?");
  await visitor.goto("/ui/");
  await expectSignedIn(visitor, maya.username);
  await context.close();

  // Somebody takes the permission away meanwhile.
  await button(page, "Turn off").click();
  await administrator.removeFromGroup(user, "domain_admins");
  await page.getByRole("dialog").getByRole("button", { name: "Turn off" }).click();
  await expect(page.getByRole("alert")).toHaveText(
    "You don't have permission to change this setting. Nothing was changed.",
  );
  await administrator.addToGroup(user, "domain_admins");
  await page.reload();
  await expect(card).toContainText("On. People can enter their username or an email address");

  await button(page, "Turn off").click();
  await page.getByRole("dialog").getByRole("button", { name: "Turn off" }).click();
  await saved("Turned off");
  await expect(card).toContainText("Off. People can only enter their username.");
});

test("somebody without permission doesn't see the settings", async ({ page, accounts }) => {
  await signIn(page, await accounts.createWithPassword(uniqueName(), "Synthetic Person"));
  await expect(page.getByRole("link", { name: "Settings", exact: true })).toHaveCount(0);
  await page.goto("/ui/settings");
  await expect(page.getByRole("main")).toContainText("You can't view the settings");
});

// There is only one branding, so these can't run at the same time.
test.describe("branding", () => {
  test.describe.configure({ mode: "serial" });

  const PANEL = "rgb(5, 44, 54)";
  const THEME = {
    format: 1,
    palette: TEAL,
    layout: "split",
    surface: "paper",
    welcome: { heading: "Good to see you" },
    ...ALL_PICTURES,
  };
  const main = (page: Page) => page.getByRole("main");
  const dialog = (page: Page) => page.getByRole("dialog");
  const inDialog = (page: Page, name: string) => dialog(page).getByRole("button", { name });
  const openTab = (page: Page, name: string) =>
    page.getByRole("tab", { name, exact: true }).click();
  const said = (page: Page, text: string) =>
    expect(page.getByRole("status").filter({ hasText: new RegExp(`^${text}$`) })).toBeVisible();
  const sidebar = (page: Page) =>
    page.getByRole("navigation", { name: "Main menu" }).locator("xpath=..");
  const preview = (page: Page, name: string) =>
    page.getByRole("figure").filter({ has: page.getByText(name, { exact: true }) });
  const openBranding = async (page: Page) => {
    await page.goto("/ui/settings/branding");
    await expect(heading(page)).toHaveText("Branding");
  };
  /** Confirm the changes, and unlock editing first if it has locked. */
  const publish = async (page: Page, user: Login) => {
    await button(page, "Publish").click();
    const unlocking = unlockDialog(page);
    await expect(dialog(page)).toBeVisible();
    if (await unlocking.isVisible()) {
      await unlock(page, user);
    }
    await inDialog(page, "Publish").click();
    await expect(main(page)).toContainText("The server published your changes");
  };
  const importTheme = async (page: Page, theme: unknown) => {
    await button(page, "Import").click();
    await dialog(page)
      .locator("input[type=file]")
      .setInputFiles({
        name: "branding.json",
        mimeType: "application/json",
        buffer: Buffer.from(JSON.stringify(theme)),
      });
    await inDialog(page, "Use this file").click();
    await expect(dialog(page)).toHaveCount(0);
  };

  test.afterEach(({ administrator }) => administrator.publishBranding(null));

  test("publish, export and reset", async ({ page, accounts, administrator, browser }) => {
    const user = await accounts.createWithPassword(uniqueName(), "Synthetic Publisher");
    await administrator.addToGroup(user, "domain_admins");
    await signIn(page, user);
    await page.getByRole("link", { name: "Settings", exact: true }).click();
    await page.getByRole("link", { name: "Set up the branding" }).click();
    await importTheme(page, THEME);

    // Both layouts, before anybody else sees them.
    const computer = preview(page, "Computer");
    const source = ({ data }: { data: string }) => `data:image/png;base64,${data}`;
    const pictures = computer.locator("img");
    await expect(pictures).toHaveAttribute("src", source(ALL_PICTURES.sign_in));
    await openTab(page, "Layout");
    await page.getByRole("radio", { name: "Centred" }).check();
    await expect(pictures).toHaveAttribute("src", source(ALL_PICTURES.logo));
    await page.getByRole("radio", { name: "Side by side" }).check();

    await button(page, "Publish").click();
    await unlock(page, user);
    await inDialog(page, "Publish").click();
    await expect(main(page)).toContainText("The server published your changes");
    await expect(sidebar(page)).toHaveCSS("background-color", PANEL);
    const { revision, theme } = await administrator.getBranding();
    expect(theme).toEqual(THEME);
    await expect(main(page)).toContainText(
      `Version on the server that answered ${revision.slice(0, 4)} ${revision.slice(4, 8)}`,
    );

    const context = await browser.newContext({ ignoreHTTPSErrors: true });
    const visitor = await context.newPage();
    await visitor.goto("/ui/");
    await expect(usernameField(visitor)).toBeVisible();
    // The picture beside the form, from the server.
    await expect
      .poll(() =>
        visitor.evaluate(() => Array.from(document.images, (image) => image.naturalWidth)),
      )
      .toEqual([600]);

    const downloading = page.waitForEvent("download");
    await button(page, "Export").click();
    const exported = await readFile(await (await downloading).path(), "utf8");
    expect(JSON.parse(exported)).toEqual(THEME);

    await openTab(page, "Images");
    await button(page, "Change the help picture").click();
    await dialog(page)
      .locator("input[type=file]")
      .setInputFiles({ name: "help.png", mimeType: "image/png", buffer: PICTURES.signed_out });
    await inDialog(page, "Use this file").click();
    await button(page, "Publish").click();
    // Somebody else publishes at the same time.
    await administrator.publishBranding({ format: 1, palette: TEAL });
    await inDialog(page, "Publish").click();
    await expect(page.getByRole("alert")).toContainText("Your last request changed nothing");
    await button(page, "Load").click();
    await said(page, "Loaded");
    // The draft stays whole. What it changes is now compared with the new branding.
    await expect(button(page, "Publish")).toBeEnabled();
    await expect(button(page, "Change the help picture")).toBeVisible();
    await button(page, "Discard").click();
    await inDialog(page, "Discard").click();
    await expect(button(page, "Add the help picture")).toBeVisible();

    await button(page, "Reset branding").click();
    await inDialog(page, "Reset").click();
    await said(page, "Reset");
    expect(await administrator.getBranding()).toMatchObject({ revision: "unset", theme: null });
    await expect(sidebar(page)).not.toHaveCSS("background-color", PANEL);
    await importTheme(page, JSON.parse(exported));
    await button(page, "Publish").click();
    await inDialog(page, "Publish").click();
    await expect(main(page)).toContainText("The server published your changes");
    // The same theme has the same revision, also after the way through a file.
    expect(await administrator.getBranding()).toMatchObject({ revision, theme: THEME });
    await context.close();
  });

  test("a person who can only publish the branding", async ({ page, accounts, administrator }) => {
    const user = await accounts.createWithPassword(uniqueName(), "Synthetic Delegate");
    const group = `${user.username}_publishers`;
    await accounts.createGroup(group, [user.username]);
    await administrator.delegateBranding(group);
    await accounts.limitPrivileges(user, 5);
    await signIn(page, user);
    await page.getByRole("link", { name: "Settings", exact: true }).click();
    await expect(page.getByRole("heading", { level: 2 })).toHaveText("Branding");
    await page.getByRole("link", { name: "Set up the branding" }).click();
    await button(page, "Choose colours").click();
    await field(page, "Background").fill(TEAL.panel);
    await button(page, "Publish").click();
    await unlock(page, user);
    await expect(dialog(page)).toContainText("Publish this branding?");

    // Editing locks again before the user confirms.
    await page.waitForTimeout(6_000);
    await inDialog(page, "Publish").click();
    await unlock(page, user);
    await expect(dialog(page)).toContainText("Publish this branding?");
    const other = await page.context().newPage();
    await openBranding(other);
    await expect(main(other)).toContainText("Nothing is published on the server that answered.");
    await other.close();
    await inDialog(page, "Cancel").click();
    await expect(field(page, "Background")).toHaveValue(TEAL.panel);
    await publish(page, user);
    await expect(sidebar(page)).toHaveCSS("background-color", PANEL);
  });

  test("what the server decides", async ({ page, accounts, administrator }) => {
    const user = await accounts.createWithPassword(uniqueName(), "Synthetic Publisher");
    await administrator.addToGroup(user, "domain_admins");
    await signIn(page, user);
    await openBranding(page);
    // This looks like nothing, and is still a theme.
    await importTheme(page, { format: 1, layout: "centred" });
    await publish(page, user);
    expect((await administrator.getBranding()).theme).toEqual({ format: 1, layout: "centred" });

    await openTab(page, "Layout");
    await page.getByLabel("Show the welcome card").check();
    const greeting = field(page, "Greeting (optional)");
    // A letter since Unicode 17, which the server does not know yet. The browser can't be sure.
    await greeting.fill("Hello \u{16EA0}");
    await openTab(page, "Colours");
    await button(page, "Publish").click();
    await inDialog(page, "Publish").click();
    await expect(page.getByRole("alert")).toContainText("The server didn't accept this greeting.");
    await expect(greeting).toBeFocused();
    await greeting.fill("Hello");
    await publish(page, user);
    const downloading = page.waitForEvent("download");
    await button(page, "Export").click();
    const exported = await readFile(await (await downloading).path(), "utf8");
    expect(JSON.parse(exported)).toEqual({
      format: 1,
      layout: "centred",
      welcome: { heading: "Hello" },
    });
  });

  test("an answer that is lost", async ({ page, accounts, administrator }) => {
    const user = await accounts.createWithPassword(uniqueName(), "Synthetic Publisher");
    await administrator.addToGroup(user, "domain_admins");
    await signIn(page, user);
    await openBranding(page);
    const theme = { format: 1, layout: "split" };
    await importTheme(page, theme);
    await button(page, "Publish").click();
    await unlock(page, user);
    // The server publishes it.
    await page.route(
      "**/v1/domain/_branding",
      async (route) => {
        await route.fetch();
        await route.abort();
      },
      { times: 1 },
    );
    await inDialog(page, "Publish").click();
    await expect(page.getByRole("alert")).toContainText(
      "The server didn't confirm your last request",
    );
    await expect(button(page, "Load")).toBeFocused();
    await button(page, "Load").click();
    await said(page, "Loaded");
    await expect(main(page)).toContainText("Nothing to publish right now");
    await expect(main(page)).toContainText("The server didn't confirm an earlier request.");
    expect((await administrator.getBranding()).theme).toEqual(theme);

    await button(page, "Reset branding").click();
    await inDialog(page, "Reset").click();
    await said(page, "Reset");
    // The draft is still there, and is something to publish again.
    await expect(button(page, "Publish")).toBeEnabled();
  });

  test("permission that somebody takes away", async ({ page, accounts, administrator }) => {
    const user = await accounts.createWithPassword(uniqueName(), "Synthetic Publisher");
    await administrator.addToGroup(user, "domain_admins");
    await administrator.publishBranding(THEME);
    await signIn(page, user);
    await openBranding(page);
    await openTab(page, "Layout");
    await page.getByRole("radio", { name: "Centred" }).check();
    await button(page, "Publish").click();
    await unlock(page, user);
    await administrator.removeFromGroup(user, "domain_admins");
    await inDialog(page, "Publish").click();
    // The page finds out after that, and still says what became of the request.
    await expect(dialog(page)).toHaveCount(0);
    await expect(main(page)).toContainText("You can't view the branding");
    await expect(main(page)).toContainText("The server didn't accept your last request.");
    await expect(page.getByRole("status").filter({ hasText: "Draft differs" })).toHaveCount(0);

    await administrator.addToGroup(user, "domain_admins");
    await page.reload();
    await openTab(page, "Layout");
    await expect(page.getByRole("radio", { name: "Side by side" })).toBeChecked();
  });

  test("somebody without permission", async ({ page, accounts }) => {
    await signIn(page, await accounts.createWithPassword(uniqueName(), "Synthetic Person"));
    await openBranding(page);
    await expect(main(page)).toContainText("You can't view the branding");
    await expect(button(page, "Import")).toHaveCount(0);
  });
});
