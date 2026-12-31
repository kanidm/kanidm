import { randomBytes } from "node:crypto";
import { expect, test, uniqueName } from "./accounts.ts";
import {
  button,
  enterUsername,
  expectSignedIn,
  field,
  heading,
  signIn,
  unlock,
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
