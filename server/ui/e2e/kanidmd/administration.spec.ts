import type { APIRequestContext, Page } from "@playwright/test";
import type { Accounts } from "../../dev/accounts.ts";
import { CLIENT_ORIGIN, SERVER_ORIGIN } from "../../dev/settings.ts";
import { expect, test, uniqueName } from "./accounts.ts";
import { button, field, heading, signIn, unlock } from "./pages.ts";

const main = (page: Page) => page.getByRole("main");
const link = (page: Page, name: string) => page.getByRole("link", { name, exact: true });
const search = (page: Page) => page.getByRole("searchbox");
const rows = (page: Page) => page.getByRole("rowheader").getByRole("link");
const tab = async (page: Page, name: string) => {
  await page.getByRole("tab", { name }).click();
  return page.getByRole("tabpanel", { name });
};
const saved = (page: Page, text: string) =>
  expect(page.getByRole("status").filter({ hasText: new RegExp(`^${text}$`) })).toBeVisible();

/** One pixel. */
const PNG = Buffer.from(
  "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==",
  "base64",
);

/** Create a person who is in these groups, and sign in as them. */
async function signInAs(page: Page, accounts: Accounts, ...groups: string[]) {
  const user = await accounts.createWithPassword(uniqueName(), "Synthetic Administrator");
  for (const group of groups) {
    await accounts.addToGroup(user, group);
  }
  await signIn(page, user);
  return user;
}

test("manage a person", async ({ page, accounts, browser }) => {
  const user = await signInAs(page, accounts, "idm_people_admins", "idm_group_admins");
  const name = uniqueName();
  await link(page, "People").click();
  await button(page, "New person").click();
  await unlock(page, user);
  await field(page, "Display name").fill("Erin Example");
  await field(page, "Username").fill(user.username);
  await field(page, "Email address").fill(`${name}@example.com`);
  await button(page, "Create").click();
  await expect(page.getByRole("alert")).toHaveText("That name is already in use.");
  await field(page, "Username").fill(name);
  await button(page, "Create").click();
  await expect(heading(page)).toHaveText("Erin Example");
  await expect(main(page)).toContainText(`${name}@localhost`);
  await expect(main(page)).toContainText("Active");

  await button(page, "Edit").click();
  await field(page, "Legal name").fill("Erin Legal");
  await field(page, "Valid until").fill("2020-01-02T03:04");
  await button(page, "Save").click();
  await saved(page, "Saved");
  await expect(main(page)).toContainText("Expired");
  await page.reload();
  await expect(main(page)).toContainText("Erin Legal");
  await button(page, "Edit").click();
  await expect(field(page, "Valid until")).toHaveValue("2020-01-02T03:04");
  await field(page, "Valid until").fill("");
  await button(page, "Save").click();
  await expect(main(page)).toContainText("No end date");

  const group = uniqueName();
  await accounts.createGroup(group);
  const groups = await tab(page, "Groups");
  await expect(link(page, "idm_all_persons")).toBeVisible();
  await button(page, "Add to group").click();
  await field(page, "Group").fill("no_such_group");
  await button(page, "Add").click();
  await expect(page.getByRole("alert")).toHaveText(/^No group has this name\./);
  await field(page, "Group").fill(group.slice(2));
  await page.getByRole("option", { name: group }).click();
  await button(page, "Add").click();
  await expect(groups.getByRole("link", { name: group })).toBeVisible();
  await button(page, `Remove ${group}`).click();
  await button(page, "Remove").click();
  await expect(groups.getByRole("link", { name: group })).toHaveCount(0);

  await tab(page, "Credentials");
  await button(page, "Create reset link").click();
  await button(page, "Create link").click();
  const reset = await page
    .getByRole("dialog")
    .getByText(/\/ui\/reset\?token=/)
    .textContent();
  const other = await browser.newContext({ ignoreHTTPSErrors: true });
  const person = await other.newPage();
  await person.goto(reset ?? "");
  await button(person, "Continue").click();
  await expect(person.getByRole("main")).toContainText("Erin Example");
  await other.close();
  await button(page, "Done").click();

  await link(page, "People").first().click();
  await search(page).fill(name.slice(3).toUpperCase());
  await expect(rows(page)).toHaveText(["Erin Example"]);
  await rows(page).click();
  await button(page, "Delete").click();
  await page.getByRole("dialog").getByRole("button", { name: "Delete" }).click();
  await saved(page, "Moved to the recycle bin");
  await expect(heading(page)).toHaveText("People");
  await page.goBack();
  await expect(heading(page)).toHaveText("Person not found");
});

test("manage a group", async ({ page, accounts }) => {
  const user = await signInAs(page, accounts, "idm_people_admins", "idm_group_admins");
  const person = await accounts.create(uniqueName(), "Synthetic Member");
  const nested = uniqueName();
  await accounts.createGroup(nested);
  const name = uniqueName();
  await link(page, "Groups").click();
  await button(page, "New group").click();
  await unlock(page, user);
  await field(page, "Name").fill(name);
  await field(page, "Description").fill(`About ${name}`);
  await button(page, "Create").click();
  await expect(heading(page)).toHaveText(name);

  await button(page, "Edit").click();
  await field(page, "Managed by").fill("nobody_at_all");
  await button(page, "Save").click();
  await expect(page.getByRole("alert")).toHaveText(/^No person, group or service account/);
  await field(page, "Managed by").fill(user.username);
  await button(page, "Add an address").click();
  await field(page, "Email address 1").fill(`${name}@example.com`);
  await button(page, "Save").click();
  await saved(page, "Saved");
  await expect(link(page, "Synthetic Administrator")).toBeVisible();

  await button(page, "Add member").click();
  await field(page, "Name").fill(person.username.slice(3));
  await page.getByRole("option", { name: "Synthetic Member" }).click();
  await button(page, "Add").click();
  await expect(main(page)).toContainText("1 member added to this group.");
  await expect(link(page, "Synthetic Member")).toBeVisible();
  await button(page, "Add member").click();
  await field(page, "Name").fill("nobody_at_all");
  await button(page, "Add").click();
  await expect(page.getByRole("alert")).toHaveText(/^No person, group or service account/);
  // This group administers the server, so the user can't see it.
  await field(page, "Name").fill("idm_service_desk");
  await button(page, "Add").click();
  await expect(main(page)).toContainText("idm_service_desk@localhost");
  await expect(link(page, "idm_service_desk@localhost")).toHaveCount(0);
  await button(page, "Add member").click();
  await field(page, "Name").fill(nested.slice(2));
  await page.getByRole("option", { name: nested }).click();
  await button(page, "Add").click();
  await expect(link(page, nested)).toBeVisible();
  await button(page, "Remove Synthetic Member").click();
  await button(page, "Remove").click();
  await expect(main(page)).toContainText("2 members added to this group.");
  await expect(link(page, "Synthetic Member")).toHaveCount(0);

  await link(page, "Groups").first().click();
  await search(page).fill(`ABOUT ${name}`);
  await expect(rows(page)).toHaveText([name]);
  await rows(page).click();
  await button(page, "Delete").click();
  await page.getByRole("dialog").getByRole("button", { name: "Delete" }).click();
  await expect(heading(page)).toHaveText("Groups");
});

test("built-in groups", async ({ page, accounts }) => {
  await signInAs(page, accounts, "idm_group_admins");
  await link(page, "Groups").click();
  await expect(heading(page)).toHaveText("Groups");
  await search(page).fill("idm_all_persons");
  await expect(main(page)).toContainText("No matches");
  await page.getByLabel("Show built-in groups").check();
  await rows(page).first().click();
  await expect(main(page)).toContainText("added by the server.");
  await expect(main(page)).toContainText("Built-in group");
  await expect(button(page, "Edit")).toHaveCount(0);
  await expect(button(page, "Add member")).toHaveCount(0);
});

test("the service desk only changes some details", async ({ page, accounts }) => {
  const user = await signInAs(page, accounts, "idm_service_desk");
  const person = await accounts.create(uniqueName(), "Synthetic Customer");
  await expect(link(page, "Groups")).toHaveCount(0);
  await link(page, "People").click();
  await expect(rows(page).first()).toBeVisible();
  await expect(button(page, "New person")).toHaveCount(0);
  await search(page).fill(person.username);
  await expect(rows(page)).toHaveText(["Synthetic Customer"]);
  await rows(page).click();
  await button(page, "Delete").click();
  await unlock(page, user);
  await saved(page, "You don't have permission to delete this person.");
  await expect(button(page, "Delete")).toHaveCount(0);
  await expect(await tab(page, "Groups")).toContainText(
    "You don't have permission to change them.",
  );
  await tab(page, "Credentials");
  await button(page, "Create reset link").click();
  await button(page, "Create link").click();
  await expect(page.getByRole("dialog")).toContainText("/ui/reset?token=");
});

test("manage an OAuth2 client", async ({ page, accounts }) => {
  const user = await signInAs(page, accounts, "idm_oauth2_admins");
  const [name, readers, editors] = [uniqueName(), uniqueName(), uniqueName()];
  await accounts.createGroup(readers);
  await accounts.createGroup(editors);
  const card = (title: string) =>
    page.locator("div.rounded-xl", {
      has: page.getByRole("heading", { name: title, exact: true }),
    });
  const items = (title: string) => card(title).getByRole("listitem");

  await link(page, "OAuth2 clients").click();
  await button(page, "New client").click();
  await unlock(page, user);
  await field(page, "Display name").fill("Synthetic Wiki");
  await field(page, "Name").fill(user.username);
  await field(page, "Home page").fill("https://wiki.example/start");
  await button(page, "Create").click();
  await expect(page.getByRole("alert")).toHaveText("That name is already in use.");
  await field(page, "Name").fill(name);
  await button(page, "Create").click();
  await expect(heading(page)).toHaveText("Synthetic Wiki");
  await expect(main(page)).toContainText("Confidential client");

  const administration = await page.request.get("/v1/self/_administration");
  expect(administration.ok()).toBe(true);
  // New servers have domain level 1.14, which can do this. It is off until somebody turns it on.
  expect(await administration.json()).toMatchObject({ dynamic_registration_available: true });
  const registration = await page.request.post(`/v1/oauth2/${name}/_registration/_query`, {
    data: JSON.stringify("status"),
    headers: { "Content-Type": "application/json", Origin: CLIENT_ORIGIN },
  });
  expect(registration.status()).toBe(200);
  expect(await registration.json()).toMatchObject({ status: { policy: null } });
  const current = await page.getByRole("tab", { selected: true }).innerText();
  await expect(await tab(page, "Connected apps")).toContainText(
    "Off. Nobody can connect an app this way.",
  );
  await tab(page, current);

  // What the application needs. The server has to know these addresses.
  const discovery = page.getByRole("definition").filter({ hasText: "/.well-known/" });
  const { pathname } = new URL((await discovery.textContent()) ?? "");
  expect(pathname).toBe(`/oauth2/openid/${name}/.well-known/openid-configuration`);
  const secret = async () => {
    const shown = page.getByRole("dialog").locator("code, .font-mono").first();
    await expect(shown).toHaveText(/^\w{20,}$/);
    const text = await shown.textContent();
    await button(page, "Done").click();
    return text;
  };
  await button(page, "Show secret").click();
  const first = await secret();
  await button(page, "Replace secret").click();
  await button(page, "Replace").click();
  expect(await secret()).not.toBe(first);

  await button(page, "Add address").click();
  await field(page, "Address").fill("https://wiki.example/callback");
  await button(page, "Add").click();
  await expect(items("Redirect addresses")).toHaveText([
    "https://wiki.example/startHome page",
    "https://wiki.example/callbackRemove",
  ]);
  await button(page, "Remove https://wiki.example/callback").click();
  await button(page, "Remove").click();
  await expect(items("Redirect addresses")).toHaveCount(1);

  await button(page, "Allow a group").click();
  for (const notGroup of ["no_such_group", user.username]) {
    await field(page, "Group").fill(notGroup);
    await button(page, "Allow").click();
    await expect(page.getByRole("alert")).toHaveText(/^No group has this name\./);
  }
  await field(page, "Group").fill(readers);
  await field(page, "Other scopes").fill("wiki:read");
  await button(page, "Allow").click();
  await expect(items("Who can sign in")).toContainText([/openid.*wiki:read/]);
  await expect(items("Who can sign in")).toContainText([readers]);
  await expect(main(page)).not.toContainText("Nobody can sign in yet.");
  await button(page, `Change ${readers}`).click();
  await field(page, "Other scopes").fill("");
  await page.getByRole("checkbox", { name: "email" }).uncheck();
  await button(page, "Save").click();
  await expect(items("Who can sign in")).not.toContainText(["wiki:read"]);
  await expect(items("Who can sign in")).toContainText([/openid, profile|profile, openid/]);

  await card("Extra scopes").getByRole("button", { name: "Add group" }).click();
  await field(page, "Group").fill(editors);
  await field(page, "Scopes").fill("admin");
  await button(page, "Add").click();
  await expect(items("Extra scopes")).toContainText(["admin"]);
  await button(page, `Remove ${editors}`).click();
  await button(page, "Remove").click();
  await expect(items("Extra scopes")).toHaveCount(0);

  await button(page, "Add claim").click();
  await field(page, "Claim").fill("role");
  await field(page, "Group").fill(readers);
  await field(page, "Values").fill("reader");
  await field(page, "Format").selectOption("One text, separated by commas");
  await button(page, "Add").click();
  await expect(items("Extra claims")).toContainText([
    /^roleOne text, separated by commas/,
    "reader",
  ]);
  await button(page, "Add group to role").click();
  await field(page, "Group").fill(editors);
  await field(page, "Values").fill("editor, reader");
  await button(page, "Add").click();
  await expect(items("Extra claims")).toHaveCount(3);
  await button(page, "Format of role").click();
  await field(page, "Format").selectOption("A list");
  await button(page, "Save").click();
  await expect(items("Extra claims").first()).toContainText("A list");
  for (const group of [readers, editors]) {
    await button(page, `Remove ${group} from role`).click();
    await button(page, "Remove").click();
    await expect(page.getByRole("dialog")).toHaveCount(0);
  }
  await expect(items("Extra claims")).toHaveCount(0);

  const advanced = await tab(page, "Advanced");
  await advanced.getByRole("button", { name: "Edit" }).click();
  await field(page, "Username format").selectOption(`Short: ${user.username}`);
  await field(page, "Proof key (PKCE)").selectOption("Not required (less secure)");
  await field(page, "Token signature").selectOption("RS256 (for older applications)");
  await field(page, "Refresh tokens work for (hours)").fill("1.5");
  await field(page, "Keep people signed in for (days)").fill("90");
  await field(page, "Old refresh tokens keep working for (hours)").fill("24");
  await button(page, "Save").click();
  await saved(page, "Saved");
  await page.reload();
  await expect(advanced).toContainText(`Short: ${user.username}`);
  await expect(advanced).toContainText("Not required (less secure)");
  await expect(advanced).toContainText("1.5 hours");
  await expect(advanced).toContainText("90 days");
  await expect(advanced).toContainText("24 hours");

  const [api, mail, host] = ["https://api.example/v1", "imaps://mail.example:993", "mail.example"];
  for (const address of [api, mail, host]) {
    await button(page, "Add resource").click();
    await field(page, "Address").fill(address);
    await button(page, "Add").click();
    await expect(items("Resources").getByText(address, { exact: true })).toBeVisible();
    // The server has another format for one than for several.
    await page.reload();
    await expect(items("Resources").getByText(address, { exact: true })).toBeVisible();
  }
  await button(page, `Remove ${api}`).click();
  await button(page, "Remove").click();
  await expect(items("Resources")).toHaveText([`${mail}Remove`, `${host}Remove`]);

  // The server creates a key for the other algorithm, and keeps the one that it used before.
  const inUse = items("Keys").filter({ hasText: "In use" });
  await expect(inUse).toHaveCount(2);
  await expect(inUse.filter({ hasText: "RS256" })).toHaveCount(1);
  await expect(items("Keys").filter({ hasText: "ES256" })).toContainText("Replaced");
  await button(page, "Replace keys").click();
  await button(page, "Replace").click();
  await expect(items("Keys").filter({ hasText: "Replaced" })).toHaveCount(4);
  await expect(items("Keys").filter({ hasText: "In use" })).toHaveCount(2);
  await items("Keys").filter({ hasText: "Replaced" }).getByRole("button").first().click();
  await button(page, "Revoke").click();
  await saved(page, "Key revoked");
  await expect(items("Keys").filter({ hasText: "Revoked" })).toHaveCount(1);

  await tab(page, "Details");
  await button(page, "Add image").click();
  const choose = (buffer: Buffer) =>
    field(page, "Image").setInputFiles({ name: "logo.png", mimeType: "image/png", buffer });
  await choose(Buffer.from("This is not an image"));
  await button(page, "Save").click();
  await expect(page.getByRole("alert")).toHaveText(/^This image can't be used\./);
  await choose(PNG);
  await button(page, "Save").click();
  const image = main(page).locator("img");
  await expect(image).toBeVisible();
  await expect
    .poll(() => image.evaluate((shown: HTMLImageElement) => shown.naturalWidth))
    .toBeGreaterThan(0);
  await button(page, "Remove image").click();
  await button(page, "Remove").click();
  await expect(image).toHaveCount(0);

  await link(page, "OAuth2 clients").first().click();
  await search(page).fill(name.slice(3).toUpperCase());
  await expect(rows(page)).toHaveText(["Synthetic Wiki"]);
  await rows(page).click();
  await button(page, "Delete").click();
  await page.getByRole("dialog").getByRole("button", { name: "Delete" }).click();
  await expect(heading(page)).toHaveText("OAuth2 clients");
});

test("turn on ADFS compatibility mode", async ({ page, accounts }) => {
  const user = await signInAs(page, accounts, "idm_oauth2_admins");
  const [first, second] = [uniqueName(), uniqueName()];
  const id = crypto.randomUUID();
  const dialog = page.getByRole("dialog");
  const items = (title: string) =>
    page
      .locator("div.rounded-xl", { has: page.getByRole("heading", { name: title, exact: true }) })
      .getByRole("listitem");
  const turnOn = async (name: string) => {
    await link(page, "OAuth2 clients").first().click();
    await button(page, "New client").click();
    if (name === first) {
      await unlock(page, user);
    }
    await field(page, "Display name").fill(name);
    await field(page, "Name").fill(name);
    await field(page, "Home page").fill("https://mail.example/");
    await field(page, "Type").selectOption("Public: in a browser or on a device");
    await button(page, "Create").click();
    await expect(heading(page)).toHaveText(name);
    await tab(page, "Advanced");
    await expect(main(page)).toContainText("Off. Most applications don't need this.");
    await button(page, "Turn on").click();
    await dialog.getByRole("button", { name: "Turn on" }).click();
    await saved(page, "Turned on");
  };

  await turnOn(first);
  // The server has to know this address.
  const address = items("ADFS compatibility mode").locator(".font-mono");
  const url = `${new URL(page.url()).origin}/adfs/.well-known/openid-configuration`;
  await expect(address).toHaveText(url);
  const discovery = await page.request.get(url);
  expect(discovery.status()).toBe(200);
  expect(await discovery.json()).toMatchObject({
    id_token_signing_alg_values_supported: ["RS256"],
  });
  await expect(items("Keys").filter({ hasText: "RS256" })).toContainText("In use");

  await button(page, "Add ID").click();
  await field(page, "Client ID").fill(id.toUpperCase());
  await button(page, "Add").click();
  await expect(items("Fixed client IDs")).toHaveText([`${id}Remove`]);
  await button(page, "Add resource").click();
  await field(page, "Address").fill("00000002-0000-0ff1-ce00-000000000000");
  await button(page, "Add").click();
  await expect(items("Resources")).toHaveText([
    "00000002-0000-0ff1-ce00-000000000000Only used in ADFS compatibility mode.Remove",
  ]);

  await button(page, "Turn off").click();
  await dialog.getByRole("button", { name: "Turn off" }).click();
  await saved(page, "Turned off");
  await expect(items("Fixed client IDs")).toHaveCount(1);
  await page.reload();
  await tab(page, "Advanced");
  await expect(button(page, "Turn on")).toBeVisible();

  // The ID still belongs to the first client.
  await turnOn(second);
  await button(page, "Add ID").click();
  await field(page, "Client ID").fill(id);
  await button(page, "Add").click();
  await expect(page.getByRole("alert")).toHaveText("Another client already has this ID.");
  await page.reload();
  await tab(page, "Advanced");
  await expect(main(page)).toContainText(`applications can use ${second} as their client ID`);
});

/** What the server answers to software that uses this token. */
const useToken = (request: APIRequestContext, token: string) =>
  request.get(`${SERVER_ORIGIN}/v1/self`, { headers: { Authorization: `Bearer ${token}` } });

test("manage a service account", async ({ page, accounts, browser, request }) => {
  const manager = await accounts.createWithPassword(uniqueName(), "Synthetic Manager");
  const user = await signInAs(page, accounts, "idm_service_account_admins");
  const [name, team] = [uniqueName(), uniqueName()];
  await accounts.createGroup(team, [manager.username]);

  // The administrator creates it, but can't use it.
  await link(page, "Service accounts").click();
  await button(page, "New service account").click();
  await unlock(page, user);
  await field(page, "Display name").fill("Synthetic Software");
  await field(page, "Name").fill(name);
  await field(page, "Managed by").fill("nobody_at_all");
  await button(page, "Create").click();
  await expect(page.getByRole("alert")).toHaveText(/^No person, group or service account/);
  await field(page, "Managed by").fill(team);
  await button(page, "Create").click();
  await expect(heading(page)).toHaveText("Synthetic Software");
  await expect(main(page)).toContainText(`${name}@localhost`);
  const list = page.getByRole("tabpanel", { name: "API tokens" });
  await expect(list).toContainText("No tokens yet.");
  await expect(list).toContainText(
    `You can't create tokens for this account, but ${team} can. You can change who manages it in the details.`,
  );
  await expect(button(page, "Create token")).toHaveCount(0);

  const other = await browser.newContext({ ignoreHTTPSErrors: true });
  const managing = await other.newPage();
  await signIn(managing, manager);
  await link(managing, "Service accounts").click();
  await expect(rows(managing)).toHaveText(["Synthetic Software"]);
  await expect(button(managing, "New service account")).toHaveCount(0);
  await rows(managing).click();
  const mine = await tab(managing, "API tokens");
  const create = async (label: string, length: string) => {
    await field(managing, "Label").fill(label);
    await field(managing, "Length").selectOption(length);
    await button(managing, "Create").click();
    const shown = managing
      .getByRole("dialog", { name: "Your new token" })
      .getByText(/^[\w-]+\.[\w-]+\.[\w-]+$/);
    const token = (await shown.textContent()) ?? "";
    await button(managing, "Done").click();
    return token;
  };
  await button(managing, "Create token").click();
  await unlock(managing, manager);
  const long = await create("Standard", "Standard");
  await button(managing, "Create token").click();
  const short = await create("Short", "Short: up to 128 characters");
  expect(short.length).toBeLessThanOrEqual(128);
  await expect(mine.getByRole("listitem")).toHaveText([/^ShortRead only/, /^StandardRead only/]);
  for (const token of [long, short]) {
    const response = await useToken(request, token);
    expect(response.status()).toBe(200);
    expect(await response.text()).toContain(name);
  }

  // The server still accepts a new standard token for five minutes, so only the short one shows
  // that revoking works.
  await button(managing, "Revoke Short").click();
  await button(managing, "Revoke").click();
  await saved(managing, "Token revoked");
  await expect(mine.getByRole("listitem")).toHaveText([/^Standard/]);
  expect((await useToken(request, short)).status()).toBe(401);

  // The end of the account applies to every token at once.
  await tab(managing, "Details");
  await button(managing, "Edit").click();
  await expect(field(managing, "Name")).toHaveCount(0);
  await expect(field(managing, "Managed by")).toHaveCount(0);
  await field(managing, "Valid until").fill("2020-01-02T03:04");
  await button(managing, "Save").click();
  await saved(managing, "Saved");
  await expect(main(managing)).toContainText("Expired");
  expect((await useToken(request, long)).status()).toBe(401);
  await other.close();

  // The administrator can revoke a token that somebody else created.
  await page.reload();
  await button(page, "Revoke Standard").click();
  await button(page, "Revoke").click();
  await saved(page, "Token revoked");
  await expect(list).toContainText("No tokens yet.");
  await button(page, "Delete").click();
  await page.getByRole("dialog").getByRole("button", { name: "Delete" }).click();
  await saved(page, "Moved to the recycle bin");
  await expect(heading(page)).toHaveText("Service accounts");
});

test("the account for people who haven't signed in", async ({ page, accounts }) => {
  const user = await signInAs(page, accounts, "idm_service_account_admins");
  await link(page, "Service accounts").click();
  await search(page).fill("anonymous");
  await expect(rows(page)).toHaveText(["Anonymous"]);
  await rows(page).click();
  await expect(main(page)).toContainText("This account is part of the server");
  await expect(button(page, "Delete")).toHaveCount(0);
  await button(page, "Edit").click();
  await unlock(page, user);
  await expect(button(page, "Add an address")).toBeVisible();
  await expect(page.getByRole("textbox")).toHaveCount(0);
});

test("people without a role administer nothing", async ({ page, accounts }) => {
  await signInAs(page, accounts);
  await expect(page.getByText("Administration")).toHaveCount(0);
  for (const [path, text] of [
    ["people", "You can't view people"],
    ["groups", "You can't view groups"],
    ["oauth2-clients", "You can't view OAuth2 clients"],
    ["service-accounts", "You can't view service accounts"],
    ["custom-fields", "You can't view custom fields"],
  ]) {
    await page.goto(`/ui/${path}`);
    await expect(main(page)).toContainText(text ?? "");
  }
});
