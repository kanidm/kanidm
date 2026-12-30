import type { Page } from "@playwright/test";
import { CODE, PASSWORD, expect, json, returnToPage, test as base, unreachable } from "./api.ts";
import { checkAccessibility } from "./accessibility.ts";
import { ADMINS, EVERYBODY, NOTES, STAFF, WIKI } from "./directory.ts";

/** The user can manage people, groups and OAuth2 clients, and has unlocked editing. */
const test = base.extend<{ admin: void }>({
  admin: [
    async ({ api }, use) => {
      api.directory.administer();
      api.unlock();
      await use();
    },
    { auto: true },
  ],
});

const button = (page: Page, name: string) => page.getByRole("button", { name, exact: true });
const link = (page: Page, name: string) => page.getByRole("link", { name, exact: true });
const field = (page: Page, name: string) => page.getByLabel(name, { exact: true });
const heading = (page: Page) => page.getByRole("heading", { level: 1 });
const main = (page: Page) => page.getByRole("main");
const alert = (page: Page) => page.getByRole("alert");
const dialog = (page: Page) => page.getByRole("dialog");
const rows = (page: Page) => page.getByRole("rowheader").getByRole("link");
const details = (page: Page) => page.getByRole("definition");
const toast = (page: Page, text: string) =>
  page.getByRole("status").filter({ hasText: new RegExp(`^${text}$`) });
const tab = async (page: Page, name: string) => {
  await page.getByRole("tab", { name }).click();
  return page.getByRole("tabpanel", { name });
};
/** The rows of the card with this title. */
const items = (page: Page, title: string) =>
  page
    .locator("div.rounded-xl", { has: page.getByRole("heading", { name: title, exact: true }) })
    .getByRole("listitem");
const PATH = `/ui/oauth2-clients/${WIKI.id}`;
const API = `/v1/oauth2/${WIKI.id}`;

test("list", async ({ page, api }) => {
  await page.goto("/ui/");
  await link(page, "OAuth2 clients").click();
  await expect(heading(page)).toHaveText("OAuth2 clients");
  await expect(page.getByRole("row")).toHaveText([
    "NameHome pageType",
    "Notesnoteshttps://notes.example/Public",
    "Team Wikiwikihttps://wiki.example/Confidential",
  ]);
  await expect(page.getByRole("searchbox")).toHaveAttribute("placeholder", "Name or client ID");
  await page.getByRole("searchbox").fill("TEAM");
  await expect(rows(page)).toHaveText(["Team Wiki"]);
  await rows(page).click();
  await expect(page).toHaveURL(PATH);
  await expect(heading(page)).toHaveText("Team Wiki");
  await expect(main(page)).toContainText("Confidential client");

  api.directory.administration.oauth2_client = { view: false, create: false };
  await page.goto("/ui/oauth2-clients");
  await expect(main(page)).toContainText("You can't view OAuth2 clients");
  await expect(link(page, "OAuth2 clients")).toHaveCount(0);
});

for (const [type, path, badge] of [
  ["Confidential: on a server, with a secret", "_basic", "Confidential client"],
  ["Public: in a browser or on a device", "_public", "Public client"],
] as const) {
  test(`create: ${badge}`, async ({ page, api }) => {
    await page.goto("/ui/oauth2-clients");
    await button(page, "New client").click();
    await expect(page.getByRole("dialog", { name: "New OAuth2 client" })).toBeVisible();
    await field(page, "Display name").fill("Cloud");
    await field(page, "Name").fill("wiki");
    await field(page, "Home page").fill("cloud.example");
    await field(page, "Type").selectOption(type);
    await button(page, "Create").click();
    await expect(alert(page)).toHaveText("Enter a full address, including https://.");
    await field(page, "Home page").fill("https://cloud.example");
    await button(page, "Create").click();
    await expect(alert(page)).toHaveText("That name is already in use.");
    await field(page, "Name").fill("cloud");
    await button(page, "Create").click();

    await expect(heading(page)).toHaveText("Cloud");
    expect(api.directory.changes.at(-1)).toEqual([
      "POST",
      `/scim/v1/OAuth2Service/${path}`,
      {
        displayname: "Cloud",
        name: "cloud",
        oauth2_rs_origin_landing: "https://cloud.example",
      },
    ]);
    await expect(main(page)).toContainText(badge);
    // This is what the application needs next.
    await expect(main(page)).toContainText("Connect the application");
    await expect(main(page)).toContainText("Nobody can sign in yet.");
    await button(page, "Allow a group").click();
    await expect(dialog(page)).toContainText("Its members can then sign in to Cloud.");
    await field(page, "Group").fill("all_pers");
    // The server decides who is in this one, but it can still have access.
    await page.getByRole("option", { name: EVERYBODY.name }).click();
    await button(page, "Allow").click();
    await expect(toast(page, "Added")).toBeVisible();
    await expect(page.getByRole("tab", { name: "Access" })).toHaveAttribute(
      "aria-selected",
      "true",
    );
    await expect(main(page)).not.toContainText("Nobody can sign in yet.");
    await expect(items(page, "Who can sign in")).toHaveText([
      "idm_all_personsopenid, profile, emailChangeRemove",
    ]);
  });
}

test("change details", async ({ page, api }) => {
  await page.goto(PATH);
  await expect(details(page).first()).toHaveText("Team Wiki");
  await button(page, "Edit").first().click();
  await expect(main(page)).toContainText("nobody can sign in until you change it");
  await field(page, "Home page").fill("wiki");
  await field(page, "Name").fill(NOTES.name);
  await button(page, "Save").click();
  await expect(alert(page)).toHaveText("Enter a full address, including https://.");
  await field(page, "Home page").fill("https://team.example/start");
  await button(page, "Save").click();
  await expect(alert(page)).toHaveText("That name is already in use.");
  await field(page, "Name").fill("team");
  await button(page, "Save").click();
  await expect(toast(page, "Saved")).toBeVisible();
  expect(api.directory.changes.at(-1)).toEqual([
    "PUT",
    "/scim/v1/Entry",
    {
      id: WIKI.id,
      extAccessCheck: true,
      name: "team",
      oauth2_rs_origin_landing: "https://team.example/start",
    },
  ]);
});

test("image", async ({ page, api }) => {
  await page.goto(PATH);
  await expect(main(page)).toContainText("they see the first letter of the name");
  await button(page, "Add image").click();
  await button(page, "Save").click();
  await expect(alert(page)).toHaveText("Choose an image.");
  const choose = (mimeType: string, bytes = 10) =>
    field(page, "Image").setInputFiles({
      name: "image.png",
      mimeType,
      buffer: Buffer.alloc(bytes, "x"),
    });
  for (const [type, bytes] of [
    ["text/plain", 10],
    ["image/png", 256 * 1024 + 1],
  ] as const) {
    await choose(type, bytes);
    await button(page, "Save").click();
    await expect(alert(page)).toHaveText(/^This image can't be used\./);
  }
  expect(api.directory.changes).toEqual([]);
  // The server looks at what is in the file.
  await choose("image/png");
  api.directory.answers.push(json({ invalidattribute: "image" }, 400));
  await button(page, "Save").click();
  await expect(alert(page)).toHaveText(/^This image can't be used\./);
  await button(page, "Save").click();
  await expect(toast(page, "Saved")).toBeVisible();
  const [method, path, body] = api.directory.changes.at(-1) ?? [];
  expect([method, path]).toEqual(["POST", `${API}/_image`]);
  expect(body).toContain('name="image"; filename="image.png"');
  await expect(main(page).locator("img")).toHaveAttribute("src", `${API}/_image?hash`);

  await button(page, "Remove image").click();
  await button(page, "Remove").click();
  await expect(main(page).locator("img")).toHaveCount(0);
  await expect(button(page, "Add image")).toBeVisible();
});

test.describe("connection", () => {
  test("addresses and secret", async ({ page, api, context }) => {
    await context.grantPermissions(["clipboard-read", "clipboard-write"]);
    // Seeing the secret needs no unlocking.
    api.lock();
    await page.goto(PATH);
    await tab(page, "Connection");
    const origin = new URL(page.url()).origin;
    await expect(details(page)).toHaveText([
      "wiki",
      `${origin}/oauth2/openid/wiki/.well-known/openid-configuration`,
      `${origin}/oauth2/openid/wiki`,
      `${origin}/oauth2/authorise`,
      `${origin}/oauth2/token`,
      `${origin}/oauth2/openid/wiki/userinfo`,
      `${origin}/oauth2/openid/wiki/public_key.jwk`,
      "Show secretReplace secret",
    ]);
    // Every one can be copied with the keyboard, in the same order.
    await button(page, "Copy Client ID").focus();
    for (const name of [
      "Discovery address",
      "Issuer",
      "Authorisation address",
      "Token address",
      "User information address",
      "Public keys address",
    ]) {
      await page.keyboard.press("Tab");
      await expect(button(page, `Copy ${name}`)).toBeFocused();
    }
    await page.keyboard.press("Enter");
    await expect
      .poll(() => page.evaluate(() => navigator.clipboard.readText()))
      .toBe(`${origin}/oauth2/openid/wiki/public_key.jwk`);
    await page.keyboard.press("Tab");
    await expect(button(page, "Show secret")).toBeFocused();

    await button(page, "Show secret").click();
    await expect(page.getByRole("dialog", { name: "Client secret for Team Wiki" })).toContainText(
      "synthetic-secret-1",
    );
    await button(page, "Done").click();
    await expect(page.getByText("synthetic-secret-1")).toHaveCount(0);
    await expect(button(page, "Show secret")).toBeFocused();

    api.directory.secret = json("databaseerror", 500);
    await button(page, "Show secret").click();
    await expect(dialog(page).getByRole("alert")).toBeVisible();
    api.directory.secret = json(null);
    await button(page, "Try again").click();
    await expect(dialog(page)).toContainText("You don't have permission to see the secret.");
  });

  test("replace the secret", async ({ page, api }) => {
    await page.goto(PATH);
    await tab(page, "Connection");
    await button(page, "Replace secret").click();
    await expect(dialog(page)).toContainText("nobody can sign in to Team Wiki until");
    api.directory.answers.push(json("accessdenied", 403));
    await button(page, "Replace").click();
    await expect(alert(page)).toHaveText(
      "You don't have permission to change this client. Nothing was changed.",
    );
    // Without an answer, trying again could replace the new one.
    api.directory.answers.push(unreachable);
    await button(page, "Replace").click();
    await expect(alert(page)).toHaveText(
      /^The server didn't confirm whether the secret was replaced/,
    );
    api.directory.answers.push(json("accessdenied", 403));
    await button(page, "Replace").click();
    await expect(alert(page)).toHaveText([
      /^You don't have permission to change this client\./,
      /^The server didn't confirm/,
    ]);
    // This is still true when editing locks.
    api.lock();
    await page.evaluate(returnToPage);
    await expect(dialog(page)).toContainText("Editing has locked again.");
    await expect(alert(page)).toHaveText(/^The server didn't confirm/);
    api.unlock();
    await page.evaluate(returnToPage);
    await expect(dialog(page)).not.toContainText("Editing has locked again.");
    // The old one is gone, even if the new one can't be shown.
    api.directory.secret = unreachable;
    await button(page, "Replace").click();
    await expect(dialog(page)).toContainText("The old one no longer works.");
    await expect(dialog(page).getByRole("alert")).toContainText("Can't reach the server");
    api.directory.secret = null;
    await button(page, "Try again").click();
    await expect(dialog(page)).toContainText("synthetic-secret-2");
    expect(api.directory.changes.map(([method, path]) => [method, path])).toEqual([
      ["DELETE", `${API}/_attr/oauth2_rs_basic_secret`],
      ["DELETE", `${API}/_attr/oauth2_rs_basic_secret`],
      ["DELETE", `${API}/_attr/oauth2_rs_basic_secret`],
      ["DELETE", `${API}/_attr/oauth2_rs_basic_secret`],
    ]);
  });

  test("redirect addresses", async ({ page, api }) => {
    await page.goto(PATH);
    await tab(page, "Connection");
    await expect(items(page, "Redirect addresses")).toHaveText([
      "https://wiki.example/Home page",
      "https://wiki.example/callbackRemove",
    ]);
    await button(page, "Add address").click();
    for (const [address, problem] of [
      ["wiki", "Enter a full address, including https://."],
      ["https://wiki.example", "This address is already in the list."],
      ["http://wiki.example/", "Use https://."],
      ["https://wiki.example/#a", "Leave out the #"],
    ] as const) {
      await field(page, "Address").fill(address);
      await button(page, "Add").click();
      await expect(alert(page)).toContainText(problem);
      await expect(field(page, "Address")).toBeFocused();
    }
    expect(api.directory.changes).toEqual([]);
    await field(page, "Address").fill("com.example.wiki:/callback");
    await button(page, "Add").click();
    await expect(items(page, "Redirect addresses")).toHaveCount(3);
    await button(page, "Remove https://wiki.example/callback").click();
    await button(page, "Remove").click();
    await expect(items(page, "Redirect addresses")).toHaveText([
      /Home page$/,
      /^com\.example\.wiki:\/callback/,
    ]);
    expect(api.directory.changes).toEqual([
      ["POST", `${API}/_attr/oauth2_rs_origin`, ["com.example.wiki:/callback"]],
      ["DELETE", `${API}/_attr/oauth2_rs_origin`, ["https://wiki.example/callback"]],
    ]);
  });
});

test("addresses that the server refuses", async ({ page, api }) => {
  const [http, local] = ["http://wiki.example/callback", "http://localhost/callback"];
  Object.assign(api.directory.entries.find(({ id }) => id === WIKI.id) ?? {}, {
    oauth2_rs_origin: [http, local],
  });
  await page.goto(PATH);
  await tab(page, "Connection");
  await expect(items(page, "Redirect addresses")).toHaveText([
    "https://wiki.example/Home page",
    `${http}The server refuses this one, because another address uses https://.Remove`,
    `${local}Remove`,
  ]);
});

test.describe("access", () => {
  test("who can sign in", async ({ page, api }) => {
    await page.goto(PATH);
    await tab(page, "Access");
    const groups = items(page, "Who can sign in");
    await expect(groups).toHaveText(["staffopenid, profile, wiki:readChangeRemove"]);
    await button(page, "Allow group").click();
    await field(page, "Group").fill("nobody");
    await button(page, "Allow").click();
    await expect(alert(page)).toHaveText("No group has this name. Check it, then try again.");
    await field(page, "Group").fill("Staff");
    await button(page, "Allow").click();
    await expect(alert(page)).toHaveText("This group is already in the list. Change it there.");
    await field(page, "Group").fill(ADMINS.name);
    for (const scope of ["openid", "profile", "email"]) {
      await page.getByRole("checkbox", { name: scope }).uncheck();
    }
    await button(page, "Allow").click();
    await expect(alert(page)).toHaveText("Choose or enter at least one scope.");
    await field(page, "Other scopes").fill("a b!");
    await button(page, "Allow").click();
    await expect(alert(page)).toHaveText(/^Use letters, numbers and underscores in a scope\./);
    await page.getByRole("checkbox", { name: "groups" }).check();
    await field(page, "Other scopes").fill("wiki:read, wiki:read  wiki:write");
    await button(page, "Allow").click();
    await expect(groups).toHaveCount(2);
    expect(api.directory.changes.at(-1)).toEqual([
      "POST",
      `${API}/_scopemap/${ADMINS.name}`,
      ["groups", "wiki:read", "wiki:write"],
    ]);

    await button(page, "Change staff").click();
    await expect(field(page, "Other scopes")).toHaveValue("wiki:read");
    await expect(page.getByRole("checkbox", { checked: true })).toHaveCount(2);
    await expect(field(page, "Group")).toHaveCount(0);
    await page.getByRole("checkbox", { name: "email" }).check();
    await button(page, "Save").click();
    await expect(toast(page, "Saved")).toBeVisible();
    expect(api.directory.changes.at(-1)).toEqual([
      "POST",
      `${API}/_scopemap/${STAFF.id}`,
      ["openid", "profile", "email", "wiki:read"],
    ]);

    await button(page, "Remove staff").first().click();
    await expect(dialog(page)).toContainText("can't sign in to Team Wiki any more");
    await button(page, "Remove").click();
    await expect(groups).toHaveCount(1);
    expect(api.directory.changes.at(-1)?.slice(0, 2)).toEqual([
      "DELETE",
      `${API}/_scopemap/${STAFF.id}`,
    ]);
    await link(page, ADMINS.name).first().click();
    await expect(heading(page)).toHaveText(ADMINS.name);
  });

  test("extra scopes", async ({ page, api }) => {
    await page.goto(PATH);
    await tab(page, "Access");
    const groups = items(page, "Extra scopes");
    await expect(groups).toHaveText([`${ADMINS.name}adminChangeRemove`]);
    await button(page, "Add group").first().click();
    await expect(page.getByRole("checkbox")).toHaveCount(0);
    await field(page, "Group").fill("staff");
    await button(page, "Add").click();
    await expect(alert(page)).toHaveText("Enter at least one scope.");
    await field(page, "Scopes").fill("read");
    await button(page, "Add").click();
    await expect(groups).toHaveCount(2);
    expect(api.directory.changes).toEqual([["POST", `${API}/_sup_scopemap/staff`, ["read"]]]);
  });

  test("extra claims", async ({ page, api }) => {
    await page.goto(PATH);
    await tab(page, "Access");
    const claims = items(page, "Extra claims");
    await expect(claims).toHaveText(["roleA listAdd groupFormat", "staffeditorChangeRemove"]);
    await button(page, "Add claim").click();
    await button(page, "Add").click();
    await expect(alert(page)).toHaveText([
      "Enter a name.",
      "Enter a name.",
      "Enter at least one value.",
    ]);
    await field(page, "Claim").fill("role");
    await field(page, "Group").fill("nobody");
    await field(page, "Values").fill("a, b!");
    await button(page, "Add").click();
    await expect(alert(page)).toHaveText([
      "This claim is already in the list. Add the group there.",
      /^Use letters, numbers and underscores in a value\./,
    ]);
    await field(page, "Claim").fill("name");
    await button(page, "Add").click();
    await expect(alert(page).first()).toHaveText(/^The server writes this claim itself\./);
    await field(page, "Claim").fill("team");
    await field(page, "Values").fill("a, b");
    await field(page, "Format").selectOption("One text, separated by commas");
    await button(page, "Add").click();
    await expect(alert(page)).toHaveText("No group has this name. Check it, then try again.");
    await field(page, "Group").fill("staff");
    await button(page, "Add").click();
    await expect(claims).toHaveText([
      /^role/,
      /^staffeditor/,
      "teamOne text, separated by commasAdd groupFormat",
      "staffa, bChangeRemove",
    ]);
    expect(api.directory.changes.slice(-2)).toEqual([
      ["POST", `${API}/_claimmap/team`, "csv"],
      ["POST", `${API}/_claimmap/team/staff`, ["a", "b"]],
    ]);

    await button(page, "Add group to role").click();
    await field(page, "Group").fill(ADMINS.name);
    await field(page, "Values").fill("admin");
    await button(page, "Add").click();
    await expect(claims).toHaveCount(5);
    // This does not change the format.
    expect(api.directory.changes.at(-1)).toEqual([
      "POST",
      `${API}/_claimmap/role/${ADMINS.name}`,
      ["admin"],
    ]);

    await button(page, "Change staff in role").click();
    await expect(field(page, "Values")).toHaveValue("editor");
    await field(page, "Values").fill("reader");
    await button(page, "Save").click();
    await expect(claims.filter({ hasText: "reader" })).toHaveCount(1);
    await button(page, "Format of team").click();
    await field(page, "Format").selectOption("One text, separated by spaces");
    await button(page, "Save").click();
    await expect(main(page)).toContainText("separated by spaces");

    await button(page, "Remove staff from role").click();
    await expect(dialog(page)).not.toContainText("also removes the claim");
    await button(page, "Cancel").click();
    await button(page, "Remove staff from team").click();
    await expect(dialog(page)).toContainText("This also removes the claim");
    await button(page, "Remove").click();
    await expect(claims).toHaveCount(3);
  });

  test("what a user of the application can see", async ({ page, api }) => {
    api.directory.readable = ["class", "name", "displayname", "oauth2_rs_origin_landing"];
    api.directory.changeable = [];
    await page.goto(PATH);
    await tab(page, "Connection");
    await expect(details(page)).toHaveCount(7);
    await expect(main(page)).not.toContainText("Client secret");
    await expect(items(page, "Redirect addresses")).toHaveText([
      "https://wiki.example/Home page",
      "You don't have permission to see this.",
    ]);
    await tab(page, "Access");
    const hidden = main(page)
      .getByText("You don't have permission to see this.")
      .filter({ visible: true });
    await expect(hidden).toHaveCount(3);
    await expect(main(page)).not.toContainText("Nobody can sign in yet.");
    await tab(page, "Advanced");
    await expect(hidden).toHaveCount(1);
  });

  test("groups that the user can't see", async ({ page, api }) => {
    api.directory.administration.group = { view: false, create: false };
    api.directory.list = json({ schemas: [], totalResults: 0, resources: [] });
    await page.goto(PATH);
    await tab(page, "Access");
    await expect(items(page, "Who can sign in")).toContainText(["staff@example.com"]);
    await expect(main(page).getByRole("link")).toHaveCount(0);
    await button(page, "Allow group").click();
    await expect(dialog(page)).toContainText("You can't see groups, so enter the exact name.");
  });
});

test.describe("advanced", () => {
  test("settings", async ({ page, api }) => {
    await page.goto(PATH);
    const panel = await tab(page, "Advanced");
    const settings = panel.getByRole("definition");
    await expect(settings).toHaveText([
      "With the domain: alice@example.com",
      "Yes",
      "Required",
      "ES256",
      "16 hours (default)",
    ]);
    await panel.getByRole("button", { name: "Edit" }).click();
    await expect(field(page, "Username format")).toBeFocused();
    await field(page, "Username format").selectOption("Short: alice");
    await field(page, "Proof key (PKCE)").selectOption("Not required (less secure)");
    await field(page, "Token signature").selectOption("RS256 (for older applications)");
    for (const hours of ["-1", "0", "many", "9999999"]) {
      await field(page, "Refresh tokens work for (hours)").fill(hours);
      await button(page, "Save").click();
      await expect(alert(page)).toHaveText("Enter a number above 0, or leave it empty.");
    }
    await field(page, "Refresh tokens work for (hours)").fill("1.5");
    await button(page, "Save").click();
    await expect(settings).toHaveText([
      "Short: alice",
      "Yes",
      "Not required (less secure)",
      "RS256 (for older applications)",
      "1.5 hours",
    ]);
    expect(api.directory.changes).toEqual([
      [
        "PUT",
        "/scim/v1/Entry",
        {
          id: WIKI.id,
          extAccessCheck: true,
          oauth2_prefer_short_username: true,
          oauth2_allow_insecure_client_disable_pkce: true,
          oauth2_id_token_algorithm: "RS256",
          oauth2_refresh_token_expiry: 5400,
        },
      ],
    ]);
  });

  test("a public client", async ({ page }) => {
    await page.goto(`/ui/oauth2-clients/${NOTES.id}`);
    const settings = (await tab(page, "Advanced")).getByRole("definition");
    await expect(settings).toHaveText([/^With the domain/, "ES256", /default/, "Not allowed"]);
    await tab(page, "Connection");
    await expect(details(page)).toHaveCount(8);
    await expect(details(page).last()).toHaveText("None. Public clients can't keep one.");
    await expect(button(page, "Show secret")).toHaveCount(0);
  });

  test("resources", async ({ page, api }) => {
    await page.goto(PATH);
    await tab(page, "Advanced");
    const resources = items(page, "Resources");
    await expect(main(page)).toContainText("No resources.");
    await button(page, "Add resource").click();
    await expect(field(page, "Address")).toBeFocused();
    for (const [address, problem] of [
      ["", "Enter a full address"],
      ["mail.example.com:993", "Enter a full address"],
      ["Mail.example.com", "its name in lowercase"],
      ["https://api.example.com/#a", "Leave out the #"],
    ] as const) {
      await field(page, "Address").fill(address);
      await button(page, "Add").click();
      await expect(alert(page)).toContainText(problem);
      await expect(field(page, "Address")).toBeFocused();
    }
    expect(api.directory.changes).toEqual([]);
    await field(page, "Address").fill("https://api.example.com/v1");
    await button(page, "Add").click();
    await expect(resources).toHaveText(["https://api.example.com/v1Remove"]);

    // Applications have to send exactly the same text, so this is another one.
    await button(page, "Add resource").click();
    await field(page, "Address").fill("https://api.example.com/v1");
    await button(page, "Add").click();
    await expect(alert(page)).toHaveText("This address is already in the list.");
    await field(page, "Address").fill("https://api.example.com/v1/");
    await button(page, "Add").click();
    await expect(resources).toHaveCount(2);

    await button(page, "Remove https://api.example.com/v1").click();
    await expect(dialog(page)).toContainText(
      "The application loses its access to https://api.example.com/v1 once every server has this change.",
    );
    await button(page, "Remove").click();
    await expect(resources).toHaveText(["https://api.example.com/v1/Remove"]);
    await button(page, "Add resource").click();
    await field(page, "Address").fill("mail.example.com");
    await button(page, "Add").click();
    await expect(resources).toHaveCount(2);
    const path = `${API}/_attr/oauth2_rs_resource_indicators`;
    expect(api.directory.changes).toEqual([
      ["POST", path, ["https://api.example.com/v1"]],
      ["POST", path, ["https://api.example.com/v1/"]],
      ["DELETE", path, ["https://api.example.com/v1"]],
      ["POST", path, ["mail.example.com"]],
    ]);
  });

  test("a resource that the user can't add after all", async ({ page, api }) => {
    await page.goto(PATH);
    await tab(page, "Advanced");
    await button(page, "Add resource").click();
    await field(page, "Address").fill("https://api.example.com/v1");
    await page.route(`**${API}/_attr/oauth2_rs_resource_indicators`, json("accessdenied", 403));
    await button(page, "Add").click();
    await expect(alert(page)).toContainText("You don't have permission to change this client.");
    await expect(field(page, "Address")).toHaveValue("https://api.example.com/v1");
    expect(api.directory.changes).toEqual([]);
  });

  test("a server without resources", async ({ page, api }) => {
    api.directory.readable = ["class", "name", "displayname", "key_internal_data"];
    await page.goto(PATH);
    await tab(page, "Advanced");
    await expect(items(page, "Keys")).toHaveCount(2);
    await expect(main(page)).not.toContainText("Resources");
  });

  test("keys", async ({ page, api }) => {
    await page.goto(PATH);
    await tab(page, "Advanced");
    const keys = items(page, "Keys");
    await expect(keys).toHaveText([
      "bbbb2222Encrypts tokensIn useRevoke",
      "aaaa1111Signs tokens (ES256)In useRevoke",
    ]);
    await button(page, "Replace keys").click();
    // Pressing Enter must not replace the keys before the user has seen this.
    await expect(field(page, "When")).toBeFocused();
    await field(page, "When").selectOption("At a chosen time");
    await button(page, "Replace").click();
    await expect(alert(page)).toHaveText("Choose a time.");
    await field(page, "Time").fill("2020-01-01T10:00");
    await button(page, "Replace").click();
    await expect(alert(page)).toHaveText("Choose a time in the future.");
    await field(page, "Time").fill("2090-01-01T10:00");
    await button(page, "Replace").click();
    await expect(keys).toHaveCount(4);
    await expect(keys.filter({ hasText: "Starts later" })).toHaveCount(2);
    await expect(keys.filter({ hasText: "In use" })).toHaveCount(2);
    const utc = await page.evaluate(() => new Date("2090-01-01T10:00").toISOString());
    expect(api.directory.changes).toEqual([["POST", `${API}/_attr/key_action_rotate`, [utc]]]);
    await expect(button(page, "Replace keys")).toBeFocused();

    await button(page, "Revoke aaaa1111").click();
    await expect(dialog(page)).toContainText("This can't be undone.");
    await button(page, "Revoke").click();
    await expect(toast(page, "Key revoked")).toBeVisible();
    await expect(keys.filter({ hasText: "aaaa1111" })).toHaveText(/Revoked$/);
    expect(api.directory.changes.at(-1)).toEqual([
      "POST",
      `${API}/_attr/key_action_revoke`,
      ["aaaa1111"],
    ]);
  });

  test("keys that are replaced at once", async ({ page }) => {
    await page.goto(PATH);
    await tab(page, "Advanced");
    await button(page, "Replace keys").click();
    await button(page, "Replace").click();
    const keys = items(page, "Keys");
    await expect(keys.filter({ hasText: "In use" })).toHaveText([/^new/, /^new/]);
    await expect(keys.filter({ hasText: "Replaced" })).toHaveCount(2);
  });
});

test("what the user can't do", async ({ page, api }) => {
  api.directory.changeable = ["displayname"];
  api.directory.canDelete = false;
  await page.goto(PATH);
  await expect(button(page, "Edit").first()).toBeVisible();
  await expect(button(page, "Delete")).toHaveCount(0);
  await expect(button(page, "Add image")).toHaveCount(0);
  await tab(page, "Connection");
  await expect(main(page).getByRole("button", { name: /Replace|Add|Remove/ })).toHaveCount(0);
  await tab(page, "Access");
  await expect(main(page).getByRole("button")).toHaveCount(0);
  await tab(page, "Advanced");
  await expect(main(page)).toContainText("You don't have permission to change these details.");
  await expect(main(page).getByRole("button")).toHaveCount(0);

  // The server only says so once editing is unlocked.
  api.lock();
  await page.reload();
  await tab(page, "Access");
  await button(page, "Allow group").click();
  await dialog(page).getByLabel("Password").fill(PASSWORD);
  await dialog(page).getByLabel("Authenticator code").fill(CODE);
  await dialog(page).getByRole("button", { name: "Unlock", exact: true }).click();
  await expect(toast(page, "You don't have permission to change this client.")).toBeVisible();
  await expect(dialog(page)).toHaveCount(0);
});

test("delete", async ({ page, api }) => {
  await page.goto(PATH);
  await button(page, "Delete").click();
  await expect(dialog(page)).toContainText("People won't be able to sign in to it.");
  await dialog(page).getByRole("button", { name: "Delete" }).click();
  await expect(heading(page)).toHaveText("OAuth2 clients");
  await expect(rows(page)).toHaveText(["Notes"]);
  expect(api.directory.changes).toEqual([["DELETE", `/scim/v1/Entry/${WIKI.id}`, null]]);
  await page.goto(PATH);
  await expect(heading(page)).toHaveText("OAuth2 client not found");
  await link(page, "Go to OAuth2 clients").click();
  await expect(heading(page)).toHaveText("OAuth2 clients");
});

for (const theme of ["light", "dark"] as const) {
  test(`accessibility in the ${theme} theme`, async ({ page }) => {
    await page.emulateMedia({ colorScheme: theme });
    await page.goto("/ui/oauth2-clients");
    await expect(rows(page)).toHaveCount(2);
    await checkAccessibility(page);
    await button(page, "New client").click();
    await checkAccessibility(page);
    await button(page, "Cancel").click();
    await link(page, "Notes").click();
    await expect(main(page)).toContainText("Nobody can sign in yet.");
    await checkAccessibility(page);
    await page.goto(PATH);
    for (const [name, action] of [
      ["Connection", "Show secret"],
      ["Access", "Allow group"],
      ["Access", "Add claim"],
      ["Advanced", "Replace keys"],
      ["Advanced", "Add resource"],
    ] as const) {
      await tab(page, name);
      await checkAccessibility(page);
      await button(page, action).click();
      await checkAccessibility(page);
      await page.keyboard.press("Escape");
      await expect(dialog(page)).toHaveCount(0);
    }
    await button(page, "Edit").click();
    await checkAccessibility(page);
  });
}
