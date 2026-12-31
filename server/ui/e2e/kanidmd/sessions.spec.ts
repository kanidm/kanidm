import type { Browser, Page } from "@playwright/test";
import { createHash, randomBytes } from "node:crypto";
import type { Application } from "../../dev/accounts.ts";
import type { Login } from "../../dev/settings.ts";
import { expect, logins, test as base, uniqueName } from "./accounts.ts";
import { button, heading, signIn, unlock } from "./pages.ts";

const APP_ORIGIN = "https://app.example";
const VERIFIER = randomBytes(32).toString("hex");
const DAY = 86_400;

/** Tests with a public application, which keeps the person signed in. The browser never contacts it. */
const test = base.extend<{ person: Login; app: Application }>({
  person: async ({ accounts }, run) =>
    run(await accounts.createWithPassword(uniqueName(), "Synthetic Person")),
  app: async ({ accounts, person }, run) => {
    const name = `app_${randomBytes(6).toString("hex")}`;
    const app = { name, displayName: "Synthetic Mail", address: `${APP_ORIGIN}/callback` };
    await accounts.addApplication(app, person, ["openid"], "public");
    await accounts.keepSignedIn(app, 90 * DAY);
    await run(app);
  },
});

const items = (page: Page, title: string) =>
  page
    .locator("div.rounded-xl", { has: page.getByRole("heading", { name: title, exact: true }) })
    .getByRole("listitem");
const confirm = (page: Page) => page.getByRole("dialog").getByRole("button", { name: "Sign out" });

const send = (page: Page, form: Record<string, string>) =>
  page.request.post("/oauth2/token", { form });

/** Another device of the person, with the application. Returns the refresh token of that. */
async function openDevice(browser: Browser, person: Login, app: Application) {
  const context = await browser.newContext({ ignoreHTTPSErrors: true });
  const page = await context.newPage();
  await page.route(`${APP_ORIGIN}/**`, (route) => route.fulfill({ body: "Synthetic Mail" }));
  await signIn(page, person);
  const query = new URLSearchParams({
    response_type: "code",
    client_id: app.name,
    redirect_uri: app.address,
    scope: "openid",
    state: "synthetic-state",
    code_challenge: createHash("sha256").update(VERIFIER).digest("base64url"),
    code_challenge_method: "S256",
  });
  await page.goto(`/oauth2/authorise?${query}`);
  await expect(heading(page)).toHaveText("Continue to Synthetic Mail?");
  await button(page, "Continue").click();
  await page.waitForURL(`${APP_ORIGIN}/**`);
  const response = await send(page, {
    grant_type: "authorization_code",
    client_id: app.name,
    redirect_uri: app.address,
    code: new URL(page.url()).searchParams.get("code") ?? "",
    code_verifier: VERIFIER,
  });
  expect(response.status()).toBe(200);
  const { refresh_token: token }: { refresh_token: string } = await response.json();
  return { context, page, token };
}

const refresh = (page: Page, app: Application, refresh_token: string) =>
  send(page, { grant_type: "refresh_token", client_id: app.name, refresh_token });

test("sign out the applications and the login of a lost phone", async ({
  page,
  browser,
  app,
  person,
}) => {
  const phone = await openDevice(browser, person, app);
  await signIn(page, person);
  await page.getByRole("link", { name: "Sessions" }).click();
  // That is much later than the login.
  const end = await items(page, "Applications").textContent();
  const [, date = ""] = /Ends on (.*) if it isn't used/.exec(end ?? "") ?? [];
  expect(Date.parse(date) - Date.now()).toBeGreaterThan(88 * DAY * 1000);
  await expect(items(page, "Applications")).toContainText([
    /Synthetic Mail.*Signed in .* at .*, last renewed today.*Ends on .* if it isn't used/,
  ]);
  await expect(items(page, "Logins")).toContainText([/This browser.*Current/, /Another browser/]);

  // Editing stays locked.
  await items(page, "Applications").getByRole("button").click();
  await confirm(page).click();
  await expect(page.getByRole("main")).toContainText("You aren't signed in to any applications.");
  expect((await refresh(page, app, phone.token)).status()).toBe(400);

  await items(page, "Logins").nth(1).getByRole("button").click();
  await confirm(page).click();
  await expect(items(page, "Logins")).toHaveCount(1);
  await phone.page.goto("/ui/");
  await expect(heading(phone.page)).toHaveText("Your session has ended");
  await phone.context.close();

  await items(page, "Logins").getByRole("button").click();
  await confirm(page).click();
  await expect(heading(page)).toHaveText("You're signed out");
});

test("ending a login ends what was opened with it", async ({ page, browser, app, person }) => {
  const phone = await openDevice(browser, person, app);
  const answer = await refresh(page, app, phone.token);
  expect(answer.status()).toBe(200);
  const { refresh_token: token }: { refresh_token: string } = await answer.json();
  await signIn(page, person);
  await page.goto("/ui/sessions");
  await items(page, "Logins").nth(1).getByRole("button").click();
  await expect(page.getByRole("dialog")).toContainText("This also signs out Synthetic Mail");
  await confirm(page).click();
  // While the dialog is open, the page behind it is hidden.
  await expect(page.getByRole("main")).toContainText("You aren't signed in to any applications.");
  expect((await refresh(page, app, token)).status()).toBe(400);
  await phone.context.close();
});

test("an administrator signs a person out of an application", async ({
  page,
  browser,
  accounts,
  app,
  person,
}) => {
  const phone = await openDevice(browser, person, app);
  const admin = await accounts.createWithPassword(uniqueName(), "Synthetic Administrator");
  await accounts.addToGroup(admin, "idm_people_admins");
  await signIn(page, admin);
  await page.getByRole("link", { name: "People" }).click();
  await page.getByRole("searchbox").fill(person.username);
  const rows = page.getByRole("rowheader").getByRole("link");
  await expect(rows).toHaveCount(1);
  await rows.click();
  await page.getByRole("tab", { name: "Applications" }).click();
  await items(page, "Applications").getByRole("button").click();
  await unlock(page, admin);
  await confirm(page).click();
  await expect(page.getByRole("main")).toContainText(
    "Synthetic Person isn't signed in to any applications.",
  );
  expect((await refresh(page, app, phone.token)).status()).toBe(400);
  await phone.context.close();
});

test("a service account that signs in to this client", async ({ page }) => {
  await signIn(page, logins().administrator);
  await page.goto("/ui/sessions");
  await expect(page.getByRole("main")).toContainText("You aren't signed in to any applications.");
  await expect(items(page, "Logins").first()).toContainText("This browser");
});
