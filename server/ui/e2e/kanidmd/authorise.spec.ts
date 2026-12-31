import type { Page } from "@playwright/test";
import { createHash, randomBytes } from "node:crypto";
import type { Application } from "../../dev/accounts.ts";
import type { Login } from "../../dev/settings.ts";
import { expect, test as base, uniqueName } from "./accounts.ts";
import { button, enterUsername, field, heading, signIn } from "./pages.ts";

const APP_ORIGIN = "https://app.example";
const PAGE = /\/ui\/authorise\?tx=[\da-f-]{36}$/;

interface Fixtures {
  app: Application;
  person: Login;
}

/** Tests with an application, and a person who can use it. The browser never contacts it. */
const test = base.extend<Fixtures>({
  person: async ({ accounts }, run) =>
    run(await accounts.createWithPassword(uniqueName(), "Synthetic Person")),
  app: async ({ accounts, page, person, problems }, run) => {
    const name = `app_${randomBytes(6).toString("hex")}`;
    const app = { name, displayName: "Synthetic App", address: `${APP_ORIGIN}/callback` };
    await accounts.addApplication(app, person, ["openid", "groups"]);
    await page.route(`${APP_ORIGIN}/**`, (route) =>
      route.fulfill({ contentType: "text/html", body: "<h1>Synthetic App</h1>" }),
    );
    await run(app);
    // The client only contacts the application by going to it.
    const allowed = `Request to another origin: ${APP_ORIGIN}`;
    problems.splice(0, problems.length, ...problems.filter((problem) => problem !== allowed));
  },
});

/** The address that the application sends the browser to. */
function authorise(app: Application, parameters: Record<string, string> = {}): string {
  const query = new URLSearchParams({
    response_type: "code",
    client_id: app.name,
    redirect_uri: app.address,
    scope: "openid groups",
    state: "synthetic-state",
    code_challenge: createHash("sha256").update("synthetic-verifier").digest("base64url"),
    code_challenge_method: "S256",
    ...parameters,
  });
  return `/oauth2/authorise?${query}`;
}

async function expectAnswer(page: Page, name: "code" | "error") {
  await expect(heading(page)).toHaveText("Synthetic App");
  expectAnswerIn(page.url(), name);
}

function expectAnswerIn(address: string, name: "code" | "error") {
  const { origin, pathname, searchParams } = new URL(address);
  expect(origin + pathname).toBe(`${APP_ORIGIN}/callback`);
  expect(searchParams.get("state")).toBe("synthetic-state");
  expect([...searchParams.keys()]).toContain(name);
}

test("sign in and consent, which is remembered", async ({ page, app, person }) => {
  await page.goto(authorise(app));
  await expect(page).toHaveURL(PAGE);
  await expect(page.getByRole("main")).toContainText("to continue to Synthetic App");
  await enterUsername(page, person.username);
  await field(page, "Password").fill(person.password);
  await button(page, "Sign in").click();

  await expect(heading(page)).toHaveText("Continue to Synthetic App?");
  await expect(page.getByRole("listitem")).toHaveText([
    "Your name and username",
    "The groups you're in",
  ]);
  await button(page, "Continue").click();
  await expectAnswer(page, "code");

  // The server now answers immediately. Playwright can't fulfil a request that follows a redirect,
  // so the browser fails to open the application.
  const answer = page.waitForRequest((request) => request.url().startsWith(APP_ORIGIN));
  await expect(page.goto(authorise(app))).rejects.toThrow("page.goto");
  expectAnswerIn((await answer).url(), "code");
});

test("an answer in a form, for an application that expects AD FS", async ({
  page,
  app: { displayName, address },
  person,
  accounts,
}) => {
  const app = { name: `adfs_${randomBytes(6).toString("hex")}`, displayName, address };
  await accounts.addApplication(app, person, ["mail"], "public");
  await accounts.enableAdfs(app);
  await signIn(page, person);
  const query = new URLSearchParams({
    response_type: "code",
    response_mode: "form_post",
    client_id: app.name,
    redirect_uri: address,
    scope: `${APP_ORIGIN}/mail`,
    state: `"><script>'&`,
  });
  const begin = () => page.goto(`/adfs/oauth2/v2.0/authorize?${query}`);
  const answered = async (name: string, action: string, value: RegExp) => {
    const answer = page.waitForRequest((request) => request.url().startsWith(APP_ORIGIN));
    await button(page, name).click();
    const request = await answer;
    expect(request.method()).toBe("POST");
    expect(request.url()).toBe(address);
    const fields = new URLSearchParams(request.postData() ?? "");
    expect([...fields.keys()]).toEqual([action, "state"]);
    expect(fields.get(action)).toMatch(value);
    expect(fields.get("state")).toBe(`"><script>'&`);
    await expect(heading(page)).toHaveText("Synthetic App");
  };

  await begin();
  await expect(heading(page)).toHaveText("Continue to Synthetic App?");
  await answered("Continue", "code", /./);
  await page.goto(`/adfs/oauth2/response?tx=${crypto.randomUUID()}`);
  await expect(page).toHaveURL(/\/ui\/authorise\/failed\?opid=/);

  await begin();
  await answered("Cancel", "error", /^access_denied$/);
});

test("cancel", async ({ page, app, person }) => {
  await signIn(page, person);
  await page.goto(authorise(app));
  await expect(heading(page)).toHaveText("Continue to Synthetic App?");
  const address = page.url();
  await button(page, "Cancel").click();
  await expectAnswer(page, "error");
  expect(new URL(page.url()).searchParams.get("error")).toBe("access_denied");

  await page.goto(address);
  await expect(heading(page)).toHaveText("This sign-in can't continue");
});

test("the application requires a new login", async ({ page, app, person }) => {
  await signIn(page, person);
  // Shortly after signing in, kanidmd may not have stored the session yet. It then asks for a whole
  // new login.
  await expect(async () => {
    await page.goto(authorise(app, { prompt: "login" }));
    await expect(heading(page)).toHaveText("Confirm it's you", { timeout: 1000 });
  }).toPass();
  await field(page, "Password").fill(person.password);
  await button(page, "Sign in").click();
  await expect(heading(page)).toHaveText("Continue to Synthetic App?");
  await button(page, "Continue").click();
  await expectAnswer(page, "code");
});

test("no access, then another account", async ({ page, app, person, accounts }) => {
  const other = await accounts.createWithPassword(uniqueName(), "Synthetic Person");
  await signIn(page, other);
  await page.goto(authorise(app));
  await expect(heading(page)).toHaveText("You can't sign in to Synthetic App");
  await expect(page.getByRole("main")).toContainText(other.username);

  await button(page, "Use another account").click();
  await enterUsername(page, person.username);
  await field(page, "Password").fill(person.password);
  await button(page, "Sign in").click();
  await expect(heading(page)).toHaveText("Continue to Synthetic App?");
  await expect(page.getByRole("main")).toContainText(person.username);
});

test("a second request replaces the first", async ({ page, app, person }) => {
  await signIn(page, person);
  await page.goto(authorise(app));
  await expect(heading(page)).toHaveText("Continue to Synthetic App?");

  const second = await page.context().newPage();
  await second.goto(authorise(app));
  await expect(heading(second)).toHaveText("Continue to Synthetic App?");

  await button(page, "Continue").click();
  await expect(heading(page)).toHaveText("This sign-in can't continue");
  await expect(heading(second)).toHaveText("Continue to Synthetic App?");
});

test("an address that is not registered", async ({ page, app }) => {
  await page.goto(authorise(app, { redirect_uri: "https://other.example/callback" }));
  await expect(heading(page)).toHaveText("This application can't sign you in");
  await expect(page).toHaveURL(/\/ui\/authorise\/failed\?opid=[\da-f-]{36}$/);
  await expect(page.getByRole("main")).toContainText(
    new URL(page.url()).searchParams.get("opid") ?? "none",
  );
});
