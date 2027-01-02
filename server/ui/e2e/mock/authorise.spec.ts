import type { Page } from "@playwright/test";
import {
  ALICE,
  APP,
  BOB,
  CODE,
  OPERATION_ID,
  PASSWORD,
  SITE,
  TX,
  ended,
  expect,
  expectSignedIn,
  json,
  loginStep,
  redirect,
  returnToPage,
  state,
  test as base,
  type MockApi,
  unreachable,
} from "./api.ts";
import { Authenticator } from "../authenticator.ts";
import { checkAccessibility } from "./accessibility.ts";

const PAGE = `/ui/authorise?tx=${TX}`;
const CHANGED = "Something changed while this page was open. Check the details, then continue.";
const UNREACHABLE = "Can't reach the server. Check your connection, then try again.";
const ANONYMOUS = json({ state: "anonymous" });

const heading = (page: Page) => page.getByRole("heading", { level: 1 });
const alert = (page: Page) => page.getByRole("alert");
const button = (page: Page, name: string) => page.getByRole("button", { name, exact: true });
const username = (page: Page) => page.getByLabel("Username");
const seen = (page: Page) =>
  page.getByRole("list", { name: "will be able to see" }).getByRole("listitem");
/** The technical names, which are closed for most applications. */
const alsoAsked = (page: Page) =>
  page.getByRole("list", { name: "It also asked for" }).getByRole("listitem");
const usedAt = (page: Page) =>
  page.getByRole("list", { name: "It will use this access at" }).getByRole("listitem");

/** The application, and the addresses in it that the browser went to. */
const test = base.extend<{ visits: string[] }>({
  visits: [
    async ({ page, problems }, use) => {
      const visits: string[] = [];
      await page.route("https://app.example/**", (route) =>
        route.fulfill({ contentType: "text/html", body: "<h1>Forgejo</h1>" }),
      );
      page.on("request", (request) => {
        const { origin } = new URL(request.url());
        if (request.isNavigationRequest() && origin !== "http://localhost:5174") {
          visits.push(request.url());
        }
      });
      await use(visits);
      // Only the application may be contacted, and only by going there.
      const expected = visits.map((url) => `Request to another origin: ${new URL(url).origin}`);
      expect(problems).toEqual(expected);
      problems.length = 0;
    },
    { auto: true },
  ],
});

async function signIn(page: Page, name = "alice") {
  await expect(username(page)).toBeFocused();
  await username(page).fill(name);
  await page.keyboard.press("Enter");
  await button(page, "Use password and code").click();
  await enterCode(page);
}

async function enterCode(page: Page) {
  await expect(page.getByLabel("Password", { exact: true })).toBeFocused();
  await page.getByLabel("Password", { exact: true }).fill(PASSWORD);
  await page.getByLabel("Authenticator code").fill(CODE);
  await page.keyboard.press("Enter");
}

/** Everything that outlives the page, or that others can see. */
async function exposed(page: Page): Promise<string> {
  const stored = await page.evaluate(() =>
    JSON.stringify([
      Object.entries(localStorage),
      Object.entries(sessionStorage),
      window.location.href,
      window.history.state,
      document.documentElement.outerHTML,
    ]),
  );
  return stored + JSON.stringify(await page.context().cookies());
}

const actions = ({ requests }: { requests: { action: string | undefined }[] }) =>
  requests.map(({ action }) => action);

test("consent, with the keyboard only", async ({ page, api, visits }) => {
  await page.goto(PAGE);
  await expect(heading(page)).toHaveText("Continue to Forgejo?");
  await expect(page).toHaveTitle("Continue to Forgejo? – \u2068Example\u2069");
  const main = page.getByRole("main");
  await expect(main).toContainText("You're signed in as alice@example.com Not you?");
  await expect(main).toContainText("Forgejo will be able to see");
  await expect(seen(page)).toHaveText([
    "Your name and username",
    "Your email address alice@mail.example",
  ]);
  await expect(main).toContainText(
    "If it asks for anything you haven't approved, you'll be asked again.",
  );
  await expect(page.locator("[aria-expanded]")).toHaveCount(0);
  expect(await exposed(page)).not.toContain("synthetic-token");

  for (const name of ["Not you?", "Continue"]) {
    await page.keyboard.press("Tab");
    await expect(button(page, name)).toBeFocused();
  }
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(api.authorise.location);
  expect(visits).toEqual([api.authorise.location]);
  expect(api.authorise.requests).toEqual([
    { action: "_next", body: null },
    { action: "_permit", body: { consent_token: "synthetic-token-1" } },
  ]);
});

const UNCHECKED = "The app chose this name itself, and nobody has checked it.";
const RENEWED = "It can renew this access in the background without asking you.";
const SHORT = "It gets access for a short time. Then it has to ask you again.";

test("the unverified app name is only text and approval is explicit", async ({ page, api }) => {
  const label = "<img src=x> $t(app.name) {{user}}";
  api.authorise.next = api.authorise.dynamicConsent({ unverified_label: label });
  await page.goto(PAGE);
  await expect(heading(page)).toHaveText("Allow an unverified app to access Projects?");
  await expect(page).toHaveTitle(
    "Allow an unverified app to access Projects? – \u2068Example\u2069",
  );
  const main = page.getByRole("main");
  await expect(main).toContainText("You're signed in as alice@example.com");
  await expect(main).toContainText("No administrator added this app.");
  await expect(main.getByText(label, { exact: true })).toBeVisible();
  await expect(main).toContainText(UNCHECKED);
  await expect(main).toContainText("App ID32323232-0000-4000-8000-000000000123");
  await expect(main).toContainText("The app will be able to see");
  await expect(seen(page)).toHaveText(["Your name and username", "Your email address"]);
  // Nobody has checked this app, so the user sees everything at once.
  await expect(button(page, "1 other permission")).toHaveAttribute("aria-expanded", "true");
  await expect(alsoAsked(page)).toHaveText(["projects.read"]);
  await expect(main).toContainText(RENEWED);
  await expect(main).not.toContainText("If it asks for anything you haven't approved");
  expect(await exposed(page)).not.toContain("synthetic-token");
  expect(actions(api.authorise)).toEqual(["_next"]);

  for (const name of ["Not you?", "1 other permission", "Allow access"]) {
    await page.keyboard.press("Tab");
    await expect(button(page, name)).toBeFocused();
  }
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(api.authorise.location);
  expect(api.authorise.requests.at(-1)).toEqual({
    action: "_permit",
    body: { consent_token: "synthetic-token-1" },
  });
});

test("an unverified app that asks for everything", async ({ page, api }) => {
  api.authorise.next = api.authorise.dynamicConsent({
    scopes: ["email", "groups", "offline_access", "openid", "profile", "ssh_publickeys"],
    pii_scopes: ["email", "email_verified", "ssh_publickeys"],
  });
  await page.goto(PAGE);
  await expect(seen(page)).toHaveText([
    "Your name and username",
    "Your email address",
    "The groups you're in",
    "Your SSH public keys",
  ]);
  const main = page.getByRole("main");
  await expect(alsoAsked(page)).toHaveText(["offline_access"]);
  await expect(main).toContainText(RENEWED);
});

test("stale dynamic consent requires a fresh decision, which can be denial", async ({
  page,
  api,
  visits,
}) => {
  api.authorise.next = api.authorise.dynamicConsent({ unverified_label: null });
  await page.goto(PAGE);
  await expect(heading(page)).toHaveText("Allow an unverified app to access Projects?");
  await expect(page.getByText("This app didn't give a name.")).toBeVisible();
  await expect(page.getByText(UNCHECKED)).toHaveCount(0);
  api.authorise.expireConsent();
  api.authorise.next = api.authorise.dynamicConsent({
    scopes: ["projects.write"],
    pii_scopes: [],
    background_access: false,
  });
  await button(page, "Allow access").click();
  await expect(alert(page)).toHaveText(CHANGED);
  await expect(heading(page)).toBeFocused();
  await expect(page.getByText("projects.write")).toBeVisible();
  await expect(seen(page)).toHaveText(["Your name and username"]);
  await expect(page.getByText(SHORT)).toBeVisible();
  expect(visits).toEqual([]);
  expect(actions(api.authorise)).toEqual(["_next", "_permit", "_next"]);
  await button(page, "Deny access").click();
  await expect(page).toHaveURL(`${APP}?error=access_denied`);
  expect(api.authorise.requests.at(-1)).toEqual({
    action: "_reject",
    body: { consent_token: "synthetic-token-3" },
  });
});

test("interactive dynamic consent describes access without background permission", async ({
  page,
  api,
  visits,
}) => {
  api.authorise.next = api.authorise.dynamicConsent({ background_access: false });
  await page.goto(PAGE);
  const main = page.getByRole("main");
  await expect(main).toContainText("You're signed in as alice@example.com");
  await expect(main).toContainText("32323232-0000-4000-8000-000000000123");
  await expect(seen(page)).toHaveText(["Your name and username", "Your email address"]);
  // Nobody has checked this app, so the user sees everything at once.
  await expect(button(page, "1 other permission")).toHaveAttribute("aria-expanded", "true");
  await expect(alsoAsked(page)).toHaveText(["projects.read"]);
  await expect(main).toContainText(SHORT);
  await expect(main).not.toContainText(RENEWED);
  await checkAccessibility(page);
  for (const name of ["Not you?", "1 other permission", "Allow access", "Deny access"]) {
    await page.keyboard.press("Tab");
    await expect(button(page, name)).toBeFocused();
  }
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(`${APP}?error=access_denied`);
  expect(actions(api.authorise)).toEqual(["_next", "_reject"]);
  expect(visits).toEqual([`${APP}?error=access_denied`]);
});

for (const name of ["consent", "dynamicConsent"] as const) {
  test(`the resources that the access is for: ${name}`, async ({ page, api }) => {
    const resource = `https://api.example.test/teams/${"engineering".repeat(12)}?version=1`;
    api.authorise.next = api.authorise[name]({ resources: [resource] });
    await page.setViewportSize({ width: 390, height: 844 });
    await page.goto(PAGE);
    const main = page.getByRole("main");
    // The default scopes of an app that registered itself have one that isn't known here.
    const [one, two] =
      name === "consent"
        ? ["Used at 1 address", "Used at 2 addresses"]
        : ["1 other permission and 1 address", "1 other permission and 2 addresses"];
    if (name === "consent") {
      await expect(usedAt(page)).toHaveCount(0);
      await button(page, one).click();
    }
    await expect(button(page, one)).toHaveAttribute("aria-expanded", "true");
    await expect(usedAt(page)).toHaveText([resource]);
    await expect(heading(page)).not.toContainText(resource);
    await expect(main.getByRole("link", { name: resource })).toHaveCount(0);
    await checkAccessibility(page);

    api.authorise.next = api.authorise[name]({ resources: [resource, "mail.example.test"] });
    await page.reload();
    if (name === "consent") {
      await button(page, two).click();
    }
    await expect(usedAt(page)).toHaveText([resource, "mail.example.test"]);

    api.authorise.next = api.authorise[name]();
    await page.reload();
    await expect(heading(page)).toBeVisible();
    await expect(main).not.toContainText(/will use this access|Used at|and 1 address/);
  });
}

test("cancel", async ({ page, api, visits }) => {
  await page.goto(PAGE);
  await button(page, "Cancel").click();
  await expect(page).toHaveURL(`${APP}?error=access_denied`);
  expect(actions(api.authorise)).toEqual(["_next", "_reject"]);
  expect(visits).toHaveLength(1);
});

test("a double click decides once", async ({ page, api }) => {
  await page.goto(PAGE);
  await expect(heading(page)).toHaveText("Continue to Forgejo?");
  const { promise, resolve } = Promise.withResolvers<void>();
  api.authorise.answers.push(async (route) => {
    await promise;
    await redirect(api.authorise.location)(route);
  });
  await button(page, "Continue").dblclick();
  await expect(button(page, "Continuing…")).toBeDisabled();
  await expect(button(page, "Cancel")).toBeDisabled();
  await expect(button(page, "Not you?")).toBeDisabled();
  await page.keyboard.press("Enter");
  resolve();
  await expect(page).toHaveURL(api.authorise.location);
  expect(actions(api.authorise)).toEqual(["_next", "_permit"]);
});

test("every known scope, and others by name", async ({ page, api }) => {
  const scopes = ["email", "groups_name", "groups_spn", "openid", "profile", "ssh_publickeys"];
  api.authorise.next = api.authorise.consent({ scopes: [...scopes, "read", "<b>supplement</b>"] });
  await page.goto(PAGE);
  await expect(seen(page)).toHaveText([
    "Your name and username",
    "Your email address alice@mail.example",
    "The groups you're in",
    "Your SSH public keys",
  ]);
  const more = button(page, "2 other permissions");
  await expect(more).toHaveAttribute("aria-expanded", "false");
  await expect(alsoAsked(page)).toHaveCount(0);
  await more.focus();
  await page.keyboard.press("Enter");
  await expect(alsoAsked(page)).toHaveText(["read", "<b>supplement</b>"]);
  await page.keyboard.press("Enter");
  await expect(alsoAsked(page)).toHaveCount(0);
});

test("an account without an email address", async ({ page, api }) => {
  api.authorise.next = api.authorise.consent({ email: null });
  await page.goto(PAGE);
  await expect(seen(page)).toHaveText(["Your name and username", "Your email address"]);
});

test("a name is only text", async ({ page, api }) => {
  const client_name = "<img src=x> $t(app.name) {{user}} $&";
  api.authorise.next = api.authorise.consent({ client_name });
  await page.goto(PAGE);
  await expect(heading(page)).toHaveText(`Continue to ${client_name}?`);
  await expect(page).toHaveTitle(`Continue to ${client_name}? – \u2068Example\u2069`);
});

test.describe("signing in", () => {
  test.beforeEach(({ api }) => {
    api.session = ANONYMOUS;
    api.authorise.next = loginStep();
  });

  test("then consent", async ({ page, api }) => {
    api.authorise.next = loginStep("alice");
    await page.goto(PAGE);
    await expect(heading(page)).toHaveText("Sign in to Example");
    await expect(page.getByText("to continue to Forgejo")).toBeVisible();
    await expect(username(page)).toBeFocused();
    await expect(username(page)).toHaveValue("alice");
    await signIn(page);
    await expect(heading(page)).toHaveText("Continue to Forgejo?");
    await expect(heading(page)).toBeFocused();
    await expect(alert(page)).toHaveCount(0);
    expect(actions(api.authorise)).toEqual(["_next", "_next"]);
    await button(page, "Continue").click();
    await expect(page).toHaveURL(api.authorise.location);
  });

  test("then the application at once", async ({ page, api, visits }) => {
    api.authorise.afterLogin = redirect(api.authorise.location);
    await page.goto(PAGE);
    await signIn(page);
    await expect(page).toHaveURL(api.authorise.location);
    expect(visits).toHaveLength(1);
    expect(actions(api.authorise)).toEqual(["_next", "_next"]);
  });

  test("then no access", async ({ page, api }) => {
    api.authorise.afterLogin = api.authorise.denied();
    await page.goto(PAGE);
    await signIn(page);
    await expect(heading(page)).toHaveText("You can't sign in to Forgejo");
  });

  test("then verifying", async ({ page, api }) => {
    api.authorise.afterLogin = api.authorise.verify();
    await page.goto(PAGE);
    await signIn(page);
    await expect(heading(page)).toHaveText("Confirm it's you");
    await expect(alert(page)).toContainText("Forgejo still needs you to sign in");
  });

  test("then the transaction has ended", async ({ page, api }) => {
    api.authorise.afterLogin = ended;
    await page.goto(PAGE);
    await signIn(page);
    await expect(heading(page)).toHaveText("This sign-in can't continue");
  });

  test("then a lost connection", async ({ page, api }) => {
    api.authorise.afterLogin = unreachable;
    await page.goto(PAGE);
    await signIn(page);
    await expect(heading(page)).toHaveText("Can't reach the server");
    const logins = api.login.requests.length;
    api.authorise.next = api.authorise.consent();
    await button(page, "Try again").click();
    await expect(heading(page)).toHaveText("Continue to Forgejo?");
    expect(api.login.requests).toHaveLength(logins);
  });

  test("the server still needs a login", async ({ page, api }) => {
    api.authorise.afterLogin = loginStep();
    await page.goto(PAGE);
    await signIn(page);
    await expect(alert(page)).toHaveText(
      "The server accepted your details, but Forgejo still needs you to sign in. Try again.",
    );
    await expect(username(page)).toBeFocused();
  });

  test("a wrong password does not ask for the next step", async ({ page, api }) => {
    await page.goto(PAGE);
    await username(page).fill("alice");
    await page.keyboard.press("Enter");
    await button(page, "Use password and code").click();
    await page.getByLabel("Password", { exact: true }).fill("wrong");
    await page.getByLabel("Authenticator code").fill(CODE);
    await page.keyboard.press("Enter");
    await expect(alert(page)).toHaveText(
      "The password or code is wrong. Check both, then try again.",
    );
    expect(actions(api.authorise)).toEqual(["_next"]);
    await enterCode(page);
    await expect(heading(page)).toHaveText("Continue to Forgejo?");
  });

  test("an external provider returns to this page", async ({ page, api, problems }) => {
    const location = "https://provider.example/authorise";
    // The browser stays on the page after an answer without content.
    await page.route(location, (route) => route.fulfill({ status: 204 }));
    await page.goto(PAGE);
    await expect(username(page)).toBeVisible();
    api.login.answers.push(state({ choose: ["oauth2trust"] }), state({ external: { location } }));
    await username(page).fill("alice");
    await page.keyboard.press("Enter");
    await expect(page.getByRole("status")).toHaveText("Taking you to your login provider…");
    expect(api.login.queries[0]).toBe(`?return_to=${encodeURIComponent(PAGE)}`);
    await expect.poll(() => problems.length).toBe(1);
  });

  test("in another tab", async ({ page, api }) => {
    await page.goto(PAGE);
    await expect(username(page)).toBeFocused();
    api.session = json(ALICE);
    api.authorise.next = api.authorise.consent();
    await page.evaluate(returnToPage);
    await expect(heading(page)).toHaveText("Continue to Forgejo?");
    await expect(alert(page)).toHaveCount(0);
  });
});

test.describe("verifying", () => {
  test.beforeEach(({ api }) => {
    api.authorise.next = api.authorise.verify();
  });

  test("with a password and code", async ({ page, api }) => {
    await page.goto(PAGE);
    await expect(heading(page)).toHaveText("Confirm it's you");
    const main = page.getByRole("main");
    await expect(main).toContainText("Forgejo needs you to sign in again");
    await expect(main).toContainText("as alice Not you?");
    api.authorise.afterLogin = api.authorise.consent();
    await enterCode(page);
    await expect(heading(page)).toHaveText("Continue to Forgejo?");
    expect(actions(api.authorise)).toEqual(["_next", "_next"]);
    // Only this path does not unlock editing.
    expect(api.login.paths[0]).toBe("/v1/reauth/_verify");
    expect(api.login.paths).not.toContain("/v1/reauth");
  });

  test("with a passkey", async ({ page, api }) => {
    const authenticator = await Authenticator.create(page);
    api.login.keyId = await authenticator.addKey();
    api.login.unlockMethod = "passkey";
    api.authorise.afterLogin = redirect(api.authorise.location);
    await page.goto(PAGE);
    await expect(button(page, "Use a passkey")).toBeFocused();
    await page.keyboard.press("Enter");
    await expect(page).toHaveURL(api.authorise.location);
  });

  test("has to be done again if the server says so", async ({ page, api }) => {
    api.authorise.afterLogin = api.authorise.verify();
    await page.goto(PAGE);
    await enterCode(page);
    await expect(alert(page)).toContainText("Forgejo still needs you to sign in. Try again.");
    await expect(page.getByLabel("Authenticator code")).toHaveValue("");
    await expect(page.getByLabel("Password", { exact: true })).toBeFocused();
  });

  test("lost answer to the password", async ({ page, api }) => {
    await page.goto(PAGE);
    await expect(page.getByLabel("Password", { exact: true })).toBeFocused();
    // The client sends the code first.
    api.login.answers.push(state({ continue: ["password"] }), unreachable);
    await enterCode(page);
    await expect(alert(page)).toHaveText(UNREACHABLE);
    await expect(heading(page)).toHaveText("Confirm it's you");
    expect(api.login.requests.slice(-2)).toEqual([
      { step: { cred: { totp: Number(CODE) } } },
      { step: { cred: { password: PASSWORD } } },
    ]);
  });

  test("fails to begin", async ({ page, api }) => {
    api.login.answers.push(unreachable);
    await page.goto(PAGE);
    await expect(alert(page)).toHaveText(UNREACHABLE);
    await button(page, "Try again").click();
    await expect(page.getByLabel("Password", { exact: true })).toBeFocused();
  });

  test("as someone else", async ({ page, api }) => {
    await page.goto(PAGE);
    await button(page, "Not you?").click();
    await expect(heading(page)).toHaveText("Sign in to Example");
    await expect(username(page)).toHaveValue("");
    await signIn(page, "bob");
    await expect(page.getByRole("main")).toContainText("You're signed in as bob@example.com");
    expect(actions(api.authorise)).toEqual(["_next", "_next"]);
  });
});

test.describe("switching account", () => {
  for (const [name, link] of [
    ["consent", "Not you?"],
    ["denied", "Use another account"],
  ] as const) {
    test(`at ${name}`, async ({ page, api }) => {
      if (name === "denied") {
        api.authorise.next = api.authorise.denied();
      }
      let hasLoggedOut = false;
      api.logout = async (route) => {
        hasLoggedOut = true;
        await json(null)(route);
      };
      await page.goto(PAGE);
      await expect(page.getByText("alice@example.com").first()).toBeVisible();
      await button(page, link).click();
      await expect(heading(page)).toHaveText("Sign in to Example");
      await expect(page.getByText("to continue to Forgejo")).toBeVisible();
      await expect(username(page)).toHaveValue("");
      // The earlier session does not end this login.
      await page.evaluate(returnToPage);
      await signIn(page, "bob");
      await expect(heading(page)).toHaveText("Continue to Forgejo?");
      await expect(page.getByRole("main")).toContainText("bob@example.com");
      await expect(seen(page)).toContainText(["Your email address bob@mail.example"]);
      await expect(page.getByRole("main")).not.toContainText("alice");
      expect(hasLoggedOut).toBe(false);
    });
  }

  test("whose login has a lost answer", async ({ page, api }) => {
    await page.goto(PAGE);
    await button(page, "Not you?").click();
    await username(page).fill("bob");
    await page.keyboard.press("Enter");
    await button(page, "Use password and code").click();
    await expect(page.getByLabel("Password", { exact: true })).toBeFocused();
    api.login.answers.push(unreachable);
    await enterCode(page);
    // The session of the earlier account does not count as success.
    await expect(alert(page)).toHaveText(UNREACHABLE);
    await expect(heading(page)).toHaveText("Sign in to Example");
  });

  for (const name of ["consent", "dynamic consent"]) {
    test(`at ${name} while somebody else signs in in another tab`, async ({
      page,
      api,
      visits,
    }) => {
      if (name === "dynamic consent") {
        api.authorise.next = api.authorise.dynamicConsent();
      }
      await page.goto(PAGE);
      await button(page, "Not you?").click();
      await username(page).fill("alice");
      await page.keyboard.press("Enter");
      await button(page, "Use password and code").click();
      await expect(page.getByLabel("Password", { exact: true })).toBeFocused();

      api.session = json(BOB);
      api.authorise.account = BOB;
      if (name === "consent") {
        // A previously approved application could receive a code immediately.
        api.authorise.next = redirect(api.authorise.location);
      }
      await page.evaluate(returnToPage);
      api.login.answers.push(json("invalidsessionstate", 400));
      await enterCode(page);
      await expect(alert(page)).toBeVisible();
      await expect(heading(page)).toHaveText("Sign in to Example");
      expect(actions(api.authorise)).toEqual(["_next"]);
      expect(visits).toEqual([]);
    });
  }
});

test.describe("consent that can't be used", () => {
  for (const action of ["Continue", "Cancel"]) {
    test(`expired, then ${action}`, async ({ page, api, visits }) => {
      await page.goto(PAGE);
      await expect(heading(page)).toHaveText("Continue to Forgejo?");
      api.authorise.expireConsent();
      api.authorise.next = api.authorise.consent({ scopes: ["openid", "groups", "read"] });
      await button(page, action).click();
      await expect(alert(page)).toHaveText(CHANGED);
      await expect(heading(page)).toBeFocused();
      await expect(seen(page)).toHaveText(["Your name and username", "The groups you're in"]);
      // The user is told to check the details, so they are open.
      await expect(alsoAsked(page)).toHaveText(["read"]);
      expect(visits).toEqual([]);

      await button(page, "Continue").click();
      await expect(page).toHaveURL(api.authorise.location);
      expect(api.authorise.requests.at(-1)?.body).toEqual({ consent_token: "synthetic-token-3" });
    });
  }

  test("another account signed in in another tab", async ({ page, api, visits }) => {
    await page.goto(PAGE);
    await expect(page.getByText("signed in as alice@example.com")).toBeVisible();
    api.session = json(BOB);
    api.authorise.account = BOB;
    await page.evaluate(returnToPage);
    await expect(alert(page)).toHaveText(CHANGED);
    await expect(page.getByRole("main")).toContainText("You're signed in as bob@example.com");
    expect(actions(api.authorise)).toEqual(["_next", "_next"]);
    expect(visits).toEqual([]);
  });

  test("the session ended in another tab", async ({ page, api }) => {
    await page.goto(PAGE);
    await expect(heading(page)).toHaveText("Continue to Forgejo?");
    api.session = json({ state: "expired" });
    api.authorise.next = loginStep("alice");
    await page.evaluate(returnToPage);
    await expect(heading(page)).toHaveText("Sign in to Example");
    await expect(username(page)).toHaveValue("alice");
  });

  test("the session ended before the decision", async ({ page, api }) => {
    await page.goto(PAGE);
    await expect(heading(page)).toHaveText("Continue to Forgejo?");
    api.session = json({ state: "expired" });
    api.authorise.next = loginStep();
    api.authorise.answers.push(json("sessionexpired", 401));
    await button(page, "Continue").click();
    await expect(heading(page)).toHaveText("Sign in to Example");
  });
});

test.describe("lost connection", () => {
  test("at first", async ({ page, api }) => {
    api.authorise.answers.push(unreachable);
    await page.goto(PAGE);
    await expect(heading(page)).toHaveText("Can't reach the server");
    await button(page, "Try again").click();
    await expect(heading(page)).toHaveText("Continue to Forgejo?");
  });

  for (const [name, action, address] of [
    ["Continue", "_permit", `${APP}?code=synthetic`],
    ["Cancel", "_reject", `${APP}?error=access_denied`],
  ] as const) {
    test(`during ${action}`, async ({ page, api, visits }) => {
      await page.goto(PAGE);
      await expect(heading(page)).toHaveText("Continue to Forgejo?");
      api.authorise.answers.push(unreachable);
      await button(page, name).click();
      await expect(alert(page)).toHaveText(UNREACHABLE);
      await expect(button(page, name)).toBeFocused();
      // Coming back to the page does not send it again.
      await page.evaluate(returnToPage);
      await expect(button(page, name)).toBeEnabled();
      expect(actions(api.authorise)).toEqual(["_next", action]);
      expect(visits).toEqual([]);

      await button(page, name).click();
      await expect(page).toHaveURL(address);
    });
  }

  test("after the server accepted the decision", async ({ page, api }) => {
    await page.goto(PAGE);
    await expect(heading(page)).toHaveText("Continue to Forgejo?");
    api.authorise.answers.push(async (route) => {
      api.authorise.hasEnded = true;
      await unreachable(route);
    });
    await button(page, "Continue").click();
    await expect(alert(page)).toHaveText(UNREACHABLE);
    await button(page, "Continue").click();
    await expect(heading(page)).toHaveText("This sign-in can't continue");
  });
});

test("server error during the decision", async ({ page, api }) => {
  await page.goto(PAGE);
  await expect(heading(page)).toHaveText("Continue to Forgejo?");
  api.authorise.answers.push(json("invalidstate", 500));
  await button(page, "Continue").click();
  await expect(alert(page)).toContainText("The server couldn't complete the request.");
  await expect(alert(page)).toContainText(OPERATION_ID);
  await expect(button(page, "Continue")).toBeEnabled();
});

test.describe("a transaction that has ended", () => {
  async function expectEnded(page: Page) {
    await expect(heading(page)).toHaveText("This sign-in can't continue");
    await expect(page.getByRole("main")).toContainText(
      "It took too long, or you started another one in this browser. Go back to the application and sign in again.",
    );
    await expect(page.getByRole("link", { name: "Go to applications" })).toBeVisible();
  }

  test("before the page opened", async ({ page, api }) => {
    api.authorise.next = ended;
    await page.goto(PAGE);
    await expectEnded(page);
    await page.getByRole("link", { name: "Go to applications" }).click();
    await expectSignedIn(page);
  });

  test("replaced in another tab", async ({ page, api, visits }) => {
    await page.goto(PAGE);
    await expect(heading(page)).toHaveText("Continue to Forgejo?");
    api.authorise.hasEnded = true;
    await button(page, "Continue").click();
    await expectEnded(page);
    expect(actions(api.authorise)).toEqual(["_next", "_permit"]);
    expect(visits).toEqual([]);
  });

  for (const tx of ["", "1", `${TX}/../x`, "../session", "<b>x</b>"]) {
    test(`with the ID ${JSON.stringify(tx)}`, async ({ page, api }) => {
      await page.goto(`/ui/authorise?tx=${encodeURIComponent(tx)}`);
      await expectEnded(page);
      expect(api.authorise.requests).toEqual([]);
    });
  }
});

test.describe("links to other pages", () => {
  test("home, from a transaction that has ended", async ({ page, api }) => {
    api.authorise.next = ended;
    await page.goto(PAGE);
    await page.getByRole("link", { name: "Go to applications" }).click();
    await expectSignedIn(page);
  });

  test("home, from an invalid request", async ({ page }) => {
    await page.goto(`/ui/authorise/failed?opid=${OPERATION_ID}`);
    await page.getByRole("link", { name: "Go to applications" }).click();
    await expectSignedIn(page);
  });

  for (const [name, address, title] of [
    ["Can't sign in?", "/ui/recover", "Recover your account"],
    ["Request an account", "/ui/signup", "Request an account"],
  ] as const) {
    test(`${address}, from the login`, async ({ page, api }) => {
      api.session = ANONYMOUS;
      api.site = json({ ...SITE, signup_enabled: true, recovery_enabled: true });
      api.authorise.next = loginStep();
      await page.goto(PAGE);
      await page.getByRole("link", { name, exact: true }).click();
      await expect(heading(page)).toHaveText(title);
      await expect(page).toHaveURL(address);
      // The application is still waiting.
      await page.goBack();
      await expect(username(page)).toBeVisible();
      await expect(page).toHaveURL(PAGE);
    });
  }
});

test.describe("returning to the page", () => {
  test("going back from the application", async ({ page, api, visits }) => {
    await page.goto("/ui/credentials");
    await expect(heading(page)).toHaveText("Credentials");
    await page.goto(PAGE);
    await button(page, "Continue").click();
    await expect(page).toHaveURL(api.authorise.location);
    await page.goBack();
    await expect(heading(page)).toHaveText("Credentials");
    expect(actions(api.authorise)).toEqual(["_next", "_permit"]);

    // The address can still be opened.
    await page.goto(PAGE);
    await expect(heading(page)).toHaveText("This sign-in can't continue");
    expect(actions(api.authorise)).toEqual(["_next", "_permit", "_next"]);
    expect(visits).toHaveLength(1);
  });

  test("reload asks for the step again", async ({ page, api }) => {
    await page.goto(PAGE);
    await expect(heading(page)).toHaveText("Continue to Forgejo?");
    await page.reload();
    await expect(heading(page)).toHaveText("Continue to Forgejo?");
    expect(actions(api.authorise)).toEqual(["_next", "_next"]);
  });

  test("the browser kept the page", async ({ page, api }) => {
    await page.goto(PAGE);
    await expect(heading(page)).toHaveText("Continue to Forgejo?");
    const transition = (type: string) =>
      window.dispatchEvent(new PageTransitionEvent(type, { persisted: true }));
    await page.evaluate(transition, "pagehide");
    await expect(heading(page)).toHaveCount(0);
    api.authorise.hasEnded = true;
    await page.evaluate(transition, "pageshow");
    await expect(heading(page)).toHaveText("This sign-in can't continue");
  });
});

test.describe("locations", () => {
  test("an application of the device", async ({ page, api, visits }) => {
    api.authorise.location = "com.example.forgejo:/callback?code=secret-code";
    await page.goto(PAGE);
    await button(page, "Continue").click();
    await expect(heading(page)).toHaveText("Continue in Forgejo");
    await expect(heading(page)).toBeFocused();
    await expect.poll(() => visits).toEqual([api.authorise.location]);
    expect(await exposed(page)).not.toMatch(/secret-code|synthetic-token/);
    await button(page, "Open Forgejo").click();
    await expect.poll(() => visits).toEqual(Array(2).fill(api.authorise.location));
    expect(actions(api.authorise)).toEqual(["_next", "_permit"]);

    await page.reload();
    await expect(heading(page)).toHaveText("This sign-in can't continue");
    visits.length = 2;
  });

  test("an application whose name is not known", async ({ page, api, visits }) => {
    api.authorise.next = redirect("exampleapp://callback");
    await page.goto(PAGE);
    await expect(heading(page)).toHaveText("Continue in the application");
    await expect(button(page, "Open the application")).toBeVisible();
    await expect.poll(() => visits).toHaveLength(1);
  });

  for (const location of ["javascript:document.title='x'", "data:text/html,x", "file:///x"]) {
    test(`refuses ${location}`, async ({ page, api, visits }) => {
      await page.goto(PAGE);
      api.authorise.location = location;
      await button(page, "Continue").click();
      await expect(alert(page)).toContainText("doesn't understand");
      await expect(alert(page)).toContainText(OPERATION_ID);
      await expect(page).toHaveURL(PAGE);
      await expect(page).toHaveTitle("Continue to Forgejo? – \u2068Example\u2069");
      expect(visits).toEqual([]);

      api.authorise.hasEnded = false;
      api.authorise.next = redirect(location);
      await page.reload();
      await expect(heading(page)).toHaveText("Something went wrong");
      await expect(page).toHaveURL(PAGE);
      expect(visits).toEqual([]);
    });
  }
});

test.describe("an invalid request", () => {
  test("shows the operation ID", async ({ page }) => {
    await page.goto(`/ui/authorise/failed?opid=${OPERATION_ID}`);
    await expect(heading(page)).toHaveText("This application can't sign you in");
    const main = page.getByRole("main");
    await expect(main).toContainText(
      "It sent a request that the server doesn't accept. Give its administrator this operation ID:",
    );
    await expect(main).toContainText(OPERATION_ID);
    await expect(page.getByRole("link", { name: "Go to applications" })).toBeVisible();
  });

  for (const opid of ["Call 555-0100", "<b>x</b>", `${OPERATION_ID}0`, ""]) {
    test(`with the operation ID ${JSON.stringify(opid)}`, async ({ page }) => {
      const query = `opid=${encodeURIComponent(opid)}&error=555-0100`;
      await page.goto(`/ui/authorise/failed?${query}`);
      await expect(heading(page)).toHaveText("This application can't sign you in");
      await expect(page.getByText("operation ID")).toHaveCount(0);
      await expect(page.getByRole("main")).not.toContainText("555-0100");
    });
  }
});

for (const colorScheme of ["light", "dark"] as const) {
  test.describe(`accessibility, ${colorScheme}`, () => {
    test.use({ colorScheme });
    const LONG = `${"Forgejo".repeat(12)} ${"with a long name ".repeat(8)}`.trim();

    /** Every step, and the text that shows that it is ready. */
    const steps: [string, string, (authorise: MockApi["authorise"]) => void][] = [
      ["login", "Sign in to", (mock) => (mock.next = loginStep("a".repeat(80), LONG))],
      ["verify", "Confirm it's you", (mock) => (mock.next = mock.verify(LONG))],
      ["denied", "You can't sign in to", (mock) => (mock.next = mock.denied(LONG))],
      ["ended", "This sign-in can't continue", (mock) => (mock.next = ended)],
      [
        "dynamic consent",
        "Allow an unverified app",
        (mock) => {
          mock.next = mock.dynamicConsent({
            unverified_label: "x".repeat(64),
            scopes: ["x".repeat(90)],
          });
        },
      ],
      [
        "consent",
        "Continue to",
        (mock) => {
          const scopes = ["email", "groups", "ssh_publickeys", "x".repeat(90), "read"];
          const resources = [
            `https://mail.example.test/${"x".repeat(90)}`,
            "https://mail.example.test/jmap",
            "mail.example.test",
          ];
          mock.next = mock.consent({ scopes, resources, client_name: LONG });
        },
      ],
    ];
    for (const [name, title, prepare] of steps) {
      test(name, async ({ page, api }) => {
        api.authorise.account = { ...ALICE, spn: `${"alice".repeat(20)}@example.com` };
        api.session = json(api.authorise.account);
        prepare(api.authorise);
        await page.goto(PAGE);
        await expect(heading(page)).toContainText(title);
        if (name === "verify") {
          await expect(page.getByLabel("Authenticator code")).toBeVisible();
        }
        if (name === "consent") {
          await checkAccessibility(page);
          await button(page, "2 other permissions and 3 addresses").click();
        }
        await checkAccessibility(page);
      });
    }

    test("consent with a note", async ({ page, api }) => {
      await page.goto(PAGE);
      await expect(heading(page)).toHaveText("Continue to Forgejo?");
      api.authorise.expireConsent();
      await button(page, "Continue").click();
      await expect(alert(page)).toBeVisible();
      await checkAccessibility(page);
    });

    test("going to an application of the device", async ({ page, api, visits }) => {
      api.authorise.location = "exampleapp://callback";
      api.authorise.next = api.authorise.consent({ client_name: LONG });
      await page.goto(PAGE);
      await button(page, "Continue").click();
      await expect(heading(page)).toContainText("Continue in Forgejo");
      await checkAccessibility(page);
      await expect.poll(() => visits).toHaveLength(1);
    });

    test("going to an application on the web", async ({ page, api, visits }) => {
      // The browser stays on the page after an answer without content.
      await page.route(`${APP}**`, (route) => route.fulfill({ status: 204 }));
      await page.goto(PAGE);
      await button(page, "Continue").click();
      await expect(page.getByRole("status")).toHaveText("Taking you to Forgejo…");
      await checkAccessibility(page);
      expect(visits).toEqual([api.authorise.location]);
    });

    test("an invalid request", async ({ page }) => {
      await page.goto(`/ui/authorise/failed?opid=${OPERATION_ID}`);
      await expect(heading(page)).toBeVisible();
      await checkAccessibility(page);
    });
  });
}
