import type { Page } from "@playwright/test";
import {
  ALICE,
  BOB,
  OPERATION_ID,
  expect,
  expectSignedIn,
  json,
  returnToPage,
  test,
  unreachable,
} from "./api.ts";

const heading = (page: Page) => page.getByRole("heading", { level: 1 });

async function signOut(page: Page) {
  await page.getByRole("button", { name: "Sign out" }).click();
}

test("loading, then authenticated", async ({ page, api }) => {
  const { promise, resolve } = Promise.withResolvers<void>();
  api.session = async (route) => {
    await promise;
    await json(ALICE)(route);
  };
  await page.goto("/ui/");
  await expect(page.getByRole("status")).toHaveText("Loading…");
  await expect(page.getByRole("navigation")).toHaveCount(0);

  resolve();
  await expectSignedIn(page);
  await expect(page).toHaveTitle("Applications – \u2068Example\u2069");
});

test("privileges", async ({ page, api }) => {
  api.session = json({ ...ALICE, expires_at: null, privilege: { state: "read_only" } });
  await page.goto("/ui/");
  await expect(page.getByRole("banner")).toContainText("Read-only session");

  api.session = json(ALICE);
  await page.reload();
  await expect(page.getByRole("banner")).toHaveText("ApplicationsUnlock editing");
});

test("editing is unlocked for a time", async ({ page, api }) => {
  await page.clock.install({ time: "2030-01-01T12:00:00Z" });
  api.session = json({
    ...ALICE,
    privilege: { state: "active", expires_at: "2030-01-01T12:10:00.123456789Z" },
  });
  await page.goto("/ui/");
  const status = page.getByRole("banner");
  await expect(status).toContainText("Editing unlocked");
  const timer = status.getByRole("timer", { name: "Time left" });
  await expect(timer).toHaveText(/^(10:00|9:5\d)$/);
  await page.clock.runFor("01:00");
  await expect(timer).toHaveText(/^(9:00|8:5\d)$/);
  // The state at first and changes of the time are not announced.
  const announced = page.locator("[aria-live], [role=status], [role=alert], output");
  await expect(announced).toHaveText(["", "", ""]);

  // The server decides when it ends, even if the clock here is ahead.
  await page.clock.runFor("10:00");
  await page.evaluate(returnToPage);
  await expect(status).toContainText("Editing unlocked");
  await expect(timer).toHaveCount(0);
  api.session = json(ALICE);
  await page.evaluate(returnToPage);
  await expect(status.getByRole("button", { name: "Unlock editing" })).toBeVisible();
  await expect(timer).toHaveCount(0);
  await expect(announced).toHaveText(["Editing has locked again", "", ""]);
});

test("editing is not shown as unlocked if the server cannot confirm it", async ({ page, api }) => {
  await page.clock.install({ time: "2030-01-01T12:00:00Z" });
  api.session = json({
    ...ALICE,
    privilege: { state: "active", expires_at: "2030-01-01T12:00:30Z" },
  });
  await page.goto("/ui/");
  const status = page.getByRole("banner");
  await expect(status).toContainText("Editing unlocked");
  api.session = unreachable;
  await page.clock.runFor("00:40");
  await expect(status).toHaveText("ApplicationsEditing has locked again");
  await expect(page.getByRole("alert")).toContainText("Can't reach the server");
});

test("anonymous", async ({ page, api }) => {
  api.session = json({ state: "anonymous" });
  await page.goto("/ui/credentials");
  await expect(heading(page)).toHaveText("Sign in to Example");
  await expect(page.getByRole("navigation")).toHaveCount(0);
  await expect(page).toHaveURL("/ui/login?return_to=%2Fui%2Fcredentials");
});

test("expired", async ({ page, api }) => {
  api.session = json({ state: "expired" });
  await page.goto("/ui/");
  await expect(heading(page)).toHaveText("Your session has ended");
});

test("server unreachable, then available", async ({ page, api }) => {
  api.session = unreachable;
  api.site = unreachable;
  await page.goto("/ui/");
  await expect(heading(page)).toHaveText("Can't reach the server");

  api.session = json(ALICE);
  await page.getByRole("button", { name: "Try again" }).click();
  await expectSignedIn(page);
});

test("server error and unexpected response", async ({ page, api }) => {
  api.session = json("invalidstate", 500);
  await page.goto("/ui/");
  await expect(heading(page)).toHaveText("Something went wrong");
  await expect(page.getByText("give your administrator this operation ID")).toBeVisible();
  await expect(page.getByText(OPERATION_ID)).toBeVisible();

  // For example, from a proxy that does not pass requests on.
  api.session = (route) => route.fulfill({ status: 404, body: "Not found" });
  await page.getByRole("button", { name: "Try again" }).click();
  await expect(page.getByText("(status 404)")).toBeVisible();
  await expect(page.getByText("operation ID")).toHaveCount(0);

  // This must not be treated as signed out.
  api.session = json({ state: "unknown" });
  await page.getByRole("button", { name: "Try again" }).click();
  await expect(page.getByText("doesn't understand")).toBeVisible();
  await expect(page.getByText(OPERATION_ID)).toBeVisible();
});

test("sign out", async ({ page }) => {
  await page.goto("/ui/");
  await signOut(page);
  await expect(heading(page)).toHaveText("You're signed out");
  await expect(heading(page)).toBeFocused();
  await expect(page.getByText("alice@example.com")).toHaveCount(0);
  await expect(page.getByRole("alert")).toHaveCount(0);
  await page.getByRole("link", { name: "Sign in again" }).click();
  await expect(heading(page)).toHaveText("Sign in to Example");
});

test("sign out without an answer", async ({ page, api }) => {
  const logout = api.logout;
  let requests = 0;
  api.logout = async (route) => {
    requests += 1;
    await unreachable(route);
  };
  await page.goto("/ui/");
  await signOut(page);
  await expect(page.getByRole("alert")).toContainText("You may still be signed in");
  await expect(page.getByRole("button", { name: "Sign out" })).toBeFocused();
  await expectSignedIn(page);
  // It is never repeated automatically.
  expect(requests).toBe(1);

  api.logout = logout;
  await signOut(page);
  await expect(heading(page)).toHaveText("You're signed out");
  await expect(page.getByRole("alert")).toHaveCount(0);
});

test("sign out that succeeds without an answer", async ({ page, api }) => {
  api.logout = async (route) => {
    api.session = json({ state: "anonymous" });
    await unreachable(route);
  };
  await page.goto("/ui/");
  await signOut(page);
  await expect(heading(page)).toHaveText("You're signed out");
  await expect(page.getByRole("alert")).toHaveCount(0);
});

test("sign out that clears the cookies but fails", async ({ page, api }) => {
  api.logout = async (route) => {
    api.session = json({ state: "anonymous" });
    await json("invalidstate", 500)(route);
  };
  await page.goto("/ui/");
  await signOut(page);
  await expect(heading(page)).toHaveText("You're signed out");
  await expect(page.getByRole("alert")).toContainText("couldn't confirm that your session ended");

  api.session = json(ALICE);
  await page.evaluate(returnToPage);
  await expectSignedIn(page);
  await expect(page.getByRole("alert")).toHaveCount(0);
});

test("sign out while a TLS client certificate is in use", async ({ page, api }) => {
  // The certificate still authenticates the user.
  api.logout = json(null);
  await page.goto("/ui/");
  const check = page
    .waitForResponse("**/v1/logout")
    .then(() => page.waitForResponse("**/v1/session"));
  await signOut(page);
  await check;
  await expectSignedIn(page);
});

test("session check that fails after signing out", async ({ page, api }) => {
  await page.goto("/ui/");
  await signOut(page);
  await expect(heading(page)).toHaveText("You're signed out");
  api.session = json("invalidstate", 500);
  await page.evaluate(returnToPage);
  await expect(page.getByRole("alert")).toContainText("What you see may be out of date");

  api.session = json(ALICE);
  await page.evaluate(returnToPage);
  await expectSignedIn(page);
  await expect(page.getByRole("alert")).toHaveCount(0);
});

test("session that ends while the page is open", async ({ page, api }) => {
  await page.goto("/ui/credentials");
  await expect(heading(page)).toHaveText("Credentials");

  api.session = json({ state: "expired" });
  await page.evaluate(returnToPage);
  await expect(heading(page)).toHaveText("Your session has ended");
  await expect(heading(page)).toBeFocused();

  // For example, after signing in again in another tab.
  api.session = json(ALICE);
  await page.evaluate(returnToPage);
  await expect(heading(page)).toHaveText("Credentials");
});

test("session that expires while the page is open", async ({ page, api }) => {
  const expiry = Date.now() + 2000;
  api.session = (route) =>
    json(
      Date.now() < expiry
        ? { ...ALICE, expires_at: new Date(expiry).toISOString() }
        : { state: "expired" },
    )(route);
  await page.goto("/ui/");
  await expectSignedIn(page);
  await expect(heading(page)).toHaveText("Your session has ended");
});

test("another account signs in while the page is open", async ({ page, api }) => {
  await page.goto("/ui/");
  await expectSignedIn(page);
  api.session = json({
    ...BOB,
    ui_hints: [],
  });
  await page.evaluate(returnToPage);
  await expectSignedIn(page, BOB);
  await expect(page.getByRole("link", { name: "Credentials" })).toHaveCount(0);
});

test("connection lost while the page is open", async ({ page, api }) => {
  await page.goto("/ui/");
  await expectSignedIn(page);
  api.session = unreachable;
  await page.evaluate(returnToPage);
  await expect(page.getByRole("alert")).toContainText("Can't reach the server");
  await expectSignedIn(page);

  api.session = json("invalidstate", 500);
  await page.evaluate(returnToPage);
  await expect(page.getByRole("alert")).toContainText("Something went wrong");

  api.session = json(ALICE);
  await page.evaluate(returnToPage);
  await expect(page.getByRole("alert")).toHaveCount(0);
});
