import type { Page } from "@playwright/test";
import { Authenticator } from "../authenticator.ts";
import {
  ALICE,
  BOB,
  CODE,
  OPERATION_ID,
  PASSWORD,
  denied,
  expect,
  expectSignedIn,
  json,
  returnToPage,
  state,
  test,
  unlockedSession,
  unreachable,
} from "./api.ts";
import { checkAccessibility } from "./accessibility.ts";

const heading = (page: Page) => page.getByRole("heading", { level: 1 });
const dialog = (page: Page) => page.getByRole("dialog", { name: "Unlock editing" });
const unlock = (page: Page) =>
  page.getByRole("banner").getByRole("button", { name: "Unlock editing" });
const code = (page: Page) => dialog(page).getByLabel("Authenticator code");
const password = (page: Page) => dialog(page).getByLabel("Password");
const submit = (page: Page) => dialog(page).getByRole("button", { name: "Unlock", exact: true });
const alert = (page: Page) => dialog(page).getByRole("alert");
const announcement = (page: Page) => page.locator("header [aria-live=polite]");

/** Leave something in the page that is lost if the page is shown again from the start. */
async function markPage(page: Page) {
  await page.goto("/ui/profile");
  await heading(page).evaluate((element) => {
    const input = document.createElement("input");
    input.id = "unsaved";
    input.value = "Unsaved text";
    element.after(input);
  });
}

async function expectPageUnchanged(page: Page) {
  await expect(page).toHaveURL("/ui/profile");
  await expect(page.locator("#unsaved")).toHaveValue("Unsaved text");
}

test("password and code, with the keyboard only", async ({ page, api }) => {
  await markPage(page);
  await expect(announcement(page)).toBeEmpty();
  await unlock(page).focus();
  await page.keyboard.press("Enter");
  await expect(dialog(page)).toHaveAccessibleDescription(
    /^Confirm it's you with your password and code/,
  );
  await expect(password(page)).toBeFocused();
  await page.keyboard.type(PASSWORD);
  await page.keyboard.press("Tab");
  await page.keyboard.type(CODE);
  await page.keyboard.press("Enter");

  await expect(dialog(page)).toHaveCount(0);
  await expect(page.getByRole("banner")).toContainText("Editing unlocked");
  await expect(page.getByRole("timer")).toBeVisible();
  await expect(unlock(page)).toHaveCount(0);
  await expect(heading(page)).toBeFocused();
  await expect(announcement(page)).toHaveText("Editing unlocked");
  await expectPageUnchanged(page);
  expect(api.login.requests).toEqual([
    "cookie",
    { step: { cred: { totp: Number(CODE) } } },
    { step: { cred: { password: PASSWORD } } },
  ]);
  // Only signing in can go to another page.
  expect(api.login.queries.join()).not.toContain("return_to");
});

test("password only", async ({ page, api }) => {
  api.login.unlockMethod = "password";
  await page.goto("/ui/");
  await unlock(page).click();
  await expect(password(page)).toBeFocused();
  await expect(code(page)).toHaveCount(0);
  await password(page).fill(PASSWORD);
  await submit(page).click();
  await expect(page.getByRole("timer")).toBeVisible();
});

test("passkey", async ({ page, api }) => {
  const authenticator = await Authenticator.create(page);
  api.login.keyId = await authenticator.addKey();
  api.login.unlockMethod = "passkey";
  await authenticator.setVerified(false);
  await page.goto("/ui/");
  await unlock(page).click();
  const usePasskey = dialog(page).getByRole("button", { name: "Use passkey" });
  await expect(usePasskey).toBeFocused();
  // The browser only asks once the user is ready.
  expect(api.login.requests).toEqual(["cookie"]);
  await page.keyboard.press("Enter");
  await expect(alert(page)).toHaveText("Your passkey wasn't used. Editing is still locked.");
  await expect(usePasskey).toBeFocused();
  await authenticator.setVerified(true);
  await page.keyboard.press("Enter");
  await expect(dialog(page)).toHaveCount(0);
  await expect(page.getByRole("timer")).toBeVisible();
});

test("security key and password", async ({ page, api }) => {
  const authenticator = await Authenticator.create(page);
  api.login.keyId = await authenticator.addKey();
  api.login.unlockMethod = "passwordsecuritykey";
  await page.goto("/ui/");
  await unlock(page).click();
  await dialog(page).getByRole("button", { name: "Use security key" }).click();
  await expect(password(page)).toBeFocused();
  await expect(password(page)).toHaveAccessibleDescription(
    "Security key accepted. Now enter your password.",
  );
  await password(page).fill("wrong");
  await page.keyboard.press("Enter");
  await expect(alert(page)).toHaveText(
    "The password is wrong. Start again with your security key.",
  );
  await expect(dialog(page).getByRole("button", { name: "Use security key" })).toBeFocused();
  await page.keyboard.press("Enter");
  await password(page).fill(PASSWORD);
  await page.keyboard.press("Enter");
  await expect(page.getByRole("timer")).toBeVisible();
});

test("external provider, which can only be used to sign in", async ({ page, api }) => {
  await markPage(page);
  api.login.answers.push(state({ external: { location: "https://provider.example/authorise" } }));
  await unlock(page).click();
  await expect(alert(page)).toHaveText(
    "The server sent a response that this page doesn't understand.",
  );
  await expectPageUnchanged(page);
});

test("cancelled", async ({ page, api }) => {
  await markPage(page);
  for (const cancel of [
    () => page.keyboard.press("Escape"),
    () => dialog(page).getByRole("button", { name: "Not now" }).click(),
  ]) {
    await unlock(page).click();
    await code(page).fill(CODE);
    await cancel();
    await expect(dialog(page)).toHaveCount(0);
    await expect(unlock(page)).toBeFocused();
  }
  // Pressing outside of it does not discard what was entered.
  await unlock(page).click();
  await expect(code(page)).toHaveValue("");
  await code(page).fill(CODE);
  await page.mouse.click(5, 5);
  await expect(code(page)).toHaveValue(CODE);

  await expectPageUnchanged(page);
  await expect(announcement(page)).toBeEmpty();
  expect(api.login.requests).toEqual(["cookie", "cookie", "cookie"]);
});

test("cancelled while waiting for a passkey", async ({ page, api }) => {
  const authenticator = await Authenticator.create(page);
  api.login.keyId = await authenticator.addKey();
  api.login.unlockMethod = "passkey";
  await authenticator.setPresent(false);
  await markPage(page);
  await unlock(page).click();
  const usePasskey = dialog(page).getByRole("button", { name: "Use passkey" });
  const waiting = dialog(page).getByRole("status");
  for (const cancel of [
    () => page.keyboard.press("Escape"),
    () => dialog(page).getByRole("button", { name: "Cancel" }).click(),
  ]) {
    await usePasskey.click();
    await expect(waiting).toHaveText("Waiting for your passkey…");
    await expect(waiting).toBeFocused();
    await expect(dialog(page)).toHaveAccessibleDescription("Follow the steps your browser shows.");
    await cancel();
    await expect(alert(page)).toHaveText("Your passkey wasn't used. Editing is still locked.");
    await expect(usePasskey).toBeFocused();
  }
  await expectPageUnchanged(page);
  await page.keyboard.press("Escape");
  await expect(dialog(page)).toHaveCount(0);
  await expect(unlock(page)).toBeFocused();

  await authenticator.setPresent(true);
  await unlock(page).click();
  await usePasskey.click();
  await expect(page.getByRole("timer")).toBeVisible();
  await expectPageUnchanged(page);
  expect(api.login.requests).toEqual([
    "cookie",
    "cookie",
    { step: { cred: { passkey: expect.anything() } } },
  ]);
});

test("too late to cancel after the password was sent", async ({ page, api }) => {
  api.login.unlockMethod = "password";
  await markPage(page);
  await unlock(page).click();
  await expect(password(page)).toBeFocused();
  const { promise, resolve } = Promise.withResolvers<void>();
  api.login.answers.push(async (route) => {
    await promise;
    api.session = json(unlockedSession());
    await state({ success: "" })(route);
  });
  await password(page).fill(PASSWORD);
  await page.keyboard.press("Enter");
  await expect(submit(page)).toBeDisabled();
  await expect(dialog(page).getByRole("button", { name: "Not now" })).toBeDisabled();
  await page.keyboard.press("Escape");
  await expect(dialog(page)).toBeVisible();
  resolve();
  await expect(dialog(page)).toHaveCount(0);
  await expect(page.getByRole("timer")).toBeVisible();
  await expect(announcement(page)).toHaveText("Editing unlocked");
  await expectPageUnchanged(page);
});

test("cancelled while trying again, before the password was sent", async ({ page, api }) => {
  api.login.unlockMethod = "password";
  await markPage(page);
  await unlock(page).click();
  await expect(password(page)).toBeFocused();
  await password(page).fill("wrong");
  await page.keyboard.press("Enter");
  await expect(alert(page)).toBeVisible();
  expect(api.login.requests).toHaveLength(2);

  const { promise, resolve } = Promise.withResolvers<void>();
  api.login.answers.push(async (route) => {
    await promise;
    await state({ continue: ["password"] })(route);
  });
  await password(page).fill(PASSWORD);
  await page.keyboard.press("Enter");
  await expect.poll(() => api.login.requests).toHaveLength(3);
  await page.keyboard.press("Escape");
  await expect(dialog(page)).toHaveCount(0);
  resolve();
  await expectPageUnchanged(page);
});

test("wrong password, then right", async ({ page, api }) => {
  await markPage(page);
  await unlock(page).click();
  await password(page).fill("wrong");
  await code(page).fill(CODE);
  await page.keyboard.press("Enter");
  const text = "The password or code is wrong. Check both, then try again.";
  await expect(alert(page)).toHaveText(text);
  await expect(password(page)).toHaveAccessibleDescription(text);
  await expect(password(page)).toBeFocused();
  await expect(code(page)).toHaveValue("");
  await expect(password(page)).toHaveValue("");
  await expectPageUnchanged(page);
  expect(api.login.requests).toHaveLength(3);

  await password(page).fill(PASSWORD);
  await code(page).fill(CODE);
  await page.keyboard.press("Enter");
  await expect(dialog(page)).toHaveCount(0);
  await expect(page.getByRole("timer")).toBeVisible();
  await expectPageUnchanged(page);
});

test("failures to begin", async ({ page, api }) => {
  await markPage(page);
  api.login.answers.push(
    denied("invalid credential message"),
    denied("Credential is temporarily locked"),
    denied("password is in badlist"),
    json("invalidstate", 500),
    unreachable,
  );
  await unlock(page).click();
  const retry = dialog(page).getByRole("button", { name: "Try again" });
  await expect(alert(page)).toContainText("can't be used to unlock editing");
  await expect(retry).toBeFocused();
  await retry.click();
  await expect(alert(page)).toContainText("Too many failed attempts.");
  await retry.click();
  await expect(alert(page)).toContainText("Your password must be replaced.");
  await retry.click();
  await expect(alert(page)).toContainText(OPERATION_ID);
  await retry.click();
  await expect(alert(page)).toContainText("Can't reach the server");
  await retry.click();
  await expect(password(page)).toBeFocused();
  await expectPageUnchanged(page);
});

test("success that does not unlock editing", async ({ page, api }) => {
  api.login.unlockMethod = "password";
  await page.goto("/ui/");
  await unlock(page).click();
  await expect(password(page)).toBeFocused();
  api.login.answers.push(state({ success: "" }));
  await password(page).fill(PASSWORD);
  await page.keyboard.press("Enter");
  await expect(alert(page)).toContainText("didn't unlock editing");
  await expect(page.getByRole("timer")).toHaveCount(0);
});

test("session that has ended", async ({ page, api }) => {
  await page.goto("/ui/profile");
  await expect(heading(page)).toHaveText("Profile");
  api.session = json({ state: "expired" });
  api.login.answers.push(json("sessionexpired", 401));
  await unlock(page).click();
  await expect(heading(page)).toHaveText("Your session has ended");
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(heading(page)).toBeFocused();
});

test("another account that signs in while the dialog is open", async ({ page, api }) => {
  await page.goto("/ui/");
  await unlock(page).click();
  await code(page).fill(CODE);
  api.session = json(BOB);
  await page.evaluate(returnToPage);
  await expectSignedIn(page, BOB);
  await expect(dialog(page)).toHaveCount(0);
});

test("another account that signed in before the dialog opened", async ({ page, api }) => {
  await page.goto("/ui/");
  await expect(unlock(page)).toBeVisible();
  api.session = json(BOB);
  await unlock(page).click();
  await expectSignedIn(page, BOB);
  await expect(dialog(page)).toHaveCount(0);
  // No credentials.
  expect(api.login.requests).toHaveLength(1);
});

test("unlocked in another tab while the dialog is open", async ({ page, api }) => {
  await page.goto("/ui/");
  await unlock(page).click();
  await expect(password(page)).toBeFocused();
  api.session = json(unlockedSession());
  await page.evaluate(returnToPage);
  await expect(dialog(page)).toHaveCount(0);
  await expect(page.getByRole("timer")).toBeVisible();

  // It does not open again by itself.
  api.session = json(ALICE);
  await page.evaluate(returnToPage);
  await expect(unlock(page)).toBeVisible();
  await expect(dialog(page)).toHaveCount(0);
  await expect(announcement(page)).toHaveText("Editing has locked again");
});

test("read-only session", async ({ page, api }) => {
  api.session = json({ ...ALICE, privilege: { state: "read_only" } });
  await page.goto("/ui/");
  await expect(page.getByRole("banner")).toContainText("Read-only session");
  await expect(unlock(page)).toHaveCount(0);
});

for (const colorScheme of ["light", "dark"] as const) {
  test.describe(`accessibility in the ${colorScheme} theme`, () => {
    test.use({ colorScheme });

    test("password and code", async ({ page }) => {
      await page.goto("/ui/");
      await unlock(page).click();
      await expect(password(page)).toBeFocused();
      await checkAccessibility(page);
      await submit(page).click();
      await expect(alert(page)).toHaveCount(2);
      await checkAccessibility(page);
    });

    test("passkey", async ({ page, api }) => {
      api.login.unlockMethod = "passkey";
      await page.goto("/ui/");
      await unlock(page).click();
      const usePasskey = dialog(page).getByRole("button", { name: "Use passkey" });
      await expect(usePasskey).toBeFocused();
      await checkAccessibility(page);

      await page.evaluate(() => {
        navigator.credentials.get = () => new Promise(() => {});
      });
      await usePasskey.click();
      await expect(dialog(page).getByRole("status")).toBeFocused();
      await checkAccessibility(page);
      await page.keyboard.press("Escape");
      await expect(alert(page)).toBeVisible();
      await checkAccessibility(page);
    });

    test("failure to begin", async ({ page, api }) => {
      api.login.answers.push(json("invalidstate", 500));
      await page.goto("/ui/");
      await unlock(page).click();
      await expect(alert(page)).toBeVisible();
      await checkAccessibility(page);
    });
  });
}
