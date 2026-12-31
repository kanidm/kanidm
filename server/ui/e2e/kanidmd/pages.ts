import type { Page } from "@playwright/test";
import type { Login } from "../../dev/settings.ts";
import { expect } from "../test.ts";

export const heading = (page: Page) => page.getByRole("heading", { level: 1 });
export const button = (page: Page, name: string) => page.getByRole("button", { name, exact: true });
export const field = (page: Page, name: string) => page.getByLabel(name, { exact: true });

/** What to sign in with. Another test can turn on sign-in with an email address at any time. */
export const usernameField = (page: Page) =>
  page.getByLabel(/^Username( or email address)?$/, { exact: true });

export async function enterUsername(page: Page, username: string) {
  await usernameField(page).fill(username);
  await button(page, "Continue").click();
}

/** The first page that shows after signing in. */
export async function expectSignedIn(page: Page, username: string) {
  await expect(heading(page)).toHaveText("Applications");
  await expect(page.getByText(`${username}@localhost`, { exact: true })).toBeAttached();
}

/** Sign in on the login page to an account that only has a password. */
export async function signIn(page: Page, { username, password }: Login) {
  await page.goto("/ui/");
  await enterUsername(page, username);
  await field(page, "Password").fill(password);
  await button(page, "Sign in").click();
  await expectSignedIn(page, username);
}

export const unlockDialog = (page: Page) => page.getByRole("dialog", { name: "Unlock editing" });

/**
 * Wait until the dialog asks for a credential. Shortly after signing in, kanidmd may not have stored
 * the session yet, and answers with an error.
 */
export async function readyToUnlock(page: Page) {
  const ready = unlockDialog(page).getByText("Confirm it's you");
  const retry = unlockDialog(page).getByRole("button", { name: "Try again" });
  await expect(async () => {
    await expect(ready.or(retry)).toBeVisible();
    if (await retry.isVisible()) {
      await retry.click();
    }
    await expect(ready).toBeVisible({ timeout: 500 });
  }).toPass();
}

/** Unlock editing with a password, in the dialog that is open. */
export async function unlock(page: Page, { password }: Login) {
  await readyToUnlock(page);
  await unlockDialog(page).getByLabel("Password", { exact: true }).fill(password);
  await button(page, "Unlock").click();
  await expect(unlockDialog(page)).toHaveCount(0);
}
