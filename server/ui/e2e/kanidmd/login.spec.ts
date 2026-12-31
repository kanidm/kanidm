import type { Page } from "@playwright/test";
import { Authenticator } from "../authenticator.ts";
import { totpCode } from "../../dev/accounts.ts";
import { createWithPasskey, expect, logins, returnToPage, test, uniqueName } from "./accounts.ts";
import {
  button,
  enterUsername,
  expectSignedIn,
  field,
  heading,
  readyToUnlock,
  signIn,
  unlockDialog,
  usernameField,
} from "./pages.ts";

/** The page can have another one. */
const unlockButton = (page: Page) =>
  page.getByRole("banner").getByRole("button", { name: "Unlock editing" });
const timer = (page: Page) => page.getByRole("timer");

async function submitCode(page: Page, code: string, password: string, submit: string) {
  await field(page, "Password").fill(password);
  await field(page, "Authenticator code").fill(code);
  await button(page, submit).click();
}

/** kanidmd refuses every attempt for 1 second after the first that failed. */
const waitForLockout = (page: Page) => page.waitForTimeout(1_100);

/** A code that is wrong now, and in the steps before and after. */
function wrongCode(code: string): string {
  return code.replace(/^./, (digit) => String((Number(digit) + 5) % 10));
}

test("password, and unlocking editing", async ({ page }) => {
  const { person } = logins();
  await page.goto("/ui/credentials");
  await enterUsername(page, person.username);
  await field(page, "Password").fill("wrong");
  await button(page, "Sign in").click();
  await expect(page.getByRole("alert")).toHaveText("The password is wrong. Try again.");
  await expect(field(page, "Password")).toHaveValue("");

  await waitForLockout(page);
  await field(page, "Password").fill(person.password);
  await button(page, "Sign in").click();
  await expect(heading(page)).toHaveText("Credentials");
  await expect(page).toHaveURL("/ui/credentials");

  await unlockButton(page).click();
  await readyToUnlock(page);
  await unlockDialog(page).getByRole("button", { name: "Not now" }).click();
  await expect(unlockButton(page)).toBeFocused();
  await unlockButton(page).click();
  await readyToUnlock(page);
  await field(page, "Password").fill(person.password);
  await button(page, "Unlock").click();
  await expect(timer(page)).toHaveText(/^(10:00|9:\d\d)$/);
  await expect(page).toHaveURL("/ui/credentials");
});

test("unknown username", async ({ page }) => {
  await page.goto("/ui/");
  await enterUsername(page, "nobody_has_this_name");
  await expect(usernameField(page)).toHaveAccessibleDescription(
    /^Username( or email address)? not found\. Check it, then try again\.$/,
  );
});

test("administrator, whose sessions are always unlocked", async ({ page }) => {
  await signIn(page, logins().administrator);
  await expect(unlockButton(page)).toHaveCount(0);
});

test("password and code, and editing that locks again", async ({ page, accounts }) => {
  const person = await accounts.createWithTotp(uniqueName(), "Synthetic Person");
  await accounts.limitPrivileges(person, 5);
  await page.goto("/ui/");
  await enterUsername(page, person.username);
  await button(page, "Use password and code").click();
  await submitCode(page, wrongCode(totpCode(person.totp)), person.password, "Sign in");
  await expect(page.getByRole("alert")).toContainText("The password or code is wrong.");
  await waitForLockout(page);
  await submitCode(page, totpCode(person.totp), person.password, "Sign in");
  await expectSignedIn(page, person.username);

  await unlockButton(page).click();
  await readyToUnlock(page);
  await submitCode(page, totpCode(person.totp), person.password, "Unlock");
  await expect(timer(page)).toHaveText(/^0:0\d$/);
  const announcement = page.locator("header [aria-live=polite]");
  await expect(announcement).toHaveText("Editing unlocked");

  await expect(timer(page)).toHaveCount(0, { timeout: 10_000 });
  await expect(announcement).toHaveText("Editing has locked again");
  await page.evaluate(returnToPage);
  await expect(unlockButton(page)).toBeVisible();
});

test("password and backup code", async ({ page, accounts }) => {
  const person = await accounts.createWithTotp(uniqueName(), "Synthetic Person");
  const [backupCode = ""] = person.backupCodes;
  const submit = async () => {
    await enterUsername(page, person.username);
    await button(page, "Use password and backup code").click();
    await field(page, "Password").fill(person.password);
    await field(page, "Backup code").fill(backupCode);
    await button(page, "Sign in").click();
  };
  await page.goto("/ui/");
  await submit();
  await expectSignedIn(page, person.username);

  // Each works only once.
  await button(page, "Sign out").click();
  await page.getByRole("link", { name: "Sign in again" }).click();
  await submit();
  await expect(page.getByRole("alert")).toHaveText(
    "The password or backup code is wrong. Each backup code works only once.",
  );
});

test("passkey, and unlocking editing", async ({ page, accounts }) => {
  await Authenticator.create(page);
  await page.goto("/ui/login");
  await expect(heading(page)).toBeVisible();
  const person = await createWithPasskey(accounts, page);
  await enterUsername(page, person.username);
  await expectSignedIn(page, person.username);

  await unlockButton(page).click();
  await readyToUnlock(page);
  await unlockDialog(page).getByRole("button", { name: "Use passkey" }).click();
  await expect(timer(page)).toBeVisible();
});
