import type { Page } from "@playwright/test";
import { Authenticator } from "../authenticator.ts";
import {
  ALICE,
  CODE,
  PASSWORD,
  expect,
  expectSignedIn,
  json,
  returnToPage,
  test,
  unreachable,
} from "./api.ts";
import { checkAccessibility } from "./accessibility.ts";
import {
  BACKUP_CODES,
  INTENT_CODE,
  NETWORK_PASSWORD,
  SHA1_CODE,
  SSH_KEY,
  TOTP_CODE,
  WEAK_PASSWORD,
} from "./credentials.ts";

const button = (page: Page, name: string) => page.getByRole("button", { name, exact: true });
const field = (page: Page, name: string) => page.getByLabel(name, { exact: true });
const dialog = (page: Page) => page.getByRole("dialog");
const alert = (page: Page) => page.getByRole("alert");
const section = (page: Page, name: string) =>
  page.locator("section").filter({ has: page.getByRole("heading", { name, exact: true }) });
const changes = (page: Page) => page.getByRole("status").filter({ hasText: "Unsaved changes" });

/** Unlock in the dialog that is open. */
async function unlock(page: Page) {
  await dialog(page).getByLabel("Password").fill(PASSWORD);
  await dialog(page).getByLabel("Authenticator code").fill(CODE);
  await button(page, "Unlock").click();
}

async function open(page: Page) {
  await page.goto("/ui/credentials");
  await expect(section(page, "Passkeys")).toBeVisible();
}

test("locked, then unlocked", async ({ page, api }) => {
  await page.goto("/ui/credentials");
  await expect(page.getByRole("heading", { level: 2 })).toHaveText(
    "Unlock editing to see your credentials",
  );
  expect(api.credentials.requests).toEqual([]);
  await page.getByRole("main").getByRole("button", { name: "Unlock editing" }).click();
  await unlock(page);
  await expect(section(page, "Passkeys")).toContainText("MacBook");
  await expect(page.getByRole("heading", { level: 2 })).toHaveText([
    "Passkeys",
    "Password and authenticator",
    "SSH keys",
    "UNIX password",
    "Other",
  ]);
  await expect(page.getByRole("heading", { level: 1 })).toBeFocused();
  expect(api.credentials.requests).toHaveLength(1);
  // The token of the credential session is only kept in memory.
  const exposed = await page.evaluate(() =>
    JSON.stringify([
      window.location.href,
      window.history.state,
      Object.entries(localStorage),
      Object.entries(sessionStorage),
      document.documentElement.outerHTML,
    ]),
  );
  expect(exposed).not.toContain("synthetic-session");
});

test("read-only session", async ({ page, api }) => {
  api.session = json({ ...ALICE, privilege: { state: "read_only" } });
  await page.goto("/ui/credentials");
  await expect(page.getByRole("heading", { level: 2 })).toHaveText("This session is read-only");
  await expect(page.getByRole("button", { name: "Unlock editing" })).toHaveCount(0);
  expect(api.credentials.requests).toEqual([]);
});

test("prepare several changes, then save them", async ({ page, api }) => {
  api.unlock();
  api.credentials.saved.sshkeys = { laptop: SSH_KEY };
  await open(page);
  await expect(section(page, "SSH keys")).toContainText("ED25519");
  await expect(section(page, "SSH keys")).toContainText(/SHA256:[\w+/]{43}/);
  await expect(changes(page)).toHaveCount(0);

  await button(page, "Remove passkey MacBook").click();
  await expect(section(page, "Passkeys")).toContainText("No passkeys yet.");
  await expect(page.getByRole("heading", { name: "Passkeys" })).toBeFocused();
  await button(page, "Remove SSH key laptop").click();
  await expect(changes(page)).toContainText("1 passkey removed, 1 SSH key removed");
  expect(api.credentials.saved.passkeys).toHaveLength(1);

  await button(page, "Save changes").click();
  await expect(page.getByText("Credentials saved")).toBeVisible();
  await expect(changes(page)).toHaveCount(0);
  await expect(section(page, "Passkeys")).toContainText("No passkeys yet.");
  await expect(page.getByRole("heading", { level: 1 })).toBeFocused();
  expect(api.credentials.saved.passkeys).toEqual([]);
  // It continues with a new credential session.
  expect(api.credentials.requests.map(({ action }) => action)).toEqual([
    "own _credential/_update",
    "_update",
    "_update",
    "_commit",
    "own _credential/_update",
  ]);
});

test("saving that ends the unlocked time", async ({ page, api }) => {
  api.unlock();
  await open(page);
  await button(page, "Remove passkey MacBook").click();
  await expect(changes(page)).toBeVisible();
  api.lock();
  await button(page, "Save changes").click();
  await expect(page.getByText("Credentials saved")).toBeVisible();
  await expect(page.getByText("Unlock editing to see your credentials")).toBeVisible();
});

test("saving that ends the session", async ({ page, api }) => {
  api.unlock();
  await open(page);
  await button(page, "Change password").click();
  await field(page, "New password").fill(PASSWORD);
  await field(page, "Repeat new password").fill(PASSWORD);
  await button(page, "Continue").click();
  await expect(changes(page)).toBeVisible();
  // The server ends the sessions that began with the old password.
  api.session = json({ state: "expired" });
  await button(page, "Save changes").click();
  const title = page.getByRole("heading", { level: 1 });
  await expect(title).toHaveText("Your credentials are saved");
  await expect(page.getByRole("link", { name: "Sign in", exact: true })).toBeVisible();
  expect(api.credentials.requests.at(-1)?.action).toBe("_commit");

  // This does not concern a later session.
  api.unlock();
  await page.evaluate(returnToPage);
  await expect(title).toHaveText("Credentials");
  api.session = json({ state: "expired" });
  await page.evaluate(returnToPage);
  await expect(title).toHaveText("Your session has ended");
});

test("a new passkey", async ({ page, api }) => {
  api.unlock();
  const authenticator = await Authenticator.create(page);
  await open(page);
  await button(page, "Add passkey").click();
  await expect(field(page, "Name")).toBeFocused();
  await button(page, "Create passkey").click();
  await expect(alert(page)).toHaveText("Enter a name.");
  await expect(field(page, "Name")).toBeFocused();

  // Cancelled while waiting, then again.
  await authenticator.setPresent(false);
  await field(page, "Name").fill("Phone");
  await page.keyboard.press("Enter");
  await expect(dialog(page)).toContainText("Waiting for your passkey…");
  await button(page, "Cancel").click();
  await expect(field(page, "Name")).toHaveValue("Phone");
  await expect(alert(page)).toHaveCount(0);
  await authenticator.setPresent(true);
  await button(page, "Create passkey").click();
  await expect(dialog(page)).toHaveCount(0);
  await expect(section(page, "Passkeys")).toContainText("Phone");
  await expect(changes(page)).toContainText("1 passkey added");
  await expect(button(page, "Add passkey")).toBeFocused();
  expect(api.credentials.changes).toEqual([
    "passkeyinit",
    "cancelmfareg",
    "passkeyinit",
    { passkeyfinish: ["Phone", expect.objectContaining({ type: "public-key" })] },
  ]);
});

test("the options for a new passkey", async ({ page, api }) => {
  api.unlock();
  await open(page);
  await page.evaluate(() => {
    navigator.credentials.create = async (options) => {
      document.title = JSON.stringify(options?.publicKey);
      throw new DOMException("Synthetic", "NotAllowedError");
    };
  });
  await button(page, "Add passkey").click();
  await field(page, "Name").fill("Phone");
  await button(page, "Create passkey").click();
  await expect(alert(page)).toHaveText("The passkey wasn't created. Try again.");
  expect(JSON.parse(await page.title())).toMatchObject({
    attestation: "direct",
    attestationFormats: ["packed", "tpm"],
    authenticatorSelection: { userVerification: "required" },
  });
});

test("a passkey that can't be created or used", async ({ page, api }) => {
  api.unlock();
  await Authenticator.create(page);
  await open(page);
  await button(page, "Add passkey").click();
  await field(page, "Name").fill("Phone");
  await page.evaluate(() => {
    const create = navigator.credentials.create.bind(navigator.credentials);
    navigator.credentials.create = async () => {
      navigator.credentials.create = create;
      throw new DOMException("Synthetic", "NotAllowedError");
    };
  });
  await button(page, "Create passkey").click();
  await expect(alert(page)).toHaveText("The passkey wasn't created. Try again.");

  await expect.poll(() => api.credentials.changes.length).toBe(3);
  api.credentials.refusals.push("cu0002webauthnregistrationerror");
  await button(page, "Create passkey").click();
  await expect(alert(page)).toContainText("This passkey can't be used with your account.");
  await expect(field(page, "Name")).toHaveValue("Phone");
  await button(page, "Cancel").click();
  await expect(changes(page)).toHaveCount(0);
});

test("a passkey that did not check the user", async ({ page, api }) => {
  api.unlock();
  await Authenticator.create(page);
  await open(page);
  await button(page, "Add passkey").click();
  await field(page, "Name").fill("Phone");
  await expect.poll(() => api.credentials.changes.length).toBe(1);
  const { saved } = api.credentials;
  const warnings = ["WebauthnUserVerificationRequired"];
  api.credentials.answers.push(json({ ...saved, can_commit: true, warnings }));
  await button(page, "Create passkey").click();
  await expect(alert(page)).toContainText("This passkey didn't check that it's you.");
  await button(page, "Cancel").click();
  await expect(section(page, "Passkeys")).not.toContainText("Phone");
});

test("change and remove the password", async ({ page, api }) => {
  api.unlock();
  await open(page);
  await button(page, "Change password").click();
  await expect(dialog(page)).toHaveAccessibleName("Change password");
  await expect(field(page, "New password")).toBeFocused();
  await button(page, "Continue").click();
  await expect(alert(page)).toHaveText("Enter a password.");

  await field(page, "New password").fill(WEAK_PASSWORD);
  await field(page, "Repeat new password").fill("other");
  await page.keyboard.press("Enter");
  await expect(alert(page)).toHaveText("The passwords don't match.");
  await expect(field(page, "Repeat new password")).toBeFocused();
  expect(api.credentials.changes).toEqual([]);

  await field(page, "Repeat new password").fill(WEAK_PASSWORD);
  await page.keyboard.press("Enter");
  await expect(alert(page)).toHaveText(
    "This password is easy to guess. Add another word or two. Avoid years that are associated with you.",
  );
  await expect(field(page, "New password")).toBeFocused();

  await field(page, "New password").fill(PASSWORD);
  await field(page, "Repeat new password").fill(PASSWORD);
  await page.keyboard.press("Enter");
  await expect(dialog(page)).toHaveCount(0);
  await expect(changes(page)).toContainText(/password changed/);
  await expect(button(page, "Change password")).toBeFocused();

  await button(page, "Remove password").click();
  await expect(dialog(page)).toHaveAccessibleDescription(
    "This also removes your authenticators and backup codes. Your passkeys stay.",
  );
  await expect(button(page, "Cancel")).toBeFocused();
  await button(page, "Remove").click();
  await expect(section(page, "Password and authenticator")).toContainText("Password Not set");
  await expect(changes(page)).toContainText(/password removed, 1 authenticator removed/);
});

test("a new authenticator", async ({ page, api }) => {
  api.unlock();
  await page.context().grantPermissions(["clipboard-read", "clipboard-write"]);
  await open(page);
  await button(page, "Add authenticator").click();
  await expect(page.getByRole("img", { name: "QR code for your authenticator app" })).toBeVisible();
  await button(page, "Copy the key").click();
  expect(await page.evaluate(() => navigator.clipboard.readText())).toMatch(/^[A-Z2-7]{52}$/);
  await expect(dialog(page).getByRole("status")).toHaveText("Copied");

  await button(page, "Add").click();
  await expect(alert(page)).toHaveText(["Enter a name.", "Enter the code from your app."]);
  await field(page, "Name").fill("Phone");
  await field(page, "6-digit code").fill("000 000");
  await button(page, "Add").click();
  await expect(alert(page)).toHaveText("That name is already in use.");
  await field(page, "Name").fill("Tablet");
  await button(page, "Add").click();
  await expect(alert(page)).toHaveText(
    "That code is wrong. Wait for the next one, then try again.",
  );
  await expect(field(page, "6-digit code")).toBeFocused();
  await field(page, "6-digit code").fill(TOTP_CODE);
  await page.keyboard.press("Enter");
  await expect(dialog(page)).toHaveCount(0);
  await expect(section(page, "Password and authenticator")).toContainText("Authenticator: Tablet");
  await expect(changes(page)).toContainText("1 authenticator added");
  expect(api.credentials.changes).toEqual([
    "totpgenerate",
    { totpverify: [0, "Tablet"] },
    { totpverify: [Number(TOTP_CODE), "Tablet"] },
  ]);
});

test("an authenticator with an older method", async ({ page, api }) => {
  api.unlock();
  await open(page);
  const add = async () => {
    await button(page, "Add authenticator").click();
    await field(page, "Name").fill("Old");
    await field(page, "6-digit code").fill(SHA1_CODE);
    await button(page, "Add").click();
    await expect(dialog(page)).toHaveAccessibleName("Your app uses an older method");
    await expect(button(page, "Use it anyway")).toBeFocused();
  };
  await add();
  await page.keyboard.press("Escape");
  await expect(dialog(page)).toHaveCount(0);
  await expect.poll(() => api.credentials.changes.at(-1)).toBe("cancelmfareg");
  await expect(section(page, "Password and authenticator")).not.toContainText("Old");

  await add();
  await button(page, "Use it anyway").click();
  await expect(section(page, "Password and authenticator")).toContainText("Authenticator: Old");
});

test("backup codes", async ({ page, api }) => {
  api.unlock();
  await page.context().grantPermissions(["clipboard-read", "clipboard-write"]);
  await open(page);
  await button(page, "Create backup codes").click();
  await expect(dialog(page).getByRole("listitem")).toHaveText(BACKUP_CODES);
  await expect(button(page, "Done")).toBeFocused();
  await button(page, "Copy").click();
  await expect(button(page, "Copied")).toBeVisible();
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(BACKUP_CODES.join("\n"));
  await button(page, "Done").click();
  await expect(section(page, "Password and authenticator")).toContainText(
    "3 left. Each works once, instead of your authenticator.",
  );
  await expect(changes(page)).toContainText(/backup codes created/);
  await button(page, "Remove backup codes").click();
  await expect(button(page, "Create backup codes")).toBeVisible();
});

test("backup codes take a while", async ({ page, api }) => {
  api.unlock();
  await open(page);
  const { promise, resolve } = Promise.withResolvers<void>();
  api.credentials.answers.push(async (route) => {
    await promise;
    await unreachable(route);
  });
  await button(page, "Create backup codes").click();
  // Closing now would lose them.
  await expect(button(page, "Cancel")).toBeDisabled();
  await page.keyboard.press("Escape");
  await expect(dialog(page)).toBeVisible();
  resolve();
  await expect(alert(page)).toContainText("Can't reach the server");
  await button(page, "Try again").click();
  await expect(dialog(page).getByRole("listitem")).toHaveText(BACKUP_CODES);
});

test("a new SSH key", async ({ page, api }) => {
  api.unlock();
  api.credentials.saved.sshkeys = { laptop: SSH_KEY };
  await open(page);
  await button(page, "Add SSH key").click();
  await field(page, "Name").fill("laptop");
  await field(page, "Public key").fill("-----BEGIN OPENSSH PRIVATE KEY-----");
  await button(page, "Add key").click();
  await expect(alert(page)).toHaveText([
    "That name is already in use.",
    /^This isn't a public key\./,
  ]);
  await expect(field(page, "Name")).toBeFocused();
  expect(api.credentials.changes).toEqual([]);

  await field(page, "Name").fill("desk");
  await field(page, "Public key").fill(`${SSH_KEY} alice@desk\n`);
  api.credentials.refusals.push("duplicatekey");
  await button(page, "Add key").click();
  await expect(alert(page)).toHaveText("This key is already on your account.");
  await button(page, "Add key").click();
  await expect(dialog(page)).toHaveCount(0);
  await expect(section(page, "SSH keys").getByRole("button", { name: /^Remove/ })).toHaveCount(2);
});

test("UNIX password", async ({ page, api }) => {
  api.unlock();
  await open(page);
  await button(page, "Set UNIX password").click();
  await expect(dialog(page)).toHaveAccessibleName("Set a UNIX password");
  await field(page, "New password").fill(PASSWORD);
  await field(page, "Repeat new password").fill(PASSWORD);
  await button(page, "Continue").click();
  await expect(changes(page)).toContainText("UNIX password changed");
  expect(api.credentials.changes).toEqual([{ unixpassword: PASSWORD }]);
  await button(page, "Remove UNIX password").click();
  await expect(button(page, "Set UNIX password")).toBeVisible();
});

test("a change that fails", async ({ page, api }) => {
  api.unlock();
  await open(page);
  api.credentials.answers.push(unreachable);
  await button(page, "Remove passkey MacBook").click();
  await expect(alert(page)).toContainText("Can't reach the server");
  await expect(button(page, "Remove passkey MacBook")).toBeFocused();
  await button(page, "Remove passkey MacBook").click();
  await expect(alert(page)).toHaveCount(0);
  await expect(section(page, "Passkeys")).toContainText("No passkeys yet.");
});

test("changes in progress can't be saved yet", async ({ page, api }) => {
  api.unlock();
  api.credentials.saved.sshkeys = { laptop: SSH_KEY };
  await open(page);
  await button(page, "Remove passkey MacBook").click();
  await expect(button(page, "Save changes")).toBeEnabled();
  const { promise, resolve } = Promise.withResolvers<void>();
  api.credentials.answers.push(async (route) => {
    await promise;
    // The server does it, and only the answer is lost.
    await api.credentials.lose(route);
  });
  await button(page, "Remove SSH key laptop").click();
  await expect(button(page, "Save changes")).toBeDisabled();
  resolve();
  await expect(alert(page)).toContainText("Can't reach the server");

  await button(page, "Check").click();
  await expect(alert(page)).toHaveText(
    "Your last change went through after all. Check the changes, then save.",
  );
  await expect(changes(page)).toContainText("1 passkey removed, 1 SSH key removed");
  expect(api.credentials.requests.map(({ action }) => action)).not.toContain("_commit");
  await button(page, "Save changes").click();
  await expect(page.getByText("Credentials saved")).toBeVisible();
  expect(api.credentials.saved).toMatchObject({ passkeys: [], sshkeys: {} });
});

test("the answer to the only change is lost", async ({ page, api }) => {
  api.unlock();
  await open(page);
  api.credentials.answers.push(unreachable);
  await button(page, "Remove passkey MacBook").click();
  await expect(changes(page)).toContainText("Your last change may be missing here.");
  await expect(button(page, "Save changes")).toHaveCount(0);
  // The server did not get it.
  await button(page, "Check").click();
  await expect(changes(page)).toHaveCount(0);
  await expect(alert(page)).toHaveCount(0);
  await expect(page.getByRole("heading", { level: 1 })).toBeFocused();

  // The user can do something else in the meantime.
  const { promise, resolve } = Promise.withResolvers<void>();
  api.credentials.answers.push(unreachable, async (route) => {
    await promise;
    await json({ ...api.credentials.saved, can_commit: true })(route);
  });
  await button(page, "Remove passkey MacBook").click();
  await button(page, "Check").click();
  await button(page, "Add passkey").focus();
  resolve();
  await expect(changes(page)).toHaveCount(0);
  await expect(button(page, "Add passkey")).toBeFocused();

  api.credentials.answers.push(api.credentials.lose);
  await button(page, "Remove passkey MacBook").click();
  api.credentials.answers.push(unreachable);
  await button(page, "Check").click();
  await expect(alert(page)).toContainText("Can't reach the server");
  await button(page, "Check").click();
  await expect(changes(page)).toContainText("1 passkey removed");
  await expect(button(page, "Save changes")).toBeFocused();
  await button(page, "Save changes").click();
  await expect(page.getByText("Credentials saved")).toBeVisible();
  expect(api.credentials.saved.passkeys).toEqual([]);
});

test("a problem with saving shows beside the button", async ({ page, api }) => {
  api.unlock();
  await page.setViewportSize({ width: 1280, height: 600 });
  await open(page);
  await button(page, "Remove passkey MacBook").click();
  api.credentials.answers.push(unreachable);
  await button(page, "Save changes").click();
  await expect(alert(page)).toContainText("Can't reach the server");
  await page.mouse.wheel(0, -2000);
  await expect(alert(page)).toBeInViewport({ ratio: 1 });
  await expect(button(page, "Save changes")).toBeInViewport({ ratio: 1 });
});

test("credentials that were changed elsewhere", async ({ page, api }) => {
  api.unlock();
  await open(page);
  await button(page, "Remove passkey MacBook").click();
  api.credentials.answers.push(json("cu0011credentialschanged", 409));
  await button(page, "Save changes").click();
  await expect(alert(page)).toHaveText(
    "Your credentials were changed somewhere else, so your changes weren't saved. Start again.",
  );
  await button(page, "Start again").click();
  await expect(button(page, "Remove passkey MacBook")).toBeVisible();
});

test.describe("rules for the account", () => {
  test.beforeEach(({ api }) => api.unlock());

  test("without a POSIX account", async ({ page, api }) => {
    api.credentials.saved.sshkeys_state = "AccessDeny";
    api.credentials.saved.unixcred_state = "AccessDeny";
    await open(page);
    await expect(page.getByRole("heading", { level: 2 })).toHaveText([
      "Passkeys",
      "Password and authenticator",
      "Other",
    ]);
  });

  test("a password needs a second step", async ({ page, api }) => {
    api.credentials.needsMfa = true;
    await open(page);
    await button(page, "Remove authenticator Phone").click();
    await expect(page.getByText("Your account needs a second step.")).toBeVisible();
    await expect(button(page, "Save changes")).toBeDisabled();
  });

  test("nothing to sign in with", async ({ page, api }) => {
    api.credentials.saved.primary = null;
    await open(page);
    await button(page, "Remove passkey MacBook").click();
    await expect(page.getByText("Add at least one way to sign in before you save.")).toBeVisible();
    await expect(button(page, "Save changes")).toBeDisabled();
  });

  test("a password that is not allowed any more", async ({ page, api }) => {
    api.credentials.saved.primary_state = "DeleteOnly";
    await open(page);
    const password = section(page, "Password and authenticator");
    await expect(password).toContainText("The rules for your account no longer allow these.");
    await expect(password.getByRole("button")).toHaveText(["Remove"]);
    await button(page, "Remove password").click();
    await button(page, "Remove").click();
    await expect(password).toHaveCount(0);
  });

  test("only some passkeys", async ({ page, api }) => {
    Object.assign(api.credentials.saved, {
      passkeys: [],
      passkeys_state: "DeleteOnly",
      primary: null,
      primary_state: "PolicyDeny",
      attested_passkeys: [{ uuid: "1", tag: "Company key" }],
      attested_passkeys_state: "Modifiable",
      attested_passkeys_allowed_devices: ["Example Key 5", "Example Key 6"],
    });
    await Authenticator.create(page);
    await page.goto("/ui/credentials");
    const passkeys = section(page, "Approved passkeys");
    await expect(passkeys).toContainText(
      "Your account only accepts passkeys on these devices: Example Key 5, Example Key 6.",
    );
    await expect(section(page, "Passkeys")).toHaveCount(0);
    await button(page, "Add passkey").click();
    await field(page, "Name").fill("Second");
    await button(page, "Create passkey").click();
    await expect(passkeys).toContainText("Second");
    expect(api.credentials.changes[0]).toBe("attestedpasskeyinit");
  });

  test("rules that contradict each other", async ({ page, api }) => {
    api.credentials.saved.warnings = ["Unsatisfiable"];
    await open(page);
    await expect(alert(page)).toContainText("The rules for your account contradict each other");
  });

  test("a password that is managed elsewhere", async ({ page, api }) => {
    api.credentials.saved.primary = null;
    api.credentials.saved.primary_state = "PolicyDeny";
    api.credentials.saved.ext_cred_portal = { Some: "https://portal.example/" };
    await open(page);
    await expect(page.getByText("Your account is managed elsewhere")).toBeVisible();
    await expect(page.getByRole("link", { name: "Open the account portal" })).toHaveAttribute(
      "href",
      "https://portal.example/",
    );
    api.credentials.saved.ext_cred_portal = "Hidden";
    await page.reload();
    await expect(page.getByText("Your account is managed elsewhere")).toBeVisible();
    await expect(page.getByRole("link", { name: "Open the account portal" })).toHaveCount(0);
  });
});

test.describe("leaving", () => {
  test.beforeEach(({ api }) => api.unlock());

  test("without changes", async ({ page, api }) => {
    await open(page);
    await page.getByRole("link", { name: "Applications" }).click();
    await expectSignedIn(page);
    await expect.poll(() => api.credentials.requests.at(-1)?.action).toBe("_cancel");
  });

  test("with changes", async ({ page, api }) => {
    await open(page);
    await button(page, "Remove passkey MacBook").click();
    await expect(changes(page)).toBeVisible();
    await page.getByRole("link", { name: "Applications" }).click();
    await expect(dialog(page)).toHaveAccessibleName("Discard your changes?");
    await expect(button(page, "Keep editing")).toBeFocused();
    await page.keyboard.press("Enter");
    await expect(page).toHaveURL("/ui/credentials");
    await expect(changes(page)).toBeVisible();
    expect(api.credentials.requests.at(-1)?.action).toBe("_update");

    await page.getByRole("link", { name: "Applications" }).click();
    await dialog(page).getByRole("button", { name: "Discard" }).click();
    await expectSignedIn(page);
    await expect.poll(() => api.credentials.requests.at(-1)?.action).toBe("_cancel");
    expect(api.credentials.saved.passkeys).toHaveLength(1);
  });

  test("signing out with changes", async ({ page, api }) => {
    await open(page);
    await button(page, "Remove passkey MacBook").click();
    await expect(changes(page)).toBeVisible();
    await button(page, "Sign out").click();
    await expect(dialog(page)).toHaveAccessibleName("Discard your changes?");
    await button(page, "Keep editing").click();
    await expect(changes(page)).toBeVisible();

    await button(page, "Sign out").click();
    api.session = json({ state: "anonymous" });
    await dialog(page).getByRole("button", { name: "Discard" }).click();
    await expect(page.getByRole("heading", { level: 1 })).toHaveText("You're signed out");
    await expect.poll(() => api.credentials.requests.at(-1)?.action).toBe("_cancel");
  });

  test("before the server has answered the first change", async ({ page, api }) => {
    await open(page);
    const { promise, resolve } = Promise.withResolvers<void>();
    api.credentials.answers.push(async (route) => {
      await promise;
      await unreachable(route);
    });
    await button(page, "Remove passkey MacBook").click();
    await expect.poll(() => api.credentials.requests.at(-1)?.action).toBe("_update");
    await button(page, "Sign out").click();
    await expect(dialog(page)).toHaveAccessibleName("Discard your changes?");
    await button(page, "Keep editing").click();
    resolve();
  });

  test("the changes are saved before the user has decided", async ({ page, api }) => {
    await open(page);
    await button(page, "Remove passkey MacBook").click();
    const { promise, resolve } = Promise.withResolvers<void>();
    api.credentials.answers.push(async (route) => {
      await promise;
      await json(null)(route);
    });
    await button(page, "Save changes").click();
    await page.getByRole("link", { name: "Applications" }).click();
    await expect(dialog(page)).toHaveAccessibleName("Your changes are being saved");
    resolve();
    await expect(page.getByText("Credentials saved")).toBeVisible();
    await expect(dialog(page)).toHaveCount(0);
    await page.getByRole("link", { name: "Applications" }).click();
    await expectSignedIn(page);
  });

  test("while the changes are saved", async ({ page, api }) => {
    await open(page);
    await button(page, "Remove passkey MacBook").click();
    const { promise, resolve } = Promise.withResolvers<void>();
    api.credentials.answers.push(async (route) => {
      await promise;
      await json(null)(route);
    });
    await button(page, "Save changes").click();
    await expect(button(page, "Saving…")).toBeDisabled();
    await page.getByRole("link", { name: "Applications" }).click();
    await expect(dialog(page)).toHaveAccessibleName("Your changes are being saved");
    await button(page, "Stay").click();
    await page.getByRole("link", { name: "Applications" }).click();
    await button(page, "Leave").click();
    await expectSignedIn(page);
    resolve();
    expect(api.credentials.requests.map(({ action }) => action)).not.toContain("_cancel");
  });

  test("closing the page with changes", async ({ page }) => {
    await open(page);
    await button(page, "Remove passkey MacBook").click();
    await expect(changes(page)).toBeVisible();
    const asked = page.waitForEvent("dialog");
    const closed = page.close({ runBeforeUnload: true });
    const question = await asked;
    expect(question.type()).toBe("beforeunload");
    await question.dismiss();
    await closed;
  });

  test("discard and stay", async ({ page, api }) => {
    await open(page);
    await button(page, "Remove passkey MacBook").click();
    await button(page, "Discard").click();
    await expect(dialog(page)).toHaveAccessibleName("Discard your changes?");
    await dialog(page).getByRole("button", { name: "Discard" }).click();
    await expect(button(page, "Remove passkey MacBook")).toBeVisible();
    await expect(changes(page)).toHaveCount(0);
    await expect(dialog(page)).toHaveCount(0);
    expect(api.credentials.requests.map(({ action }) => action)).toContain("_cancel");
  });
});

test("the changes took too long", async ({ page, api }) => {
  await page.clock.install();
  api.unlock();
  await open(page);
  await button(page, "Remove passkey MacBook").click();
  await expect(changes(page)).toBeVisible();
  await button(page, "Add authenticator").click();
  await expect(field(page, "Name")).toBeFocused();
  api.credentials.expire();
  await page.clock.fastForward("15:02");
  await expect(alert(page)).toHaveText(
    "This took too long, so your changes weren't saved. Start again.",
  );
  await expect(dialog(page)).toHaveCount(0);
  await button(page, "Start again").click();
  await expect(button(page, "Remove passkey MacBook")).toBeVisible();
});

test("editing locks while there are changes", async ({ page, api }) => {
  api.unlock();
  await open(page);
  await button(page, "Remove passkey MacBook").click();
  api.lock();
  await page.evaluate(returnToPage);
  await expect(page.getByRole("banner")).toContainText("Unlock editing");
  // The credential session does not depend on it.
  await expect(changes(page)).toBeVisible();

  // What does not belong to it needs editing to be unlocked.
  await button(page, "Show code").click();
  await expect(dialog(page)).toHaveAccessibleName("Unlock editing");
  await unlock(page);
  await expect(dialog(page)).toHaveAccessibleName("Use another device");
  await expect(button(page, "Done")).toBeFocused();
  await button(page, "Done").click();
  await expect(changes(page)).toBeVisible();
});

test("use another device", async ({ page, api, baseURL }) => {
  api.unlock();
  await open(page);
  await button(page, "Show code").click();
  await expect(page.getByRole("img", { name: "QR code with the link" })).toBeVisible();
  await expect(dialog(page)).toContainText(`${baseURL}/ui/reset?token=${INTENT_CODE}`);
  await button(page, "Done").click();
  await expect(button(page, "Show code")).toBeFocused();
  await expect(page.getByRole("main")).not.toContainText(INTENT_CODE);
});

test("network password", async ({ page, api }) => {
  api.unlock();
  await open(page);
  await button(page, "Show network password").click();
  await expect(dialog(page)).toContainText("You don't have one yet.");
  await button(page, "Create").click();
  await expect(dialog(page)).toContainText(NETWORK_PASSWORD);
  await expect(dialog(page)).not.toContainText("The network password was replaced");

  api.lock();
  await page.evaluate(returnToPage);
  await button(page, "Replace").click();
  const unlocking = page.getByRole("dialog", { name: "Unlock editing" });
  await expect(unlocking).toBeVisible();
  await unlocking.getByLabel("Password").fill(PASSWORD);
  await unlocking.getByLabel("Authenticator code").fill(CODE);
  await unlocking.getByRole("button", { name: "Unlock", exact: true }).click();
  await expect(unlocking).toHaveCount(0);
  await expect(button(page, "Replace")).toBeFocused();
  // Only the user can decide this again.
  expect(api.credentials.network).toBe(NETWORK_PASSWORD);
  await button(page, "Replace").click();
  await expect(dialog(page)).toContainText(`${NETWORK_PASSWORD}-2`);
  await expect(dialog(page)).toContainText("The network password was replaced");
});

test("failure to begin, then success", async ({ page, api }) => {
  api.unlock();
  api.credentials.answers.push(json("accessdenied", 403));
  await page.goto("/ui/credentials");
  await expect(alert(page)).toBeVisible();
  await button(page, "Try again").click();
  await expect(section(page, "Passkeys")).toBeVisible();
});

for (const colorScheme of ["light", "dark"] as const) {
  test.describe(`accessibility in the ${colorScheme} theme`, () => {
    test.use({ colorScheme });

    test("pages", async ({ page, api }) => {
      await page.goto("/ui/credentials");
      await expect(page.getByText("Unlock editing to see your credentials")).toBeVisible();
      await checkAccessibility(page);

      api.unlock();
      api.credentials.needsMfa = true;
      api.credentials.saved.sshkeys = { ["x".repeat(60)]: SSH_KEY };
      api.credentials.saved.unixcred = { uuid: "synthetic", type_: "Password" };
      await open(page);
      await button(page, "Remove authenticator Phone").click();
      await expect(changes(page)).toBeVisible();
      await checkAccessibility(page);
    });

    test("dialogs", async ({ page, api }) => {
      api.unlock();
      api.credentials.network = NETWORK_PASSWORD;
      await open(page);
      for (const name of [
        "Add passkey",
        "Change password",
        "Remove password",
        "Add authenticator",
        "Create backup codes",
        "Add SSH key",
        "Show code",
        "Show network password",
      ]) {
        await button(page, name).click();
        await expect(dialog(page).getByText("Loading…")).toHaveCount(0);
        await expect(dialog(page)).toBeVisible();
        const submit = dialog(page).locator("[type=submit]");
        if ((await submit.count()) > 0) {
          await submit.click();
          await expect(alert(page).first()).toBeVisible();
        }
        await checkAccessibility(page);
        await page.keyboard.press("Escape");
        await expect(dialog(page)).toHaveCount(0);
      }
    });
  });
}
