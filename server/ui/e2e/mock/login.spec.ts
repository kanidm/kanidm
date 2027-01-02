import type { Page } from "@playwright/test";
import { Authenticator } from "../authenticator.ts";
import {
  ALICE,
  BACKUP_CODE,
  CODE,
  OPERATION_ID,
  PASSWORD,
  SITE,
  denied,
  expect,
  expectSignedIn,
  json,
  returnToPage,
  state,
  test,
  unreachable,
} from "./api.ts";
import { checkAccessibility } from "./accessibility.ts";

const heading = (page: Page) => page.getByRole("heading", { level: 1 });
const alert = (page: Page) => page.getByRole("alert");
const username = (page: Page) => page.getByLabel("Username");
const password = (page: Page) => page.getByLabel("Password", { exact: true });
const code = (page: Page) => page.getByLabel("Authenticator code");
const waiting = (page: Page) => page.getByRole("status");
const button = (page: Page, name: string) => page.getByRole("button", { name, exact: true });

/** Submit the username with the keyboard. */
async function begin(page: Page, name = "alice") {
  await expect(username(page)).toBeFocused();
  await username(page).fill(name);
  await page.keyboard.press("Enter");
}

test.beforeEach(({ api }) => {
  api.session = json({ state: "anonymous" });
});

test("password and code, with the keyboard only", async ({ page, api }) => {
  await page.goto("/ui/login");
  await expect(heading(page)).toHaveText("Sign in to Example");
  await expect(page).toHaveTitle("Sign in to \u2068Example\u2069 – \u2068Example\u2069");
  await expect(username(page)).toHaveAttribute("autocomplete", "username");
  await begin(page);

  await expect(page.getByText("as alice")).toBeVisible();
  await expect(button(page, "Use a passkey")).toBeFocused();
  await page.keyboard.press("Tab");
  await expect(button(page, "Use password and code")).toBeFocused();
  await page.keyboard.press("Enter");

  await expect(password(page)).toBeFocused();
  await expect(password(page)).toHaveAttribute("autocomplete", "current-password");
  await expect(code(page)).toHaveAttribute("autocomplete", "one-time-code");
  await expect(button(page, "Use another method")).toBeVisible();
  await page.keyboard.type(PASSWORD);
  await page.keyboard.press("Tab");
  await expect(code(page)).toBeFocused();
  await page.keyboard.type("012 345");
  await page.keyboard.press("Enter");

  await expectSignedIn(page);
  await expect(heading(page)).toBeFocused();
  expect(api.login.requests).toEqual([
    { step: { init2: { username: "alice", issue: "cookie", privileged: false } } },
    { step: { begin: "passwordmfa" } },
    { step: { cred: { totp: Number(CODE) } } },
    { step: { cred: { password: PASSWORD } } },
  ]);
  expect(api.login.queries[0]).toBe("?return_to=%2Fui");
});

test("password only", async ({ page, api }) => {
  api.login.methods = ["password"];
  await page.goto("/ui/login");
  await begin(page);
  await expect(password(page)).toBeFocused();
  await expect(code(page)).toHaveCount(0);
  await expect(button(page, "Use another method")).toHaveCount(0);
  await password(page).fill(PASSWORD);
  await button(page, "Sign in").click();
  await expectSignedIn(page);
});

test("password and backup code", async ({ page, api }) => {
  api.login.methods = ["passwordmfa", "passwordbackupcode"];
  await page.goto("/ui/login");
  await begin(page);
  await button(page, "Use password and code").click();
  await code(page).fill(CODE);
  await button(page, "Use another method").click();
  await button(page, "Use password and backup code").click();
  const backupCode = page.getByLabel("Backup code");
  await expect(password(page)).toBeFocused();
  await expect(backupCode).toHaveValue("");
  await password(page).fill(PASSWORD);
  await page.keyboard.press("Tab");
  await expect(backupCode).toBeFocused();
  await backupCode.fill("wrong");
  await page.keyboard.press("Enter");
  await expect(alert(page)).toHaveText(
    "The password or backup code is wrong. Each backup code works only once.",
  );
  await expect(password(page)).toHaveValue("");
  await expect(backupCode).toHaveValue("");
  await expect(password(page)).toBeFocused();
  await password(page).fill(PASSWORD);
  await backupCode.fill(BACKUP_CODE);
  await page.keyboard.press("Enter");
  await expectSignedIn(page);
});

test("passkey", async ({ page, api }) => {
  const authenticator = await Authenticator.create(page);
  api.login.keyId = await authenticator.addKey();
  await page.goto("/ui/login");
  await begin(page);
  await button(page, "Use a passkey").click();
  await expectSignedIn(page);
  expect(api.login.requests).toHaveLength(3);
});

test("security key and password", async ({ page, api }) => {
  const authenticator = await Authenticator.create(page);
  api.login.keyId = await authenticator.addKey();
  api.login.methods = ["passwordsecuritykey", "passwordbackupcode"];
  await page.goto("/ui/login");
  await begin(page);
  const useKey = button(page, "Use password and security key");
  await useKey.click();
  await expect(password(page)).toBeFocused();
  await expect(password(page)).toHaveAccessibleDescription(
    "Security key accepted. Now enter your password.",
  );
  await password(page).fill("wrong");
  await page.keyboard.press("Enter");

  // Both are needed again.
  await expect(alert(page)).toHaveText(
    "The password is wrong. Start again with your security key.",
  );
  await expect(useKey).toBeFocused();
  await page.keyboard.press("Enter");
  await password(page).fill(PASSWORD);
  await page.keyboard.press("Enter");
  await expectSignedIn(page);
});

test("waiting for a security key, the only method", async ({ page, api }) => {
  const authenticator = await Authenticator.create(page);
  api.login.keyId = await authenticator.addKey();
  api.login.methods = ["passwordsecuritykey"];
  await authenticator.setPresent(false);
  await page.goto("/ui/login");
  await begin(page);
  await expect(waiting(page)).toContainText("Waiting for your security key");
  await button(page, "Cancel").click();
  await expect(alert(page)).toHaveText("Your security key wasn't used. Try again.");
  await expect(button(page, "Use password and security key")).toBeFocused();

  await authenticator.setPresent(true);
  await page.keyboard.press("Enter");
  await expect(password(page)).toBeFocused();
  await expect(button(page, "Use another method")).toHaveCount(0);
});

test("waiting for a passkey, and choosing another method", async ({ page, api }) => {
  const authenticator = await Authenticator.create(page);
  api.login.keyId = await authenticator.addKey();
  await authenticator.setPresent(false);
  await page.goto("/ui/login");
  await begin(page);
  await button(page, "Use a passkey").click();
  await expect(waiting(page)).toBeFocused();
  await expect(waiting(page)).toHaveText(
    "Waiting for your passkeyFollow the steps your browser shows.",
  );

  await page.keyboard.press("Tab");
  await expect(button(page, "Cancel")).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(alert(page)).toHaveText(
    "Your passkey wasn't used. Try again, or use another method.",
  );
  await expect(button(page, "Use a passkey")).toBeFocused();
  await button(page, "Use password and code").click();
  await password(page).fill(PASSWORD);
  await code(page).fill(CODE);

  // The earlier request no longer has any effect.
  await authenticator.setPresent(true);
  await page.keyboard.press("Enter");
  await expectSignedIn(page);
  expect(JSON.stringify(api.login.requests)).not.toContain("rawId");
});

test("leaving while waiting for a passkey", async ({ page, api }) => {
  const authenticator = await Authenticator.create(page);
  api.login.keyId = await authenticator.addKey();
  await authenticator.setPresent(false);
  await page.goto("/ui/login");
  await begin(page);
  await button(page, "Use a passkey").click();
  await expect(waiting(page)).toBeFocused();
  await button(page, "Not you?").click();
  await expect(username(page)).toBeFocused();
  await expect(username(page)).toHaveValue("alice");
  await expect(alert(page)).toHaveCount(0);
  await authenticator.setPresent(true);
  await expect(heading(page)).toHaveText("Sign in to Example");
  expect(api.login.requests).toHaveLength(2);
});

test("passkey that is cancelled in the browser, then tried again", async ({ page, api }) => {
  const authenticator = await Authenticator.create(page);
  api.login.keyId = await authenticator.addKey();
  await authenticator.setVerified(false);
  await page.goto("/ui/login");
  await begin(page);
  await button(page, "Use a passkey").click();
  await expect(alert(page)).toHaveText(
    "Your passkey wasn't used. Try again, or use another method.",
  );
  await expect(button(page, "Use a passkey")).toBeFocused();
  // Nothing was tried again.
  expect(api.login.requests).toHaveLength(2);
  await authenticator.setVerified(true);
  await page.keyboard.press("Enter");
  await expectSignedIn(page);
});

test("browser without passkeys", async ({ page }) => {
  await page.addInitScript(() => Reflect.deleteProperty(window, "PublicKeyCredential"));
  await page.goto("/ui/login");
  await begin(page);
  await button(page, "Use a passkey").click();
  await expect(alert(page)).toHaveText(
    "This browser can't use passkeys. Use another method, or another browser.",
  );
  await expect(button(page, "Use a passkey")).toBeFocused();
});

test("passkey that the server does not accept", async ({ page, api }) => {
  const authenticator = await Authenticator.create(page);
  api.login.keyId = await authenticator.addKey();
  await page.goto("/ui/login");
  await begin(page);
  await expect(button(page, "Use a passkey")).toBeVisible();
  api.login.answers.push(
    state({
      continue: [
        {
          passkey: {
            publicKey: {
              challenge: "AAAA",
              rpId: "localhost",
              allowCredentials: [{ type: "public-key", id: api.login.keyId }],
              userVerification: "required",
            },
          },
        },
      ],
    }),
    denied("invalid webauthn authentication"),
  );
  await button(page, "Use a passkey").click();
  await expect(alert(page)).toHaveText(
    "Your passkey wasn't accepted. Try again, or use another method.",
  );
  await button(page, "Use a passkey").click();
  await expectSignedIn(page);
});

test("external provider", async ({ page, api, problems }) => {
  api.login.methods = ["oauth2trust"];
  const location = "https://provider.example/authorise?state=synthetic";
  await page.route("https://provider.example/**", (route) =>
    route.fulfill({ contentType: "text/html", body: "<h1>Provider</h1>" }),
  );
  await page.goto("/ui/login?return_to=/ui/credentials");
  await expect(username(page)).toBeVisible();
  api.login.answers.push(state({ choose: ["oauth2trust"] }), state({ external: { location } }));
  await begin(page);
  await expect(page).toHaveURL(location);
  expect(api.login.queries[0]).toBe("?return_to=%2Fui%2Fcredentials");
  expect(problems).toEqual(["Request to another origin: https://provider.example"]);
  problems.length = 0;

  await page.goBack();
  await expect(username(page)).toBeVisible();
});

for (const location of ["javascript:document.title='x'", "http://provider.example/"]) {
  test(`external provider at ${location}`, async ({ page, api }) => {
    await page.goto("/ui/login");
    api.login.answers.push(state({ choose: ["oauth2trust"] }), state({ external: { location } }));
    await begin(page);
    await expect(alert(page)).toContainText("doesn't understand");
    await expect(page).toHaveURL("/ui/login");
  });
}

test("wrong code, then wrong password", async ({ page, api }) => {
  await page.goto("/ui/login");
  await begin(page);
  await button(page, "Use password and code").click();
  for (const values of [
    ["999999", PASSWORD],
    [CODE, "wrong"],
  ] as const) {
    api.login.requests.length = 0;
    await password(page).fill(values[1]);
    await code(page).fill(values[0]);
    await page.keyboard.press("Enter");
    // It looks the same in both cases.
    const text = "The password or code is wrong. Check both, then try again.";
    await expect(alert(page)).toHaveText(text);
    for (const field of [code(page), password(page)]) {
      await expect(field).toHaveValue("");
      await expect(field).toHaveAccessibleDescription(text);
      await expect(field).not.toHaveAttribute("aria-invalid");
    }
    await expect(password(page)).toBeFocused();
    // Nothing was tried again.
    const credentials = api.login.requests.filter((body) => JSON.stringify(body).includes("cred"));
    expect(credentials).toHaveLength(values[0] === CODE ? 2 : 1);
  }

  await password(page).fill(PASSWORD);
  await code(page).fill(CODE);
  await page.keyboard.press("Enter");
  await expectSignedIn(page);
});

test("missing values", async ({ page, api }) => {
  await page.goto("/ui/login");
  await begin(page, "  ");
  await expect(username(page)).toHaveAccessibleDescription("Enter your username.");
  await expect(username(page)).toBeFocused();
  expect(api.login.requests).toEqual([]);
  await begin(page);
  await button(page, "Use password and code").click();
  await button(page, "Sign in").click();
  await expect(alert(page)).toHaveText([/^Enter your password/, /^Enter the code/]);
  await expect(password(page)).toHaveAccessibleDescription("Enter your password.");
  await expect(code(page)).toHaveAccessibleDescription(/^Enter the code/);
  await expect(password(page)).toBeFocused();
  // What is valid stays.
  await code(page).fill(CODE);
  await page.keyboard.press("Enter");
  await expect(password(page)).toBeFocused();
  await expect(alert(page)).toHaveCount(1);
  await expect(code(page)).toHaveValue(CODE);
  await password(page).fill(PASSWORD);
  await code(page).fill("");
  await password(page).press("Enter");
  await expect(code(page)).toBeFocused();
  await expect(alert(page)).toHaveText(/^Enter the code/);
  await expect(password(page)).toHaveValue(PASSWORD);
  expect(api.login.requests).toHaveLength(2);
});

test("unknown username", async ({ page }) => {
  await page.goto("/ui/login");
  await begin(page, "nobody");
  await expect(username(page)).toHaveAccessibleDescription(
    "Username not found. Check it, then try again.",
  );
  await expect(username(page)).toBeFocused();
  await expect(alert(page)).toHaveCount(1);
  await begin(page);
  await expect(button(page, "Use a passkey")).toBeFocused();
});

test("signing in with an email address", async ({ page, api }) => {
  api.site = json({ ...SITE, email_login_enabled: true });
  await page.goto("/ui/login");
  const entry = page.getByLabel("Username or email address", { exact: true });
  await expect(entry).toHaveAttribute("autocomplete", "username");
  await checkAccessibility(page);

  await button(page, "Continue").click();
  await expect(entry).toHaveAccessibleDescription("Enter your username or email address.");
  await begin(page, "nobody@mail.example");
  await expect(entry).toHaveAccessibleDescription(
    "Username or email address not found. Check it, then try again.",
  );
  await expect(entry).toHaveValue("nobody@mail.example");

  // The page shows what was entered, as it doesn't know the username.
  api.login.answers.push(state({ choose: api.login.methods }));
  await begin(page, "Alice@mail.example");
  await expect(page.getByText("as Alice@mail.example")).toBeVisible();
  await button(page, "Not you?").click();
  await expect(entry).toHaveValue("Alice@mail.example");
});

test("signing in with an email address is off", async ({ page }) => {
  await page.goto("/ui/login");
  await expect(page.getByLabel("Username", { exact: true })).toBeVisible();
  await button(page, "Continue").click();
  await expect(username(page)).toHaveAccessibleDescription("Enter your username.");
  await begin(page, "alice@mail.example");
  await expect(username(page)).toHaveAccessibleDescription(
    "Username not found. Check it, then try again.",
  );
});

test("the setting changes while the page is open", async ({ page, api }) => {
  await page.goto("/ui/login");
  await expect(page.getByLabel("Username", { exact: true })).toBeVisible();
  await username(page).fill("alice@mail.example");
  api.site = json({ ...SITE, email_login_enabled: true });
  await page.evaluate(returnToPage);
  await expect(page.getByLabel("Username or email address", { exact: true })).toHaveValue(
    "alice@mail.example",
  );

  // The page also finds out when the server doesn't know what was entered.
  api.site = json(SITE);
  await page.keyboard.press("Enter");
  await expect(page.getByLabel("Username", { exact: true })).toHaveAccessibleDescription(
    "Username not found. Check it, then try again.",
  );
});

for (const [reason, text] of [
  ["invalid credential state", /^This account has no way to sign in yet\./],
  ["something new", /^The server didn't accept this\./],
] as const) {
  test(`denied before choosing a method: ${reason}`, async ({ page, api }) => {
    await page.goto("/ui/login");
    api.login.answers.push(denied(reason));
    await begin(page);
    await expect(alert(page)).toContainText(text);
    await expect(username(page)).toHaveAccessibleDescription(text);
    await expect(username(page)).toBeFocused();
  });
}

for (const reason of ["Account is temporarily locked", "Credential is temporarily locked"]) {
  test(`too many attempts: ${reason}`, async ({ page, api }) => {
    api.login.methods = ["password"];
    await page.goto("/ui/login");
    await begin(page);
    await expect(password(page)).toBeFocused();
    api.login.answers.push(denied(reason));
    await password(page).fill(PASSWORD);
    await page.keyboard.press("Enter");
    await expect(alert(page)).toHaveText(
      "Too many failed attempts. Wait a moment, then try again.",
    );
    await expect(password(page)).toBeFocused();
    await expect(password(page)).toHaveValue("");
  });
}

test("account that is not active", async ({ page, api }) => {
  await page.goto("/ui/login");
  api.login.answers.push(denied("account expired"));
  await begin(page);
  await expect(heading(page)).toHaveText("This account isn't active");
  await expect(heading(page)).toBeFocused();
  await expect(page).toHaveTitle("This account isn't active – \u2068Example\u2069");
  await expect(page.getByText("It may have expired, or not started yet.")).toBeVisible();
  await button(page, "Use another account").click();
  await expect(username(page)).toBeFocused();
  await expect(alert(page)).toHaveCount(0);
});

test("method that is no longer allowed", async ({ page, api }) => {
  const authenticator = await Authenticator.create(page);
  api.login.keyId = await authenticator.addKey();
  const policy = "the credential no longer meets account policy requirements";
  await page.goto("/ui/login");
  await begin(page);
  await expect(button(page, "Use a passkey")).toBeFocused();
  api.login.answers.push(denied(policy));
  await page.keyboard.press("Enter");
  await expect(heading(page)).toHaveText("This method is no longer allowed");
  await expect(page.getByText("Use another method, or ask your administrator")).toBeVisible();
  await button(page, "Use another method").click();
  await expect(page.getByText("as alice")).toBeVisible();
  await expect(button(page, "Use a passkey")).toBeFocused();
  await expect(alert(page)).toHaveCount(0);

  // There is no other method to offer.
  await button(page, "Not you?").click();
  api.login.answers.push(state({ choose: ["passkey"] }), denied(policy));
  await begin(page);
  await expect(heading(page)).toHaveText("This method is no longer allowed");
  await expect(button(page, "Use another method")).toHaveCount(0);
  await button(page, "Back to sign in").click();
  await expect(username(page)).toBeFocused();
});

test("password that must be replaced", async ({ page, api }) => {
  api.login.methods = ["password"];
  await page.goto("/ui/login");
  await begin(page);
  await expect(password(page)).toBeFocused();
  api.login.answers.push(denied("password is in badlist"));
  await password(page).fill(PASSWORD);
  await page.keyboard.press("Enter");
  await expect(heading(page)).toHaveText("Your password must be replaced");
  await expect(heading(page)).toBeFocused();
  await button(page, "Back to sign in").click();
  await expect(username(page)).toBeFocused();
  await expect(username(page)).toHaveValue("alice");
});

test("account with no supported method", async ({ page, api }) => {
  api.login.methods = ["anonymous"];
  await page.goto("/ui/login");
  await begin(page);
  await expect(alert(page)).toContainText("This account can't sign in here.");
});

test("interrupted sign-in", async ({ page, api }) => {
  await page.goto("/ui/login");
  await begin(page);
  await button(page, "Use password and code").click();
  await expect(password(page)).toBeFocused();
  api.login.answers.push(json("invalidsessionstate", 500));
  await password(page).fill(PASSWORD);
  await code(page).fill(CODE);
  await page.keyboard.press("Enter");
  await expect(alert(page)).toHaveText("Signing in took too long. Start again.");
  await expect(username(page)).toBeFocused();
  await expect(username(page)).toHaveValue("alice");
  await page.keyboard.press("Enter");
  await button(page, "Use password and code").click();
  await password(page).fill(PASSWORD);
  await code(page).fill(CODE);
  await page.keyboard.press("Enter");
  await expectSignedIn(page);
});

test("server error and unexpected answer", async ({ page, api }) => {
  await page.goto("/ui/login");
  api.login.answers.push(json("invalidstate", 500), state({ future: "" }));
  await begin(page);
  await expect(alert(page)).toContainText("give your administrator this operation ID");
  await expect(alert(page)).toContainText(OPERATION_ID);
  await begin(page);
  await expect(alert(page)).toContainText("doesn't understand");
});

test("answer that is lost", async ({ page, api }) => {
  api.login.methods = ["password"];
  await page.goto("/ui/login");
  await begin(page);
  await expect(password(page)).toBeFocused();
  api.login.answers.push(unreachable);
  await password(page).fill(PASSWORD);
  await page.keyboard.press("Enter");
  await expect(alert(page)).toHaveText(
    "Can't reach the server. Check your connection, then try again.",
  );
  await expect(password(page)).toHaveValue("");
  await expect(password(page)).toBeFocused();
  expect(api.login.requests).toHaveLength(3);

  // The server can sign the user in even though its answer is lost.
  api.login.answers.push(
    state({ choose: ["password"] }),
    state({ continue: ["password"] }),
    async (route) => {
      api.session = json(ALICE);
      await unreachable(route);
    },
  );
  await password(page).fill(PASSWORD);
  await page.keyboard.press("Enter");
  await expectSignedIn(page);
});

test("success without a session", async ({ page, api }) => {
  api.login.methods = ["password"];
  await page.goto("/ui/login");
  await begin(page);
  await expect(password(page)).toBeFocused();
  api.login.answers.push(state({ success: "" }));
  await password(page).fill(PASSWORD);
  await page.keyboard.press("Enter");
  await expect(alert(page)).toContainText("there is no session");
  await expect(heading(page)).toHaveText("Sign in to Example");
});

test("submitting twice", async ({ page, api }) => {
  api.login.methods = ["password"];
  await page.goto("/ui/login");
  await begin(page);
  await password(page).fill(PASSWORD);
  const { promise, resolve } = Promise.withResolvers<void>();
  api.login.answers.push(async (route) => {
    await promise;
    api.session = json(ALICE);
    await state({ success: "" })(route);
  });
  await page.keyboard.press("Enter");
  await expect(button(page, "Signing in…")).toBeDisabled();
  await expect(button(page, "Not you?")).toBeDisabled();
  await page.keyboard.press("Enter");
  await button(page, "Signing in…").click({ force: true });
  resolve();
  await expectSignedIn(page);
  expect(api.login.requests).toHaveLength(3);
});

test("passwords and codes are not kept", async ({ page, api }) => {
  const logs: string[] = [];
  page.on("console", (message) => logs.push(message.text()));
  await page.goto("/ui/login?return_to=/ui/credentials");
  await begin(page);
  await button(page, "Use password and code").click();
  api.login.answers.push(json("invalidstate", 500));
  await password(page).fill(PASSWORD);
  await code(page).fill(CODE);
  await page.keyboard.press("Enter");
  await expect(alert(page)).toContainText(OPERATION_ID);
  await password(page).fill(PASSWORD);
  await code(page).fill(CODE);
  await page.keyboard.press("Enter");
  await expect(heading(page)).toHaveText("Credentials");
  const kept = await page.evaluate(() =>
    JSON.stringify([
      location.href,
      history.state,
      document.cookie,
      Object.entries(localStorage),
      Object.entries(sessionStorage),
      document.documentElement.outerHTML,
    ]),
  );
  for (const text of [kept, logs.join()]) {
    expect(text).not.toContain(PASSWORD);
    expect(text).not.toContain(CODE);
  }
});

test.describe("return destination", () => {
  async function signIn(page: Page) {
    await begin(page);
    await button(page, "Use password and code").click();
    await password(page).fill(PASSWORD);
    await code(page).fill(CODE);
    await page.keyboard.press("Enter");
  }

  test("a page that needs a session", async ({ page, api }) => {
    await page.goto("/ui/credentials");
    await expect(page).toHaveURL("/ui/login?return_to=%2Fui%2Fcredentials");
    await signIn(page);
    await expect(heading(page)).toHaveText("Credentials");
    await expect(page).toHaveURL("/ui/credentials");
    expect(api.login.queries[0]).toBe("?return_to=%2Fui%2Fcredentials");

    // The login page is not in the history.
    await page.goBack();
    await expect(page).toHaveURL("about:blank");
  });

  test("a page whose session ended", async ({ page, api }) => {
    api.session = json(ALICE);
    await page.goto("/ui/credentials");
    await expect(heading(page)).toHaveText("Credentials");
    api.session = json({ state: "expired" });
    await page.evaluate(returnToPage);
    await expect(heading(page)).toHaveText("Your session has ended");
    await page.getByRole("link", { name: "Sign in" }).click();
    await signIn(page);
    await expect(heading(page)).toHaveText("Credentials");
  });

  for (const address of [
    "https://evil.example/ui",
    "//evil.example/ui",
    "/\\evil.example/ui",
    "/v1/logout",
    "/ui/../v1/logout",
    "/ui/login",
    "javascript:alert(1)",
  ]) {
    test(`not ${address}`, async ({ page }) => {
      await page.goto(`/ui/login?return_to=${encodeURIComponent(address)}`);
      await signIn(page);
      await expectSignedIn(page);
      await expect(page).toHaveURL(/:\d+\/ui\/?$/);
    });
  }

  test("already signed in", async ({ page, api }) => {
    api.session = json(ALICE);
    await page.goto("/ui/login?return_to=/ui/credentials");
    await expect(heading(page)).toHaveText("Credentials");
    await page.goto("/ui/login");
    await expectSignedIn(page);
  });

  test("signed in from another tab", async ({ page, api }) => {
    await page.goto("/ui/login?return_to=/ui/credentials");
    await begin(page);
    await expect(button(page, "Use a passkey")).toBeVisible();
    api.session = json(ALICE);
    await page.evaluate(returnToPage);
    await expect(heading(page)).toHaveText("Credentials");
  });
});

test.describe("external provider that failed", () => {
  const address = `/ui/login/external-failed?opid=${OPERATION_ID}`;

  test("without a session", async ({ page }) => {
    await page.goto(address);
    await expect(heading(page)).toHaveText("Signing in didn't finish");
    await expect(page.getByRole("main")).toContainText(
      "If you came from an application, go back to it and sign in again.",
    );
    await expect(page.getByText(OPERATION_ID)).toBeVisible();
    await page.getByRole("link", { name: "Try again" }).click();
    await expect(username(page)).toBeFocused();
    await expect(page).toHaveURL("/ui/login");
  });

  test("with a session", async ({ page, api }) => {
    api.session = json(ALICE);
    await page.goto(address);
    await expect(heading(page)).toHaveText("Signing in didn't finish");
    await expect(page.getByText(OPERATION_ID)).toBeVisible();
    await expect(page.getByRole("link", { name: "Try again" })).toHaveCount(0);
    await page.getByRole("link", { name: "Go to applications" }).click();
    await expectSignedIn(page);
  });

  for (const opid of ["Call 555-0100", "<b>x</b>", `${OPERATION_ID}0`, "1", ""]) {
    test(`with the operation ID ${JSON.stringify(opid)}`, async ({ page }) => {
      await page.goto(`/ui/login/external-failed?opid=${encodeURIComponent(opid)}`);
      await expect(heading(page)).toHaveText("Signing in didn't finish");
      await expect(page.getByText("operation ID")).toHaveCount(0);
      await expect(page.getByRole("main")).not.toContainText("555-0100");
    });
  }
});

for (const colorScheme of ["light", "dark"] as const) {
  test.describe(`accessibility in the ${colorScheme} theme`, () => {
    test.use({ colorScheme });

    test("username", async ({ page }) => {
      await page.goto("/ui/login");
      await begin(page, "nobody");
      await expect(alert(page)).toBeVisible();
      await checkAccessibility(page);
    });

    test("methods", async ({ page, api }) => {
      api.login.methods = [
        "passkey",
        "passwordsecuritykey",
        "passwordmfa",
        "passwordbackupcode",
        "oauth2trust",
      ];
      await page.goto("/ui/login");
      await username(page).fill("alice");
      await page.keyboard.press("Enter");
      await expect(button(page, "Use your login provider")).toBeVisible();
      await checkAccessibility(page);
    });

    test("code and password", async ({ page }) => {
      await page.goto("/ui/login");
      await begin(page);
      await button(page, "Use password and code").click();
      await checkAccessibility(page);
      await button(page, "Sign in").click();
      await expect(alert(page)).toHaveCount(2);
      await checkAccessibility(page);
    });

    test("passkey", async ({ page }) => {
      await Authenticator.create(page);
      await page.addInitScript(() => {
        navigator.credentials.get = async () => {
          throw new DOMException("", "NotAllowedError");
        };
      });
      await page.goto("/ui/login");
      await begin(page);
      await button(page, "Use a passkey").click();
      await expect(alert(page)).toBeVisible();
      await checkAccessibility(page);
    });

    test("waiting for a passkey", async ({ page }) => {
      await page.addInitScript(() => {
        navigator.credentials.get = () => new Promise(() => {});
      });
      await page.goto("/ui/login");
      await begin(page);
      await button(page, "Use a passkey").click();
      await expect(waiting(page)).toBeFocused();
      await checkAccessibility(page);
    });

    test("wrong code or password", async ({ page }) => {
      await page.goto("/ui/login");
      await begin(page);
      await button(page, "Use password and code").click();
      await password(page).fill("wrong");
      await code(page).fill(CODE);
      await page.keyboard.press("Enter");
      await expect(alert(page)).toBeVisible();
      await checkAccessibility(page);
    });

    test("method that is no longer allowed", async ({ page, api }) => {
      await page.goto("/ui/login");
      api.login.answers.push(denied("the credential no longer meets account policy requirements"));
      await begin(page);
      await expect(button(page, "Back to sign in")).toBeVisible();
      await checkAccessibility(page);
    });

    test("going to an external provider", async ({ page, api, problems }) => {
      const location = "https://provider.example/authorise";
      // The browser stays on the page after an answer without content.
      await page.route(location, (route) => route.fulfill({ status: 204 }));
      await page.goto("/ui/login");
      api.login.answers.push(state({ choose: ["oauth2trust"] }), state({ external: { location } }));
      await begin(page);
      await expect(page.getByRole("main")).toHaveText("Taking you to your login provider…");
      await checkAccessibility(page);
      expect(problems).toEqual(["Request to another origin: https://provider.example"]);
      problems.length = 0;
    });

    test("external provider that failed", async ({ page }) => {
      await page.goto(`/ui/login/external-failed?opid=${OPERATION_ID}`);
      await expect(heading(page)).toBeVisible();
      await checkAccessibility(page);
    });
  });
}
