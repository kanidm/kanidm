import type { APIRequestContext, Page } from "@playwright/test";
import { createHash, randomBytes } from "node:crypto";
import * as v from "valibot";
import type { Application } from "../../dev/accounts.ts";
import {
  CONTENT_SECURITY_POLICY,
  LOCK_PORT,
  SERVER_ORIGIN,
  type Login,
} from "../../dev/settings.ts";
import { expect, test as base, uniqueName } from "../kanidmd/accounts.ts";
import { button, enterUsername, field, heading } from "../kanidmd/pages.ts";
import { checkAccessibility } from "../mock/accessibility.ts";

/**
 * Applications that only know the issuer, with the pages that kanidmd serves itself. Until cutover
 * those are only the pages of this client that they need, and every other page is of the older UI.
 */

const SERVICE = "Project directory";
const LABEL = "Synthetic client";
const SCOPE = "read";
/** Playwright answers for both applications. The development kanidmd reserves this port. */
const NATIVE = `http://127.0.0.1:${LOCK_PORT}/callback`;
const MANUAL = `https://127.0.0.1:${LOCK_PORT}/callback`;

const METADATA = v.object({
  issuer: v.string(),
  registration_endpoint: v.string(),
  authorization_endpoint: v.string(),
  token_endpoint: v.string(),
  authorization_response_iss_parameter_supported: v.literal(true),
});
type Metadata = v.InferOutput<typeof METADATA>;

interface Fixtures {
  person: Login;
  /** This has a client of its own, and lets applications register themselves. */
  app: Application;
  metadata: Metadata;
}

const test = base.extend<Fixtures>({
  person: async ({ accounts }, run) =>
    run(await accounts.createWithPassword(uniqueName(), "Synthetic Person")),
  app: async ({ accounts, person }, run) => {
    const name = `app_${randomBytes(6).toString("hex")}`;
    const app = { name, displayName: SERVICE, address: MANUAL };
    await accounts.addApplication(app, person, [SCOPE], "public");
    await accounts.enableRegistration(app, person, [SCOPE]);
    await run(app);
  },
  metadata: async ({ app, request }, run) => {
    const path = `/oauth2/openid/${app.name}`;
    const [openid, oauth2] = await Promise.all(
      [
        `${path}/.well-known/openid-configuration`,
        `/.well-known/oauth-authorization-server${path}`,
      ].map(async (address) => {
        const response = await request.get(address);
        expect(response.status()).toBe(200);
        return v.parse(METADATA, await response.json());
      }),
    );
    if (!openid) throw new Error("Missing metadata");
    expect(oauth2).toEqual(openid);
    await run(openid);
  },
});

async function register(request: APIRequestContext, metadata: Metadata): Promise<string> {
  const response = await request.post(metadata.registration_endpoint, {
    data: { redirect_uris: [NATIVE], scope: SCOPE, client_name: LABEL },
  });
  expect(response.status()).toBe(201);
  const { client_id } = v.parse(v.object({ client_id: v.string() }), await response.json());
  expect(client_id).toMatch(/^dcr~/);
  return client_id;
}

function authorisation({ authorization_endpoint }: Metadata, client: string, callback: string) {
  const verifier = randomBytes(32).toString("base64url");
  const state = randomBytes(16).toString("hex");
  const address = new URL(authorization_endpoint);
  address.search = new URLSearchParams({
    response_type: "code",
    client_id: client,
    redirect_uri: callback,
    scope: SCOPE,
    state,
    code_challenge: createHash("sha256").update(verifier).digest("base64url"),
    code_challenge_method: "S256",
  }).toString();
  return { address: address.href, client, callback, state, verifier };
}
type Authorisation = ReturnType<typeof authorisation>;

/** Open an address that leads to a page of this client. */
async function openClient(page: Page, address: string, pathname: string) {
  const response = await page.goto(address);
  expect(new URL(page.url()).pathname).toBe(pathname);
  expect(response?.status()).toBe(200);
  expect(response?.headers()).toMatchObject({
    "content-security-policy": CONTENT_SECURITY_POLICY,
    "cache-control": expect.stringContaining("no-store"),
  });
}

/** Begin without a session, and sign in on the page that opens. */
async function signInToConsent(page: Page, address: string, { username, password }: Login) {
  await page.route(`${NATIVE}?*`, (route) =>
    route.fulfill({ contentType: "text/html", body: "<h1>Callback</h1>" }),
  );
  await openClient(page, address, "/ui/authorise");
  await enterUsername(page, username);
  await field(page, "Password").fill(password);
  await button(page, "Sign in").click();
  await expect(heading(page)).toHaveText(`Allow an unverified app to access ${SERVICE}?`);
  const main = page.getByRole("main");
  await expect(main).toContainText(username);
  await expect(main.getByText(LABEL, { exact: true })).toBeVisible();
  await expect(main).toContainText("The app chose this name itself, and nobody has checked it.");
  await expect(main.getByText(SCOPE, { exact: true })).toBeVisible();
}

/** The answer to the application. The whole address has a code, so it must not be in a failure. */
function answerIn(address: string, { callback, state }: Authorisation, { issuer }: Metadata) {
  const { origin, pathname, searchParams } = new URL(address);
  expect(origin + pathname).toBe(callback);
  expect(searchParams.getAll("state")).toEqual([state]);
  expect(searchParams.getAll("iss")).toEqual([issuer]);
  return { code: searchParams.get("code"), error: searchParams.get("error") };
}

/** Exchange the code, without a token in any failure. */
async function expectTokens(
  request: APIRequestContext,
  metadata: Metadata,
  { client, callback, verifier }: Authorisation,
  code: string | null,
) {
  if (!code) throw new Error("Missing authorisation code");
  const response = await request.post(metadata.token_endpoint, {
    form: {
      grant_type: "authorization_code",
      client_id: client,
      code,
      redirect_uri: callback,
      code_verifier: verifier,
    },
  });
  expect(response.status()).toBe(200);
  expect(Boolean((await response.json()).access_token)).toBe(true);
  await response.dispose();
}

/** The browser only contacted the application to return to it. */
function expectOnlyCallback(problems: string[], callback: string) {
  expect(problems.splice(0)).toEqual([`Request to another origin: ${new URL(callback).origin}`]);
}

/** The older UI answers, as this client has no such button. */
const olderLogin = (page: Page) => button(page, "Begin");

test("allow an application that registered itself", async ({
  accounts,
  app,
  metadata,
  page,
  person,
  problems,
  request,
}) => {
  const attempt = authorisation(metadata, await register(request, metadata), NATIVE);
  await signInToConsent(page, attempt.address, person);
  await checkAccessibility(page);
  expect(await accounts.dynamicGrants(app)).toEqual([]);

  await button(page, "Allow access").click();
  await expect(heading(page)).toHaveText("Callback");
  expectOnlyCallback(problems, NATIVE);
  const { code, error } = answerIn(page.url(), attempt, metadata);
  expect(error).toBeNull();
  await expectTokens(request, metadata, attempt, code);
  expect(await accounts.dynamicGrants(app)).toMatchObject([
    { unverified_label: LABEL, scopes: [SCOPE], state: "active" },
  ]);
});

test("deny an application that registered itself", async ({
  accounts,
  app,
  metadata,
  page,
  person,
  problems,
  request,
}) => {
  const attempt = authorisation(metadata, await register(request, metadata), NATIVE);
  await signInToConsent(page, attempt.address, person);
  const transaction = page.url();
  await button(page, "Deny access").click();
  await expect(heading(page)).toHaveText("Callback");
  expectOnlyCallback(problems, NATIVE);
  const { code, error } = answerIn(page.url(), attempt, metadata);
  expect(error).toBe("access_denied");
  expect(code === null).toBe(true);
  expect(await accounts.dynamicGrants(app)).toEqual([]);

  // The person is still signed in, also in the older UI.
  await openClient(page, transaction, "/ui/authorise");
  await expect(heading(page)).toHaveText("This sign-in can't continue");
  await page.getByRole("link", { name: "Go to applications" }).click();
  await expect(page).toHaveURL("/ui/apps");
  await expect(page.getByRole("heading", { name: "Applications", level: 2 })).toBeVisible();
});

for (const [name, change] of [
  ["an address that is not registered", { redirect_uri: `${NATIVE}/other` }],
  ["an application that is not registered", { client_id: "dcr~e30.e30.e30" }],
] as const) {
  test(`${name} never leaves kanidmd`, async ({ metadata, page, request }) => {
    const attempt = authorisation(metadata, await register(request, metadata), NATIVE);
    const address = new URL(attempt.address);
    for (const [key, value] of Object.entries(change)) {
      address.searchParams.set(key, value);
    }
    await openClient(page, address.href, "/ui/authorise/failed");
    await expect(heading(page)).toHaveText("This application can't sign you in");
    await expect(page.getByRole("main")).toContainText(
      new URL(page.url()).searchParams.get("opid") ?? "none",
    );
    await page.getByRole("link", { name: "Go to applications" }).click();
    await expect(olderLogin(page)).toBeVisible();
    await expect(page).toHaveURL("/ui/login");
  });
}

test("the links of the login lead to the older UI", async ({ metadata, page, request }) => {
  const attempt = authorisation(metadata, await register(request, metadata), NATIVE);
  for (const [name, path] of [
    ["Can't sign in?", "/ui/recover"],
    ["Request an account", "/ui/signup"],
  ] as const) {
    await openClient(page, attempt.address, "/ui/authorise");
    const document = page.waitForResponse((response) => response.url() === SERVER_ORIGIN + path);
    await page.getByRole("link", { name, exact: true }).click();
    expect((await document).status()).toBe(200);
    await expect(page.locator("#root")).toHaveCount(0);
  }
});

test("the page of an external provider that failed", async ({ page }) => {
  await openClient(page, "/ui/login/external-failed", "/ui/login/external-failed");
  await expect(heading(page)).toHaveText("Signing in didn't finish");
  await page.getByRole("link", { name: "Try again" }).click();
  await expect(olderLogin(page)).toBeVisible();
});

test("the tab icon", async ({ page }) => {
  await openClient(page, "/ui/login/external-failed", "/ui/login/external-failed");
  const icon = (await page.locator('link[rel="icon"]').getAttribute("href")) ?? "none";
  expect(icon).toMatch(/^\/ui\/assets\//);
  const response = await page.request.get(icon);
  expect(response.status()).toBe(200);
  expect(response.headers()["content-type"]).toBe("image/svg+xml");
});

test("the files of the older UI don't include this client", async ({ request }) => {
  const index = await (await request.get("/ui/authorise")).text();
  const [asset] = /assets\/[^"]+\.js/.exec(index) ?? [];
  if (!asset) throw new Error("Missing asset");
  expect((await request.get(`/ui/${asset}`)).status()).toBe(200);
  for (const file of ["index.html", asset]) {
    expect((await request.get(`/pkg/web-client/${file}`)).status()).toBe(404);
  }
  expect((await request.get("/pkg/style.css")).status()).toBe(200);
});

test("the client of the service itself uses the older UI", async ({
  accounts,
  app,
  metadata,
  page,
  person,
  problems,
  request,
}) => {
  const attempt = authorisation(metadata, app.name, MANUAL);
  await page.goto(attempt.address);
  await expect(page.getByRole("main")).toContainText(`Authenticate to access ${SERVICE}`);
  await field(page, "Username").fill(person.username);
  await olderLogin(page).click();
  await field(page, "Password").fill(person.password);
  await button(page, "Submit").click();
  await expect(
    page.getByRole("heading", { name: `Consent to Proceed to ${SERVICE}` }),
  ).toBeVisible();

  // Playwright can't answer a request that follows a redirect, so the browser can't open this.
  const callback = page.waitForRequest((sent) => sent.url().startsWith(`${MANUAL}?`));
  await button(page, "Proceed").click();
  const { code, error } = answerIn((await callback).url(), attempt, metadata);
  expect(error).toBeNull();
  await expectTokens(request, metadata, attempt, code);
  expectOnlyCallback(problems, MANUAL);
  expect(await accounts.dynamicGrants(app)).toEqual([]);
});
