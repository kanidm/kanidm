import { createHash, randomBytes } from "node:crypto";
import { LOCK_PORT, SERVER_ORIGIN } from "../../dev/settings.ts";
import { expect, test, uniqueName } from "./accounts.ts";
import { button, heading, signIn } from "./pages.ts";

// DCR_REHEARSAL=1 pnpm test:kanidmd dynamic-consent
// The flag selects this test and starts the isolated server with the draft schema.
test.skip(process.env["DCR_REHEARSAL"] !== "1", "Requires the draft registration schema");
test.use({ trace: "off" });

const label = "Synthetic client";
const service = "Project directory";
const scopes = ["read"];
// Playwright intercepts both callbacks. The development harness also reserves this port.
const native = `http://127.0.0.1:${LOCK_PORT}/callback`;
// Consent is only remembered for a public client at a web address of its own.
const ordinary = "https://manual.example.test/callback";

test("separate decisions for two registrations with the same name and a manual client", async ({
  accounts,
  page,
  problems,
  request,
}) => {
  const person = await accounts.createWithPassword(uniqueName(), "Synthetic Person");
  const app = {
    name: `app_${randomBytes(6).toString("hex")}`,
    displayName: service,
    address: ordinary,
  };
  await accounts.addApplication(app, person, scopes, "public");
  await accounts.enableRegistration(app, person, scopes);
  for (const callback of [native, ordinary]) {
    await page.route(`${callback}?*`, (route) =>
      route.fulfill({ contentType: "text/html", body: "<h1>Callback</h1>" }),
    );
  }
  await signIn(page, person);

  async function register() {
    const response = await request.post(`${SERVER_ORIGIN}/oauth2/openid/${app.name}/register`, {
      data: { redirect_uris: [native], scope: scopes.join(" "), client_name: label },
    });
    expect(response.status()).toBe(201);
    const { client_id }: { client_id: string } = await response.json();
    return client_id;
  }

  function authorisation(client: string, callback: string) {
    const verifier = randomBytes(32).toString("base64url");
    const state = randomBytes(16).toString("hex");
    const query = new URLSearchParams({
      response_type: "code",
      client_id: client,
      redirect_uri: callback,
      scope: scopes.join(" "),
      state,
      code_challenge: createHash("sha256").update(verifier).digest("base64url"),
      code_challenge_method: "S256",
    });
    return { path: `/oauth2/authorise?${query}`, state, verifier };
  }

  // Keep token values out of assertions, including failure details.
  const refreshTokens = new Map<string, string>();
  async function expectRefresh(client: string) {
    const refresh_token = refreshTokens.get(client);
    if (!refresh_token) throw new Error("Missing refresh token");
    const response = await request.post(`${SERVER_ORIGIN}/oauth2/token`, {
      form: { grant_type: "refresh_token", client_id: client, refresh_token },
    });
    expect(response.status()).toBe(200);
    expect(Boolean((await response.json()).access_token)).toBe(true);
    await response.dispose();
  }

  async function decide(client: string, action: "Allow access" | "Deny access" | "Continue") {
    const manual = action === "Continue";
    const callback = manual ? ordinary : native;
    const { path, state, verifier } = authorisation(client, callback);
    await page.goto(path);
    let registration = "";
    if (manual) {
      await expect(heading(page)).toHaveText(`Continue to ${service}?`);
      await expect(page.getByText("App ID")).toHaveCount(0);
    } else {
      await expect(heading(page)).toHaveText(`Allow an unverified app to access ${service}?`);
      const main = page.getByRole("main");
      await expect(main).toContainText(person.username);
      await expect(main).toContainText(
        "The app chose this name itself, and nobody has checked it.",
      );
      await expect(main.getByText(label, { exact: true })).toBeVisible();
      await expect(main.getByText("read", { exact: true })).toBeVisible();
      await expect(main).toContainText(
        "It gets access for a short time. Then it has to ask you again.",
      );
      const id = main.getByRole("definition").filter({ hasText: /^[\da-f-]{36}$/ });
      await expect(id).toBeVisible();
      registration = await id.innerText();
    }
    await button(page, action).press("Enter");
    await expect(heading(page)).toHaveText("Callback");
    const { origin, pathname, searchParams } = new URL(page.url());
    expect(origin + pathname).toBe(callback);
    expect(problems.splice(0)).toEqual([`Request to another origin: ${origin}`]);
    expect(searchParams.get("state")).toBe(state);
    if (action === "Deny access") {
      expect(searchParams.get("error")).toBe("access_denied");
      expect(searchParams.has("code")).toBe(false);
    } else {
      const code = searchParams.get("code");
      if (!code) throw new Error("Missing authorisation code");
      const exchange = await request.post(`${SERVER_ORIGIN}/oauth2/token`, {
        form: {
          grant_type: "authorization_code",
          client_id: client,
          code,
          redirect_uri: callback,
          code_verifier: verifier,
        },
      });
      expect(exchange.status()).toBe(200);
      const { access_token, refresh_token } = await exchange.json();
      expect(Boolean(access_token)).toBe(true);
      if (manual) {
        expect(Boolean(refresh_token)).toBe(true);
        refreshTokens.set(client, refresh_token);
      } else {
        expect(refresh_token).toBeUndefined();
      }
      await exchange.dispose();
    }
    return registration;
  }

  await decide(app.name, "Continue");
  const first = await register();
  const second = await register();
  const firstId = await decide(first, "Allow access");
  const secondId = await decide(second, "Deny access");
  expect(firstId).not.toBe(secondId);
  const active = (registration: string) => ({
    registration,
    unverified_label: label,
    state: "active",
    scopes,
  });
  const afterDenial = await accounts.dynamicGrants(app);
  expect(afterDenial).toMatchObject([active(firstId)]);
  const initial = afterDenial[0];
  if (!initial) throw new Error("Missing approved grant");

  // Manual consent is still remembered. Stop at the redirect, before following it with a code.
  const manual = authorisation(app.name, ordinary);
  const answer = await page.request.get(manual.path, { maxRedirects: 0 });
  expect(answer.status()).toBe(303);
  const location = new URL(answer.headers()["location"] ?? "", SERVER_ORIGIN);
  expect(location.origin + location.pathname).toBe(ordinary);
  expect(location.searchParams.get("state")).toBe(manual.state);
  expect(location.searchParams.has("code")).toBe(true);
  await answer.dispose();

  expect(await decide(second, "Allow access")).toBe(secondId);
  const both = await accounts.dynamicGrants(app);
  expect(both).toMatchObject([firstId, secondId].toSorted().map(active));
  const other = both.find(({ registration }) => registration === secondId);
  if (!other) throw new Error("Missing second grant");
  expect(other.person).toBe(initial.person);

  await expect(
    accounts.revokeDynamicGrant(app, initial.person, initial.grant),
  ).resolves.toMatchObject({
    revoked: { grants: 1 },
  });
  const afterRevocation = await accounts.dynamicGrants(app);
  expect(afterRevocation).toHaveLength(2);
  expect(afterRevocation).toContainEqual({ ...initial, state: "revoked" });
  expect(afterRevocation).toContainEqual(other);
  await expectRefresh(app.name);
});

test("background consent follows the registered profile and can be denied by keyboard", async ({
  accounts,
  page,
  problems,
  request,
}) => {
  const person = await accounts.createWithPassword(uniqueName(), "Synthetic Person");
  const app = {
    name: `app_${randomBytes(6).toString("hex")}`,
    displayName: service,
    address: ordinary,
  };
  await accounts.addApplication(app, person, scopes, "public");
  await accounts.enableRegistration(app, person, scopes, ["background_dpop"]);
  const registration = await request.post(`${SERVER_ORIGIN}/oauth2/openid/${app.name}/register`, {
    data: {
      redirect_uris: [native],
      scope: scopes.join(" "),
      client_name: label,
      grant_types: ["authorization_code", "refresh_token"],
      dpop_bound_access_tokens: true,
    },
  });
  expect(registration.status()).toBe(201);
  const metadata: { client_id: string; dpop_bound_access_tokens: boolean } =
    await registration.json();
  expect(metadata.dpop_bound_access_tokens).toBe(true);
  await page.route(`${native}?*`, (route) =>
    route.fulfill({ contentType: "text/html", body: "<h1>Callback</h1>" }),
  );
  await signIn(page, person);
  const verifier = randomBytes(32).toString("base64url");
  const query = new URLSearchParams({
    response_type: "code",
    client_id: metadata.client_id,
    redirect_uri: native,
    scope: scopes.join(" "),
    code_challenge: createHash("sha256").update(verifier).digest("base64url"),
    code_challenge_method: "S256",
  });
  await page.goto(`/oauth2/authorise?${query}`);
  await expect(heading(page)).toHaveText(`Allow an unverified app to access ${service}?`);
  const main = page.getByRole("main");
  await expect(main).toContainText(person.username);
  await expect(main.getByText("read", { exact: true })).toBeVisible();
  await expect(main).toContainText(
    "It can renew this access in the background without asking you.",
  );
  await button(page, "Deny access").press("Enter");
  await expect(heading(page)).toHaveText("Callback");
  const callback = new URL(page.url());
  expect(callback.searchParams.get("error")).toBe("access_denied");
  expect(callback.searchParams.has("code")).toBe(false);
  expect(problems.splice(0)).toEqual([`Request to another origin: ${callback.origin}`]);
  expect(await accounts.dynamicGrants(app)).toEqual([]);
});
