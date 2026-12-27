import type { Page, Request, Route } from "@playwright/test";
import * as v from "valibot";
import { expect, test as base } from "../test.ts";
import { INTENT_CODE, MockCredentials } from "./credentials.ts";
import { MockDirectory, WIKI } from "./directory.ts";

export { expect, returnToPage } from "../test.ts";

export const OPERATION_ID = "2b7f3d0e-6c1b-4b52-9d0b-0c5a3f1f9a11";

export const ALICE = {
  state: "authenticated",
  uuid: "11111111-2222-4333-8444-555555555555",
  spn: "alice@example.com",
  display_name: "Alice",
  ui_hints: ["credentialupdate"],
  expires_at: "2100-01-01T12:00:00Z",
  privilege: { state: "reauth_required" },
};

export const BOB = {
  ...ALICE,
  uuid: "22222222-2222-4333-8444-555555555555",
  spn: "bob@example.com",
  display_name: "Bob",
};

const EMAILS = new Map([
  [ALICE.uuid, "alice@mail.example"],
  [BOB.uuid, "bob@mail.example"],
]);

/** The accounts that can sign in, by username. Their credentials are the same. */
const ACCOUNTS: Record<string, typeof ALICE> = { alice: ALICE, bob: BOB };

export const SITE = {
  display_name: "Example",
  has_image: false,
  signup_enabled: false,
  recovery_enabled: false,
};

const IMAGE =
  '<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64"><circle cx="32" cy="32" r="30" fill="#0a7" /></svg>';

type Handler = (route: Route) => Promise<void>;

export function json(body: unknown, status = 200): Handler {
  return (route) =>
    route.fulfill({ status, json: body, headers: { "X-KANIDM-OPID": OPERATION_ID } });
}

export const unreachable: Handler = (route) => route.abort("connectionrefused");

/** The first page that shows after signing in, for one of the accounts. */
export async function expectSignedIn(page: Page, { spn } = ALICE) {
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("Applications");
  await expect(page.getByText(spn, { exact: true })).toBeAttached();
}

/**
 * Until cutover, kanidmd serves another UI at the address of this link. Check that the browser loads
 * that one, and does not show a page of this client.
 */
export async function expectOtherUi(page: Page, link: string, address: string) {
  // This only answers requests for the document of exactly this address.
  await page.route(address, (route) =>
    route.fulfill({ contentType: "text/html", body: "<h1>Other UI</h1>" }),
  );
  await page.getByRole("link", { name: link, exact: true }).click();
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("Other UI");
  await expect(page).toHaveURL(address);
}

/** Synthetic credentials that the mock API accepts. */
export const PASSWORD = "correct horse battery staple";
export const CODE = "012345";
export const BACKUP_CODE = "xs2vd-k9m4t";

const LOGIN_ID = "11111111-0000-4000-8000-000000000001";
export const state = (value: unknown, sessionid = LOGIN_ID) => json({ sessionid, state: value });
export const denied = (reason: string) => state({ denied: reason });

const STEP = v.object({
  step: v.union([
    v.strictObject({
      init2: v.strictObject({
        username: v.string(),
        issue: v.literal("cookie"),
        privileged: v.literal(false),
      }),
    }),
    v.strictObject({ begin: v.string() }),
    v.strictObject({ cred: v.record(v.string(), v.unknown()) }),
  ]),
});
const KEY = v.object({ rawId: v.string(), type: v.literal("public-key") });

/** The credentials that each method asks for, in order. */
const CREDENTIALS: Record<string, string[]> = {
  password: ["password"],
  passwordmfa: ["totp", "password"],
  passwordbackupcode: ["backupcode", "password"],
  passwordsecuritykey: ["securitykey", "password"],
  passkey: ["passkey"],
};

const WRONG: Record<string, string> = {
  password: "incorrect password",
  totp: "incorrect totp",
  backupcode: "invalid backup code",
  passkey: "invalid webauthn authentication",
  securitykey: "invalid webauthn authentication",
};

export function unlockedSession() {
  const expires_at = new Date(Date.now() + 600_000).toISOString();
  return { ...ALICE, privilege: { state: "active", expires_at } };
}

type Purpose = "signIn" | "unlock" | "verify";

/** Logins as kanidmd answers them. */
class MockLogin {
  /** The methods of the account. */
  methods = ["passkey", "passwordmfa"];
  /** The method that unlocking and verifying ask for. */
  unlockMethod = "passwordmfa";
  /** The key of the account, as base64url. */
  keyId = "AAAA";
  /** The body of every request, in order. */
  readonly requests: unknown[] = [];
  /** The path and query of every request, in order. */
  readonly paths: string[] = [];
  readonly queries: string[] = [];
  /** These answer the next requests, before the behaviour below. */
  readonly answers: Handler[] = [];

  #remaining: string[] = [];
  readonly #onSuccess: (purpose: Purpose, username: string) => void;
  #purpose: Purpose = "signIn";
  #username = "";

  constructor(onSuccess: (purpose: Purpose, username: string) => void) {
    this.#onSuccess = onSuccess;
  }

  handle: Handler = async (route) => {
    const request = route.request();
    const url = new URL(request.url());
    const body: unknown = request.postDataJSON();
    this.requests.push(body);
    this.paths.push(url.pathname);
    this.queries.push(url.search);
    const answer = this.answers.shift();
    if (answer) {
      return answer(route);
    }
    if (url.pathname.startsWith("/v1/reauth")) {
      return this.#reauth(url.pathname === "/v1/reauth" ? "unlock" : "verify")(route);
    }
    return this.#auth(body, url.searchParams.get("sessionid"))(route);
  };

  #reauth(purpose: Purpose): Handler {
    this.#purpose = purpose;
    this.#remaining = [...(CREDENTIALS[this.unlockMethod] ?? [])];
    return this.#next();
  }

  #auth(body: unknown, id: string | null): Handler {
    const { step } = v.parse(STEP, body);
    if (id !== ("init2" in step ? null : LOGIN_ID)) {
      return json("invalidsessionstate", 500);
    }
    if ("init2" in step) {
      this.#purpose = "signIn";
      this.#username = step.init2.username;
      return this.#username in ACCOUNTS
        ? state({ choose: this.methods })
        : json("nomatchingentries", 404);
    }
    if ("begin" in step) {
      this.#remaining = [...(CREDENTIALS[step.begin] ?? [])];
      return this.#next();
    }

    const expected = this.#remaining.shift();
    const [[name, value] = []] = Object.entries(step.cred);
    if (!expected || name !== expected) {
      return json("invalidsessionstate", 500);
    }
    const right: Record<string, unknown> = {
      password: PASSWORD,
      totp: Number(CODE),
      backupcode: BACKUP_CODE,
    };
    const isRight = name in right ? value === right[name] : this.#isKey(value);
    if (!isRight) {
      this.#remaining = [];
      return denied(WRONG[name] ?? "");
    }
    return this.#next();
  }

  #isKey(value: unknown): boolean {
    return v.is(KEY, value) && value.rawId === this.keyId;
  }

  #next(): Handler {
    const [name] = this.#remaining;
    if (!name) {
      this.#onSuccess(this.#purpose, this.#username);
      return state({ success: "" });
    }
    if (name !== "passkey" && name !== "securitykey") {
      return state({ continue: [name] });
    }
    const publicKey = {
      challenge: "c3ludGhldGljLWNoYWxsZW5nZQ",
      timeout: 60_000,
      rpId: "localhost",
      allowCredentials: [{ type: "public-key", id: this.keyId }],
      userVerification: "required",
    };
    return state({ continue: [{ [name]: { publicKey } }] });
  }
}

/** The transaction of an application called "Forgejo". */
export const TX = "11111111-0000-4000-8000-00000000000a";
export const APP = "https://app.example/callback";

const step = (name: string, value: object) => json({ step: name, ...value });
export const redirect = (location: string) => json({ step: "redirect", location });
export const loginStep = (login_hint: string | null = null, client_name = "Forgejo") =>
  step("login", { login_hint, client_name });
/** The transaction has expired or ended, or is not the one of this browser. */
export const ended = json("ui0003invalidoauth2resume", 400);

/** A transaction as kanidmd answers it. */
class MockAuthorise {
  /** The answer to `_next` while the transaction is current. The default asks for consent. */
  next: Handler = (route) => this.consent()(route);
  /** This replaces `next` after a login or verification. */
  afterLogin: Handler = this.next;
  /** Where the application continues. */
  location = `${APP}?code=synthetic`;
  /** These answer the next requests, before the behaviour below. */
  readonly answers: Handler[] = [];
  /** The name and body of every request, in order. */
  readonly requests: { action: string | undefined; body: unknown }[] = [];
  hasEnded = false;
  /** The account that the steps are for. This must be the one of the session. */
  account = ALICE;
  #tokens = 0;

  /** A step that needs a session. */
  #accountStep(name: string, value: object): Handler {
    return (route) => {
      const { uuid, spn } = this.account;
      return step(name, { account: { uuid, spn }, ...value })(route);
    };
  }

  verify = (client_name = "Forgejo") => this.#accountStep("verify", { client_name });
  denied = (client_name = "Forgejo") => this.#accountStep("denied", { client_name });

  /** Ask for consent, with a new token each time. */
  consent(
    value: {
      client_name?: string;
      scopes?: string[];
      email?: string | null;
      resource?: string;
    } = {},
  ): Handler {
    return (route) => {
      const scopes = value.scopes ?? ["email", "openid"];
      return this.#ask("consent", {
        client_name: "Forgejo",
        scopes,
        pii_scopes: ["email", "email_verified"],
        email: scopes.includes("email") ? (EMAILS.get(this.account.uuid) ?? null) : null,
        resource: null,
        ...value,
      })(route);
    };
  }

  dynamicConsent(
    value: {
      unverified_label?: string | null;
      background_access?: boolean;
      scopes?: string[];
      pii_scopes?: string[];
      resource?: string;
    } = {},
  ): Handler {
    return this.#ask("dynamic_consent", {
      service_name: "Projects",
      registration: "32323232-0000-4000-8000-000000000123",
      scopes: ["email", "openid", "projects.read"],
      pii_scopes: ["email", "email_verified"],
      background_access: true,
      resource: null,
      ...value,
    });
  }

  #ask(name: string, value: object): Handler {
    return (route) => {
      this.#tokens += 1;
      return this.#accountStep(name, { ...value, consent_token: this.#token })(route);
    };
  }

  /** The consent that the user has seen can't be used any more. */
  expireConsent(): void {
    this.#tokens += 1;
  }

  handle: Handler = async (route) => {
    const request = route.request();
    const [id, action] = new URL(request.url()).pathname.split("/").slice(-2);
    const body: unknown = request.postDataJSON();
    this.requests.push({ action, body });
    const answer = this.answers.shift();
    if (answer) {
      return answer(route);
    }
    if (id !== TX || this.hasEnded) {
      return ended(route);
    }
    if (action === "_next") {
      return this.next(route);
    }
    if (!v.is(v.strictObject({ consent_token: v.literal(this.#token) }), body)) {
      return json("invalidsessionstate", 400)(route);
    }
    this.hasEnded = true;
    const location = action === "_permit" ? this.location : `${APP}?error=access_denied`;
    return redirect(location)(route);
  };

  get #token() {
    return `synthetic-token-${this.#tokens}`;
  }
}

const CHANGES = v.looseObject({ id: v.literal(ALICE.uuid), extAccessCheck: v.literal(true) });

/** The profile of the user as kanidmd answers it. */
class MockProfile {
  values: Record<string, unknown> = {
    name: "alice",
    displayname: "Alice",
    mail: [
      { value: "alice@example.com", primary: true },
      { value: "alice@example.org", primary: false },
    ],
  };
  /** What the user can change once editing is unlocked. */
  changeable = ["name", "displayname", "mail"];
  /** The attributes that the user has sent, in order. */
  readonly changes: object[] = [];
  /** These answer the next requests, before the behaviour below. */
  readonly answers: Handler[] = [];

  handle(isUnlocked: boolean): Handler {
    return async (route) => {
      const request = route.request();
      if (request.method() === "PUT") {
        const {
          id: _id,
          extAccessCheck: _check,
          ...changes
        } = v.parse(CHANGES, request.postDataJSON());
        this.changes.push(changes);
      }
      const answer = this.answers.shift();
      if (answer) {
        return answer(route);
      }
      if (request.method() === "PUT") {
        if (!isUnlocked) {
          return json("accessdenied", 403)(route);
        }
        const values = { ...this.values, ...this.changes.at(-1) };
        this.values = Object.fromEntries(
          Object.entries(values).filter(([, value]) => value !== null),
        );
      }
      const access = isUnlocked ? { Allow: this.changeable } : "Deny";
      return json({
        id: ALICE.uuid,
        schemas: [],
        ...this.values,
        extAccessCheck: {
          ident: ALICE.uuid,
          delete: false,
          search: { Allow: [...Object.keys(this.values), ...this.changeable] },
          modifyPresent: access,
          modifyRemove: access,
        },
      })(route);
    };
  }
}

/** Requests for an account or recovery as kanidmd answers them. */
class MockAccountRequests {
  /** The name and body of every request, in order. */
  readonly requests: { action: string | undefined; body: unknown }[] = [];
  /** These answer the next requests, before the behaviour below. */
  readonly answers: Handler[] = [];

  handle: Handler = async (route) => {
    const request = route.request();
    const action = new URL(request.url()).pathname.split("/").at(-1);
    const body: unknown = request.postDataJSON();
    this.requests.push({ action, body });
    await (this.answers.shift() ?? this.#answer(action, body))(route);
  };

  #answer(action: string | undefined, body: unknown): Handler {
    switch (action) {
      case "_challenge":
        return json({
          nonce_hex: "00".repeat(32),
          mask_hex: "ff030000",
          timestamp_hex: "00".repeat(8),
        });
      case "_signup":
      case "_recover":
        return json(null);
      default:
        if (body !== INTENT_CODE) {
          return json("nomatchingentries", 404);
        }
        return action === "_verify"
          ? json({ token: INTENT_CODE, expiry_time: 4_102_444_800 })
          : json(action === "_revoke_intent" ? null : { username: "erin", display_name: "Erin" });
    }
  }
}

const application = (name: string, display_name: string, has_image = false) => ({
  Oauth2: { name, display_name, redirect_url: `https://${name}.example/`, has_image },
});

const isProfileChange = (request: Request) =>
  request.method() === "PUT" && v.is(CHANGES, request.postDataJSON());

/** The parts of the HTTP API that the client uses. Assign to a member to change its behaviour. */
export class MockApi {
  session = json(ALICE);
  site = json(SITE);
  applications = json([
    application("wiki", "Wiki"),
    application("forgejo", "Forgejo", true),
    application("home", "Home Assistant"),
  ]);
  image: Handler = (route) => route.fulfill({ contentType: "image/svg+xml", body: IMAGE });
  /** Whether the user can change their profile. */
  isUnlocked = false;
  readonly profile = new MockProfile();
  readonly directory = new MockDirectory(json);
  readonly credentials = new MockCredentials(json);
  readonly accountRequests = new MockAccountRequests();
  readonly authorise = new MockAuthorise();
  readonly login = new MockLogin((purpose, username) => {
    if (purpose === "signIn") {
      this.isUnlocked = false;
      this.session = json(ACCOUNTS[username]);
      this.authorise.account = ACCOUNTS[username] ?? ALICE;
    } else if (purpose === "unlock") {
      this.unlock();
    } else {
      this.isUnlocked = false;
      this.session = json(ALICE);
    }
    this.authorise.next = this.authorise.afterLogin;
  });
  logout: Handler = async (route) => {
    this.isUnlocked = false;
    this.session = json({ state: "anonymous" });
    await json(null)(route);
  };

  /** The user has confirmed that it's them, here or in another tab. */
  unlock(): void {
    this.session = json(unlockedSession());
    this.isUnlocked = true;
  }

  /** Editing locks again. The client only finds out when it next checks the session. */
  lock(): void {
    this.session = json(ALICE);
    this.isUnlocked = false;
  }

  async start(page: Page) {
    // For every tab.
    await page.context().route(/^[^?]*\/(?:scim\/)?v1\//, async (route, request) => {
      const { pathname } = new URL(request.url());
      if (
        pathname.startsWith(`/v1/person/${ALICE.uuid}/`) ||
        (pathname.startsWith("/v1/credential/") && !pathname.endsWith("/_revoke_intent"))
      ) {
        return this.credentials.handle(route);
      }
      if (pathname.startsWith("/v1/account_request/")) {
        return this.accountRequests.handle(route);
      }
      if (pathname === `/scim/v1/Person/${ALICE.uuid}` || isProfileChange(request)) {
        return this.profile.handle(this.isUnlocked)(route);
      }
      const answer = this.directory.handle(request, this.isUnlocked);
      if (answer) {
        return answer(route);
      }
      switch (`${request.method()} ${pathname}`) {
        case "POST /v1/credential/_revoke_intent":
          return this.accountRequests.handle(route);
        case "GET /v1/self/_applinks":
          return this.applications(route);
        case "GET /v1/oauth2/forgejo/_image":
        case `GET /v1/oauth2/${WIKI.id}/_image`:
          return this.image(route);
        case "GET /v1/session":
          return this.session(route);
        case "GET /v1/site":
          return this.site(route);
        case "GET /v1/site/image":
          return route.fulfill({ contentType: "image/svg+xml", body: IMAGE });
        case "POST /v1/auth":
        case "POST /v1/reauth":
        case "POST /v1/reauth/_verify":
          // The client must leave this to the cookie.
          expect(await request.headerValue("X-KANIDM-AUTH-SESSION-ID")).toBeNull();
          return this.login.handle(route);
        case "POST /v1/logout":
          return this.logout(route);
        case `POST /v1/authorise/${TX}/_next`:
        case `POST /v1/authorise/${TX}/_permit`:
        case `POST /v1/authorise/${TX}/_reject`:
          return this.authorise.handle(route);
        default:
          throw new Error(`Unexpected request to ${request.url()}`);
      }
    });
  }
}

export const test = base.extend<{ api: MockApi }>({
  api: [
    async ({ page }, use) => {
      const api = new MockApi();
      await api.start(page);
      await use(api);
    },
    { auto: true },
  ],
});
