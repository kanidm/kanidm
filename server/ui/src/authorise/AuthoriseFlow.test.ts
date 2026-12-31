import { beforeEach, describe, expect, it, vi } from "vitest";
import { ApiError, InvalidResponseError, ServerUnreachableError } from "@/api/request";
import type { Session } from "@/api/session";
import { AuthoriseFlow, type LoginStep } from "./AuthoriseFlow";

const TX = "11111111-0000-4000-8000-00000000000a";
const LOCATION = "https://app.example/callback?code=secret-code";
const ALICE = account("11111111-2222-4333-8444-555555555555", "alice@example.com");
const BOB = account("22222222-2222-4333-8444-555555555555", "bob@example.com");
const EMAILS = new Map([
  [ALICE.uuid, "alice@mail.example"],
  [BOB.uuid, "bob@mail.example"],
]);

function account(uuid: string, spn: string) {
  return {
    state: "authenticated",
    session_id: "66666666-7777-4888-9999-aaaaaaaaaaaa",
    uuid,
    spn,
    display_name: spn,
    ui_hints: [],
    expires_at: null,
    privilege: { state: "reauth_required" },
  } satisfies Session;
}
const idOf = ({ uuid, spn }: { uuid: string; spn: string }) => ({ uuid, spn });

type Answer = () => Response | Promise<Response>;

let session: Session;
let answers: Answer[];
let requests: { action: string | undefined; body: unknown }[];
let open: ReturnType<typeof vi.fn<(address: string) => void>>;
let getSession: ReturnType<typeof vi.fn<() => Promise<Session>>>;

const respond = (body: unknown, status = 200): Answer =>
  function answer() {
    return Response.json(body, { status, headers: { "X-KANIDM-OPID": "1" } });
  };
const login = (login_hint: string | null = null) =>
  respond({ step: "login", client_name: "App", login_hint });
/** A step for the account of the session at the time of the request. */
const respondAs = (step: object, owner?: Pick<typeof ALICE, "uuid" | "spn">): Answer =>
  function answer() {
    const current = session.state === "authenticated" ? session : ALICE;
    return respond({ client_name: "App", account: idOf(owner ?? current), ...step })();
  };
const verify = respondAs({ step: "verify" });
const consent =
  (
    consent_token = "token",
    scopes = ["openid", "email"],
    owner?: Pick<typeof ALICE, "uuid" | "spn">,
  ): Answer =>
  () => {
    const current = owner ?? (session.state === "authenticated" ? session : ALICE);
    return respondAs(
      {
        step: "consent",
        scopes,
        pii_scopes: [],
        email: scopes.includes("email") ? (EMAILS.get(current.uuid) ?? null) : null,
        resources: [],
        consent_token,
      },
      current,
    )();
  };
const dynamic = {
  step: "dynamic_consent",
  account: idOf(ALICE),
  registration: "33333333-0000-4000-8000-000000000001",
  service_name: "Projects",
  scopes: ["projects.read"],
  pii_scopes: [],
  background_access: false,
  resources: [],
  consent_token: "first-token",
};
const consentTo = (resources: string[]) =>
  respondAs({
    step: "consent",
    scopes: [],
    pii_scopes: [],
    email: null,
    resources,
    consent_token: "t",
  });
const redirect = respond({ step: "redirect", location: LOCATION });
const denied = respondAs({ step: "denied" });
const ended = respond("ui0003invalidoauth2resume", 400);
const refused = respond("invalidsessionstate", 400);
const lost: Answer = () => Promise.reject(new TypeError("Failed to fetch"));

/** The names of the requests since the last call. */
const sent = () => requests.splice(0).map(({ action }) => action);

/** A flow that has its first step. */
async function begin(answer: Answer) {
  answers = [answer];
  const flow = new AuthoriseFlow({ tx: TX, getSession, open });
  await flow.refresh();
  sent();
  return flow;
}

function loginStep(flow: AuthoriseFlow): LoginStep {
  const { step } = flow.getState();
  if (step.name !== "login" && step.name !== "verify") {
    throw new Error(`This is ${step.name}`);
  }
  return step;
}

beforeEach(() => {
  session = ALICE;
  answers = [];
  requests = [];
  open = vi.fn<(address: string) => void>();
  getSession = vi.fn<() => Promise<Session>>(async () => session);
  vi.stubGlobal("fetch", async (path: string, options: { body?: string; signal: AbortSignal }) => {
    requests.push({
      action: path.replace(`/v1/authorise/${TX}/`, ""),
      body: options.body === undefined ? undefined : JSON.parse(options.body),
    });
    const answer = answers.shift();
    if (!answer) {
      throw new Error("Unexpected request");
    }
    const response = await answer();
    options.signal.throwIfAborted();
    return response;
  });
});

describe("the first step", () => {
  it("can be to sign in", async () => {
    session = { state: "anonymous" };
    const flow = await begin(login("alice"));
    expect(flow.getState()).toMatchObject({
      step: { name: "login", hint: "alice", isSwitch: false, account: null },
      app: "App",
      waitingFor: null,
      note: null,
    });
  });

  it.each([null, undefined])("can have the login hint %s", async (login_hint) => {
    session = { state: "expired" };
    const flow = await begin(respond({ step: "login", client_name: "App", login_hint }));
    expect(flow.getState().step).toMatchObject({ name: "login", hint: "" });
  });

  it("can be to verify the account", async () => {
    const flow = await begin(verify);
    expect(flow.getState().step).toEqual({ name: "verify", account: idOf(ALICE) });
  });

  it("can be to ask for consent, without giving the token to the page", async () => {
    const flow = await begin(consent("secret-token", ["openid", "email", "read"]));
    expect(flow.getState().step).toEqual({
      name: "consent",
      account: idOf(ALICE),
      resources: [],
      seen: ["name", "email"],
      other: ["read"],
      email: "alice@mail.example",
    });
    expect(JSON.stringify(flow.getState())).not.toContain("secret-token");
    expect(open).not.toHaveBeenCalled();
  });

  it("does not show an email when the application did not request its scope", async () => {
    session = BOB;
    const flow = await begin(consent("bob-token", ["openid", "groups"]));
    expect(flow.getState().step).toEqual({
      name: "consent",
      account: idOf(BOB),
      resources: [],
      seen: ["name", "groups"],
      other: [],
      email: null,
    });
  });

  it("can be to go to the application", async () => {
    const flow = await begin(redirect);
    expect(flow.getState()).toMatchObject({ step: { name: "redirect" }, app: null });
    expect(open).toHaveBeenCalledExactlyOnceWith(LOCATION);
    expect(getSession).not.toHaveBeenCalled();
  });

  it("can be that the account has no access", async () => {
    const flow = await begin(denied);
    expect(flow.getState().step).toEqual({
      name: "denied",
      account: idOf(ALICE),
      operationId: "1",
    });
  });

  it("can be that the transaction has ended", async () => {
    const flow = await begin(ended);
    expect(flow.getState().step).toEqual({ name: "ended" });
  });

  it.each([
    [lost, ServerUnreachableError],
    [respond("invalidstate", 500), ApiError],
    [respond({ step: "future" }), InvalidResponseError],
    [respond({ step: "redirect", location: "javascript:alert(1)" }), InvalidResponseError],
  ])("can fail, and be asked for again", async (answer, type) => {
    const flow = await begin(answer);
    expect(flow.getState().step).toEqual({ name: "failed", error: expect.any(type) });
    expect(open).not.toHaveBeenCalled();
    answers = [consent()];
    await flow.refresh();
    expect(flow.getState()).toMatchObject({ step: { name: "consent" }, note: null });
  });

  it("is asked for again if another account signs in at the same time", async () => {
    const flow = new AuthoriseFlow({ tx: TX, getSession, open });
    answers = [
      async () => {
        const answer = await consent("alice-token")();
        session = BOB;
        return answer;
      },
      consent("bob-token", ["openid", "groups", "email"]),
    ];
    await flow.refresh();
    expect(sent()).toEqual(["_next", "_next"]);
    expect(flow.getState().step).toEqual({
      name: "consent",
      account: idOf(BOB),
      resources: [],
      seen: ["name", "email", "groups"],
      other: [],
      email: "bob@mail.example",
    });
    answers = [redirect];
    await flow.decide("permit");
    expect(requests).toEqual([{ action: "_permit", body: { consent_token: "bob-token" } }]);
  });

  it("is never shown for another account than that of the session", async () => {
    answers = [consent("token", [], BOB), consent("token", [], BOB)];
    const flow = new AuthoriseFlow({ tx: TX, getSession, open });
    await flow.refresh();
    expect(sent()).toEqual(["_next", "_next"]);
    expect(flow.getState().step).toEqual({
      name: "failed",
      error: expect.any(InvalidResponseError),
    });
    // The token is not kept.
    await flow.decide("permit");
    expect(sent()).toEqual([]);
  });

  it.each([consent(), respond(dynamic), verify, denied])(
    "can be to sign in once the session ends",
    async (step) => {
      session = { state: "expired" };
      answers = [step, login()];
      const flow = new AuthoriseFlow({ tx: TX, getSession, open });
      await flow.refresh();
      expect(sent()).toEqual(["_next", "_next"]);
      expect(flow.getState().step).toMatchObject({ name: "login", account: null });
    },
  );
});

describe("dynamic consent", () => {
  it.each([
    { registration: "invalid" },
    { scopes: [] },
    { pii_scopes: null },
    { background_access: undefined },
    { unverified_label: "x".repeat(65) },
    { unverified_label: "app\u202e" },
    { unverified_label: "app\u061c" },
    { unverified_label: "app\u00ad" },
    { unverified_label: "app\u180e" },
    { unverified_label: "app\u{e0000}" },
    { unverified_label: "app\u{e007f}" },
    { account: ALICE.spn },
    { account: { uuid: ALICE.uuid, spn: "" } },
  ])("refuses an invalid step %j", async (change) => {
    const flow = await begin(respond({ ...dynamic, ...change }));
    expect(flow.getState().step).toMatchObject({
      name: "failed",
      error: expect.any(InvalidResponseError),
    });
    expect(JSON.stringify(flow.getState())).not.toContain("first-token");
    await flow.decide("permit");
    expect(sent()).toEqual([]);
    expect(open).not.toHaveBeenCalled();
  });

  it("asks again when the same account name belongs to a different UUID", async () => {
    const stale = respond({ ...dynamic, account: { uuid: BOB.uuid, spn: ALICE.spn } });
    answers = [stale, stale];
    const flow = new AuthoriseFlow({ tx: TX, getSession, open });
    await flow.refresh();
    expect(sent()).toEqual(["_next", "_next"]);
    expect(flow.getState().step).toEqual({
      name: "failed",
      error: expect.any(InvalidResponseError),
    });
    await flow.decide("permit");
    expect(sent()).toEqual([]);
    expect(open).not.toHaveBeenCalled();
  });

  it.each([[[]], [["https://api.example/v1"]], [["https://mail.example/jmap", "mail.example"]]])(
    "the resources are %j",
    async (resources) => {
      for (const step of [respondAs({ ...dynamic, resources }), consentTo(resources)]) {
        const flow = await begin(step);
        expect(flow.getState().step).toMatchObject({ resources });
      }
    },
  );

  it("a decision for a previous step cannot approve a replacement", async () => {
    const flow = await begin(respond(dynamic));
    const { step } = flow.getState();
    expect(step.name).toBe("dynamic_consent");
    expect(JSON.stringify(flow.getState())).not.toContain("first-token");
    answers = [respond({ ...dynamic, account: idOf(BOB), consent_token: "second-token" })];
    session = BOB;
    flow.checkAccount(BOB.uuid);
    await vi.waitFor(() => expect(flow.getState().note).toEqual({ kind: "changed" }));
    expect(flow.getState().step).toMatchObject({ name: "dynamic_consent", account: idOf(BOB) });
    await flow.decide("permit", step);
    expect(sent()).toEqual(["_next"]);
    expect(open).not.toHaveBeenCalled();
  });
});

describe("the decision", () => {
  it.each(["permit", "reject"] as const)("is sent once: %s", async (decision) => {
    const flow = await begin(consent("token"));
    const answer = Promise.withResolvers<Response>();
    answers = [() => answer.promise];
    const first = flow.decide(decision);
    expect(flow.getState()).toMatchObject({ step: { name: "consent" }, waitingFor: decision });
    await flow.decide(decision);
    await flow.decide("permit");
    flow.switchAccount();
    flow.checkAccount(BOB.uuid);
    answer.resolve(await redirect());
    await first;
    expect(requests).toEqual([{ action: `_${decision}`, body: { consent_token: "token" } }]);
    expect(flow.getState()).toMatchObject({ step: { name: "redirect" }, app: "App" });
    expect(open).toHaveBeenCalledExactlyOnceWith(LOCATION);

    // The token is not kept.
    await flow.decide("permit");
    expect(requests).toHaveLength(1);
  });

  it.each([
    ["it has expired", refused],
    ["the session has ended", respond("sessionexpired", 401)],
  ])("has to be made again if %s", async (_, answer) => {
    const flow = await begin(consent("first"));
    answers = [answer, consent("second", ["openid", "groups"])];
    await flow.decide("permit");
    expect(sent()).toEqual(["_permit", "_next"]);
    expect(flow.getState()).toMatchObject({
      step: { name: "consent", seen: ["name", "groups"] },
      waitingFor: null,
      note: { kind: "changed" },
    });
    expect(open).not.toHaveBeenCalled();

    answers = [redirect];
    await flow.decide("permit");
    expect(requests).toEqual([{ action: "_permit", body: { consent_token: "second" } }]);
    expect(open).toHaveBeenCalledOnce();
  });

  it("says that something changed even if the server first can't be asked again", async () => {
    const flow = await begin(consent());
    answers = [refused, lost];
    await flow.decide("reject");
    expect(flow.getState().step).toMatchObject({ name: "failed" });
    answers = [consent()];
    await flow.refresh();
    expect(flow.getState().note).toEqual({ kind: "changed" });
  });

  it("does not say so if something else has to be done first", async () => {
    const flow = await begin(consent());
    session = { state: "expired" };
    answers = [respond("sessionexpired", 401), login()];
    await flow.decide("permit");
    expect(flow.getState()).toMatchObject({ step: { name: "login" }, note: null });
    const step = loginStep(flow);
    session = ALICE;
    answers = [consent()];
    await flow.completeLogin(step, true);
    expect(flow.getState()).toMatchObject({ step: { name: "consent" }, note: null });
  });

  it.each([
    ["permit", lost],
    ["reject", lost],
    ["permit", respond("invalidstate", 500)],
    ["permit", respond({ step: "redirect", location: "javascript:alert(1)" })],
  ] as const)("is never sent again without the user: %s", async (decision, answer) => {
    const flow = await begin(consent("token"));
    const { id } = flow.getState();
    answers = [answer];
    await flow.decide(decision);
    expect(sent()).toEqual([`_${decision}`]);
    expect(flow.getState()).toMatchObject({
      step: { name: "consent" },
      id,
      waitingFor: null,
      note: { kind: "error" },
    });
    expect(open).not.toHaveBeenCalled();

    // The first one did have an effect.
    answers = [ended];
    await flow.decide(decision);
    expect(sent()).toEqual([`_${decision}`]);
    expect(flow.getState()).toMatchObject({ step: { name: "ended" }, note: null });
  });
});

describe("after a login", () => {
  it.each([
    [consent(), "consent"],
    [redirect, "redirect"],
    [denied, "denied"],
    [verify, "verify"],
    [ended, "ended"],
    [lost, "failed"],
  ])("the server decides the next step", async (answer, name) => {
    session = { state: "anonymous" };
    const flow = await begin(login());
    const step = loginStep(flow);
    session = ALICE;
    answers = [answer];
    // Whatever that is, the credentials are not needed again.
    expect(await flow.completeLogin(step, true)).toBe(true);
    expect(sent()).toEqual(["_next"]);
    expect(flow.getState()).toMatchObject({ step: { name }, waitingFor: null });
  });

  it.each([login("alice"), verify])("says if the server still needs one", async (answer) => {
    const flow = await begin(answer);
    const { id } = flow.getState();
    answers = [answer];
    expect(await flow.completeLogin(loginStep(flow), true)).toBe(true);
    expect(flow.getState().note).toEqual({ kind: "again" });
    expect(flow.getState().id).not.toBe(id);
  });

  it("has no effect without a session", async () => {
    session = { state: "anonymous" };
    const flow = await begin(login());
    const before = flow.getState();
    expect(await flow.completeLogin(loginStep(flow), true)).toBe(false);
    expect(sent()).toEqual([]);
    expect(flow.getState()).toEqual(before);
  });

  it("fails if the session can't be read, without another step", async () => {
    session = { state: "anonymous" };
    const flow = await begin(login());
    const before = flow.getState();
    const error = new ServerUnreachableError("");
    getSession.mockRejectedValueOnce(error);
    await expect(flow.completeLogin(loginStep(flow), true)).rejects.toBe(error);
    expect(flow.getState()).toEqual(before);
  });

  it("does nothing if another step has taken its place", async () => {
    const flow = await begin(login());
    const step = loginStep(flow);
    answers = [consent()];
    await flow.refresh();
    sent();
    getSession.mockClear();
    const before = flow.getState();
    expect(await flow.completeLogin(step, true)).toBe(false);
    // The session can have changed all the same.
    expect(getSession).toHaveBeenCalledOnce();
    expect(sent()).toEqual([]);
    expect(flow.getState()).toBe(before);
  });
});

describe("after a login whose answer was lost", () => {
  it("continues if there is a new account", async () => {
    session = { state: "anonymous" };
    const flow = await begin(login());
    const step = loginStep(flow);
    session = ALICE;
    answers = [consent()];
    expect(await flow.completeLogin(step, false)).toBe(true);
    expect(flow.getState().step).toMatchObject({ name: "consent" });
  });

  it("does not mistake the earlier account for the new one", async () => {
    const flow = await begin(consent());
    flow.switchAccount();
    const step = loginStep(flow);
    expect(await flow.completeLogin(step, false)).toBe(false);
    expect(sent()).toEqual([]);
    expect(flow.getState().step).toBe(step);

    // This account could have signed in elsewhere.
    session = BOB;
    expect(await flow.completeLogin(step, false)).toBe(false);
    expect(sent()).toEqual([]);
    expect(flow.getState().step).toBe(step);

    answers = [consent()];
    expect(await flow.completeLogin(step, true)).toBe(true);
    expect(flow.getState().step).toMatchObject({ name: "consent", account: idOf(BOB) });
  });

  it.each([login(), verify])("lets the server decide for the same account", async (answer) => {
    const flow = await begin(answer);
    const step = loginStep(flow);
    const { id } = flow.getState();
    answers = [answer];
    expect(await flow.completeLogin(step, false)).toBe(false);
    expect(flow.getState()).toMatchObject({ id, waitingFor: null, note: null });

    answers = [lost];
    await expect(flow.completeLogin(step, false)).rejects.toBeInstanceOf(ServerUnreachableError);
    expect(flow.getState()).toMatchObject({ id, waitingFor: null, note: null });

    answers = [consent()];
    expect(await flow.completeLogin(step, false)).toBe(true);
    expect(flow.getState().step).toMatchObject({ name: "consent" });
  });

  it("shows that the transaction has ended", async () => {
    const flow = await begin(verify);
    answers = [ended];
    expect(await flow.completeLogin(loginStep(flow), false)).toBe(true);
    expect(flow.getState().step).toEqual({ name: "ended" });
  });
});

describe("another account", () => {
  it.each([consent(), verify, denied])("can be chosen", async (answer) => {
    const flow = await begin(answer);
    flow.switchAccount();
    // This does not end the session or the transaction.
    expect(sent()).toEqual([]);
    expect(flow.getState()).toMatchObject({
      step: { name: "login", hint: "", isSwitch: true, account: idOf(ALICE) },
      app: "App",
    });
    // Nothing can be decided for the earlier account.
    await flow.decide("permit");
    flow.checkAccount(ALICE.uuid);
    expect(sent()).toEqual([]);
  });

  it("is not replaced by one that signs in elsewhere", async () => {
    const flow = await begin(consent());
    flow.switchAccount();
    const { step } = flow.getState();
    // The user could otherwise continue to the application as this account.
    session = BOB;
    flow.checkAccount(BOB.uuid);
    flow.checkAccount(null);
    expect(sent()).toEqual([]);
    expect(flow.getState().step).toBe(step);
  });

  it("is noticed if it signs in elsewhere", async () => {
    const flow = await begin(consent());
    flow.checkAccount(ALICE.uuid);
    expect(sent()).toEqual([]);
    session = BOB;
    answers = [consent()];
    flow.checkAccount(BOB.uuid);
    expect(flow.getState().waitingFor).toBe("next");
    await flow.decide("permit");
    await vi.waitFor(() => expect(flow.getState().waitingFor).toBeNull());
    expect(sent()).toEqual(["_next"]);
    expect(flow.getState()).toMatchObject({
      step: { name: "consent", account: idOf(BOB) },
      note: { kind: "changed" },
    });
  });

  it("does not interrupt a login when the session ends", async () => {
    const flow = await begin(login());
    flow.checkAccount(null);
    expect(sent()).toEqual([]);
  });

  it("does not matter once the user leaves", async () => {
    const flow = await begin(redirect);
    flow.checkAccount(BOB.uuid);
    flow.switchAccount();
    expect(sent()).toEqual([]);
    expect(flow.getState().step).toMatchObject({ name: "redirect" });
  });
});

describe("leaving the page", () => {
  it("forgets the step and token", async () => {
    const flow = await begin(consent());
    flow.stop();
    expect(flow.getState()).toMatchObject({ step: { name: "loading" }, app: null });
    await flow.decide("permit");
    expect(sent()).toEqual([]);
  });

  it("ignores the answer to a decision", async () => {
    const flow = await begin(consent());
    const answer = Promise.withResolvers<Response>();
    answers = [() => answer.promise];
    const late = flow.decide("permit");
    flow.stop();
    answer.resolve(await redirect());
    await late;
    expect(open).not.toHaveBeenCalled();
    expect(flow.getState().step).toEqual({ name: "loading" });
  });

  it("ignores the refusal of a decision", async () => {
    const flow = await begin(consent());
    const answer = Promise.withResolvers<Response>();
    answers = [() => answer.promise];
    const late = flow.decide("permit");
    flow.stop();
    answer.resolve(await refused());
    await late;
    expect(sent()).toEqual(["_permit"]);
    expect(flow.getState().step).toEqual({ name: "loading" });
  });

  it("ignores a late step", async () => {
    const flow = await begin(consent());
    const answer = Promise.withResolvers<Response>();
    answers = [() => answer.promise, denied];
    const late = flow.refresh();
    await flow.refresh();
    answer.resolve(await redirect());
    await late;
    expect(open).not.toHaveBeenCalled();
    expect(flow.getState().step).toMatchObject({ name: "denied" });
  });
});
