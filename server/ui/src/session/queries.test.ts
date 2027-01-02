import {
  MutationObserver,
  QueryObserver,
  focusManager,
  type QueryClient,
} from "@tanstack/react-query";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { ApiError, InvalidResponseError, ServerUnreachableError } from "@/api/request";
import type { AuthenticatedSession, Session } from "@/api/session";
import {
  checkSessionOnReturn,
  createQueryClient,
  nextCheck,
  sessionQuery,
  signOutMutation,
  siteQuery,
} from "./queries";

const ALICE = {
  state: "authenticated",
  session_id: "66666666-7777-4888-9999-aaaaaaaaaaaa",
  uuid: "11111111-2222-4333-8444-555555555555",
  spn: "alice@example.com",
  display_name: "Alice",
  ui_hints: [],
  expires_at: "2026-01-01T12:00:00Z",
  privilege: { state: "reauth_required" },
};
const ADMIN = { ...ALICE, uuid: "00000000-0000-0000-0000-000000000018", display_name: "Admin" };

type Handler = () => Response | Promise<Response>;

let client: QueryClient;
let handlers: Record<string, Handler>;

/** A response as Kanidm sends it. */
function json(body: unknown, status = 200): Response {
  return Response.json(body, { status, headers: { "X-KANIDM-OPID": "1" } });
}

function signOut() {
  return new MutationObserver(client, signOutMutation(client)).mutate();
}

/** Check the session again, as happens periodically and when the page is shown. */
function checkSession() {
  return client.fetchQuery(sessionQuery);
}

beforeEach(async () => {
  client = createQueryClient();
  handlers = {
    "GET /v1/session": () => json(ALICE),
    "POST /v1/logout": () => json(null),
  };
  vi.stubGlobal("fetch", async (path: string, { method, signal }: RequestInit) => {
    const response = await handlers[`${method} ${path}`]?.();
    signal?.throwIfAborted();
    return response;
  });

  await checkSession();
  client.setQueryData(["people"], ["private"]);
  client.setQueryData(siteQuery.queryKey, {
    display_name: "Example",
    has_image: false,
    signup_enabled: false,
    recovery_enabled: false,
    email_login_enabled: false,
    branding: null,
  });
});

describe("cached data", () => {
  it("is kept while the account is the same", async () => {
    handlers["GET /v1/session"] = () =>
      json({ ...ALICE, privilege: { state: "active", expires_at: "2026-01-01T10:10:00Z" } });
    await checkSession();
    expect(client.getQueryData(["people"])).toEqual(["private"]);
  });

  it.each([
    ["another account signs in", ADMIN],
    ["the session expires", { state: "expired" }],
    ["the session ends in another tab", { state: "anonymous" }],
  ])("is removed when %s", async (_, session) => {
    handlers["GET /v1/session"] = () => json(session);
    await checkSession();
    expect(client.getQueryData(["people"])).toBeUndefined();
    expect(client.getQueryData(siteQuery.queryKey)).toBeDefined();
  });

  it("is removed after signing out", async () => {
    await signOut();
    expect(client.getQueryData(sessionQuery.queryKey)).toEqual({ state: "anonymous" });
    expect(client.getQueryData(["people"])).toBeUndefined();
    expect(client.getMutationCache().getAll()).toEqual([]);
  });

  it("is kept when the session cannot be checked", async () => {
    handlers["GET /v1/session"] = () => json("invalidstate", 500);
    await expect(checkSession()).rejects.toBeInstanceOf(ApiError);
    expect(client.getQueryData(sessionQuery.queryKey)).toMatchObject({ display_name: "Alice" });
    expect(client.getQueryData(["people"])).toEqual(["private"]);
  });
});

describe("signing out", () => {
  it("is not undone by an earlier check of the session", async () => {
    const answer = Promise.withResolvers<Response>();
    handlers["GET /v1/session"] = () => answer.promise;
    const check = checkSession().catch(() => null);
    await signOut();
    answer.resolve(json(ALICE));
    await check;
    expect(client.getQueryData(sessionQuery.queryKey)).toEqual({ state: "anonymous" });
  });

  it("does not end the session of another account that signed in since", async () => {
    const answer = Promise.withResolvers<Response>();
    handlers["POST /v1/logout"] = () => answer.promise;
    const signedOut = signOut();
    handlers["GET /v1/session"] = () => json(ADMIN);
    await checkSession();
    answer.resolve(json(null));
    await signedOut;
    expect(client.getQueryData(sessionQuery.queryKey)).toMatchObject({ display_name: "Admin" });
    expect(client.getQueryState(sessionQuery.queryKey)?.isInvalidated).toBe(true);
  });

  it("does not claim success if the server fails", async () => {
    handlers["POST /v1/logout"] = () => json("invalidstate", 500);
    await expect(signOut()).rejects.toBeInstanceOf(ApiError);
    expect(client.getQueryData(sessionQuery.queryKey)).toMatchObject({ display_name: "Alice" });
    expect(client.getQueryState(sessionQuery.queryKey)?.isInvalidated).toBe(true);
  });
});

it("returning to the page replaces a check that is in progress", async () => {
  const unsubscribe = [
    new QueryObserver(client, sessionQuery).subscribe(() => {}),
    checkSessionOnReturn(client),
  ];
  const answer = Promise.withResolvers<Response>();
  handlers["GET /v1/session"] = () => answer.promise;
  const check = checkSession().catch(() => null);

  handlers["GET /v1/session"] = () => json(ADMIN);
  focusManager.setFocused(true);
  answer.resolve(json(ALICE));
  await check;
  await vi.waitFor(() =>
    expect(client.getQueryData(sessionQuery.queryKey)).toMatchObject({ display_name: "Admin" }),
  );
  focusManager.setFocused(undefined);
  unsubscribe.forEach((stop) => stop());
});

it("a credential that is not a session is the same as no session", async () => {
  handlers["GET /v1/session"] = () => json("notauthenticated", 401);
  expect(await checkSession()).toEqual({ state: "anonymous" });
  expect(client.getQueryData(["people"])).toBeUndefined();
});

it.each(["2030", "2030-01-01T10:00:00"])("the time %s is not valid", async (expires_at) => {
  handlers["GET /v1/session"] = () => json({ ...ALICE, expires_at });
  await expect(checkSession()).rejects.toBeInstanceOf(InvalidResponseError);
});

it.each([
  [401, true],
  [403, false],
])("status %i from another request checks the session: %s", async (status, isChecked) => {
  await client
    .fetchQuery({ queryKey: ["people"], queryFn: () => Promise.reject(new ApiError(status, "1")) })
    .catch(() => null);
  expect(client.getQueryState(sessionQuery.queryKey)?.isInvalidated).toBe(isChecked);
});

describe("an answer that is refused later", () => {
  const load = async (queryKey: readonly string[], answer: () => Promise<unknown>) => {
    await client.fetchQuery({ queryKey, queryFn: answer, retry: false }).catch(() => null);
    return client.getQueryData(queryKey);
  };
  const fail = (error: Error) => () => Promise.reject(error);

  it.each([403, 404])("is gone after status %i, and doesn't return", async (status) => {
    expect(await load(["people"], async () => "earlier")).toBe("earlier");
    expect(await load(["people"], fail(new ApiError(status, "1")))).toBeUndefined();
    expect(await load(["people"], fail(new ServerUnreachableError()))).toBeUndefined();
  });

  it.each([new ApiError(500, "1"), new ApiError(409, "1"), new ServerUnreachableError()])(
    "stays after another failure (%s)",
    async (error) => {
      await load(["people"], async () => "earlier");
      expect(await load(["people"], fail(error))).toBe("earlier");
    },
  );

  it("doesn't affect the session, the site or other answers", async () => {
    await load(["groups"], async () => "others");
    await load(["people"], fail(new ApiError(403, "1")));
    expect(client.getQueryData(["groups"])).toBe("others");
    for (const queryKey of [sessionQuery.queryKey, siteQuery.queryKey]) {
      await load(queryKey, async () => "earlier");
      expect(await load(queryKey, fail(new ApiError(404, null)))).toBe("earlier");
    }
  });
});

describe("nextCheck", () => {
  const NOW = 1_000_000;
  const session = (
    expires_at: number | null,
    privilege: AuthenticatedSession["privilege"],
  ): Session => ({ ...ALICE, state: "authenticated", expires_at, privilege });
  const readOnly = { state: "read_only" } as const;

  it.each([
    ["no session", { state: "anonymous" } as const, 60_000],
    ["no expiry", session(null, readOnly), 60_000],
    ["a distant expiry", session(NOW + 900_000, readOnly), 60_000],
    ["a close expiry", session(NOW + 5_000, readOnly), 6_000],
    [
      "the end of elevation",
      session(NOW + 900_000, { state: "active", expires_at: NOW + 2_000 }),
      3_000,
    ],
    // Our clock is ahead of the server's. This must not cause a request every second.
    ["an expiry in the past", session(NOW - 5_000, readOnly), 60_000],
  ])("handles %s", (_, value, expected) => {
    expect(nextCheck(value, NOW)).toBe(expected);
  });
});
