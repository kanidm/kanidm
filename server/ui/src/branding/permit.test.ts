import {
  QueryObserver,
  focusManager,
  type QueryClient,
  type QueryKey,
} from "@tanstack/react-query";
import * as v from "valibot";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { Administration } from "@/api/administration";
import { Entry } from "@/api/entry";
import { ApiError } from "@/api/request";
import type { AuthenticatedSession } from "@/api/session";
import { administrationQuery, domainQuery } from "@/entry/queries";
import { checkSessionOnReturn, createQueryClient, sessionQuery } from "@/session/queries";
import type { Confirmation } from "./model";
import { maySend } from "./permit";
import { brandingQuery, type Read } from "./query";
import { EMPTY_DESIGN } from "./theme";

const SESSION: AuthenticatedSession = {
  state: "authenticated",
  session_id: "00000000-0000-4000-8000-000000000002",
  uuid: "00000000-0000-4000-8000-000000000001",
  spn: "alice@example.com",
  display_name: "Alice",
  ui_hints: [],
  expires_at: null,
  privilege: { state: "active", expires_at: 1_000 },
};
const YES = { view: true, create: true };
const ADMINISTRATION: Administration = {
  person: YES,
  group: YES,
  oauth2_client: YES,
  service_account: YES,
  custom_field: YES,
  domain: YES,
  dynamic_registration_available: false,
};
const domainWith = (present: "Grant" | "Deny", removed: "Grant" | "Deny") =>
  v.parse(Entry, {
    id: "00000000-0000-0000-0000-ffffff000025",
    extAccessCheck: {
      delete: false,
      search: "Grant",
      modifyPresent: present,
      modifyRemove: removed,
    },
  });
const READ: Read = { branding: { state: "unset", revision: "unset", theme: null }, epoch: 7 };
const KEYS: Record<string, QueryKey> = {
  "the session": sessionQuery.queryKey,
  "what the user can administer": administrationQuery.queryKey,
  "what the user can do": domainQuery(SESSION).queryKey,
  "the branding": brandingQuery.queryKey,
};

const from = { ...READ, design: EMPTY_DESIGN };
const about = { from, isStale: false, hasFailed: false };
const CONFIRMATIONS: Confirmation[] = [
  {
    kind: "publish",
    draft: { design: EMPTY_DESIGN, palette: null, isImported: false },
    ...about,
  },
  { kind: "reset", ...about },
];

let client: QueryClient;
const mayAny = () => CONFIRMATIONS.map((confirm) => maySend(client, confirm));
const queryOf = (queryKey: QueryKey) => {
  const query = client.getQueryCache().find({ queryKey });
  if (!query) {
    throw new Error("There is no such query");
  }
  return query;
};

beforeEach(() => {
  client = createQueryClient();
  client.setQueryData(sessionQuery.queryKey, SESSION);
  client.setQueryData(administrationQuery.queryKey, ADMINISTRATION);
  client.setQueryData(domainQuery(SESSION).queryKey, domainWith("Grant", "Grant"));
  client.setQueryData(brandingQuery.queryKey, READ);
  // Nothing gets an answer.
  vi.stubGlobal("fetch", () => new Promise(() => undefined));
});
afterEach(() => {
  client.clear();
  vi.unstubAllGlobals();
});

it("permits what everything permits at the moment", () => {
  expect(mayAny()).toEqual([true, true]);
});

describe.each(Object.entries(KEYS))("with %s", (_name, queryKey) => {
  it("not while it is being loaded again", () => {
    queryOf(queryKey).setState({ fetchStatus: "fetching" });
    expect(mayAny()).toEqual([false, false]);
  });

  it("not while that is paused", () => {
    queryOf(queryKey).setState({ fetchStatus: "paused" });
    expect(mayAny()).toEqual([false, false]);
  });

  it("not after that has failed", () => {
    queryOf(queryKey).setState({ status: "error", error: new ApiError(500, "1") });
    expect(mayAny()).toEqual([false, false]);
  });

  it("not without it", () => {
    client.removeQueries({ queryKey, exact: true });
    expect(mayAny()).toEqual([false, false]);
  });
});

it("finds out in the same task that the user has returned", () => {
  const stop = checkSessionOnReturn(client);
  client.mount();
  const stopObserving = new QueryObserver(client, {
    ...sessionQuery,
    refetchOnMount: false,
  }).subscribe(() => undefined);
  expect(mayAny()).toEqual([true, true]);
  focusManager.onFocus();
  // Nobody has been told yet.
  expect(mayAny()).toEqual([false, false]);
  stopObserving();
  client.unmount();
  stop();
});

it("only permits it for the branding that the user confirms", () => {
  // Also if it has the same content again.
  client.setQueryData(brandingQuery.queryKey, { ...READ, epoch: READ.epoch + 1 });
  expect(mayAny()).toEqual([false, false]);
});

it("does not use what is for the session before editing was unlocked again", () => {
  client.setQueryData(sessionQuery.queryKey, {
    ...SESSION,
    privilege: { state: "active", expires_at: 2_000 },
  });
  expect(mayAny()).toEqual([false, false]);
});

it("asks for each of them by itself", () => {
  client.setQueryData(domainQuery(SESSION).queryKey, domainWith("Deny", "Grant"));
  // Changing it needs both rights, and removing it only one.
  expect(mayAny()).toEqual([false, true]);
});

it("does not take a missing value for a permission", () => {
  const { domain: _domain, ...other } = ADMINISTRATION;
  client.setQueryData(administrationQuery.queryKey, other);
  expect(mayAny()).toEqual([false, false]);
});

it("needs a session", () => {
  client.setQueryData(sessionQuery.queryKey, { state: "anonymous" });
  expect(mayAny()).toEqual([false, false]);
});
