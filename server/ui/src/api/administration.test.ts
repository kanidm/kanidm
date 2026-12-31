import { afterEach, describe, expect, it, vi } from "vitest";
import {
  addMember,
  contains,
  deleteEntry,
  getAdministration,
  isPastEnd,
  isTooMany,
  isUnknownName,
  listEntries,
} from "./administration";
import { ApiError, InvalidResponseError } from "./request";

const { signal } = new AbortController();

function answerWith(body: unknown, status = 200) {
  const fetch = vi.fn<
    (path: string, options: { method: string; body?: string }) => Promise<Response>
  >(async () => Response.json(body, { status }));
  vi.stubGlobal("fetch", fetch);
  return fetch;
}
const errorOf = (promise: Promise<unknown>) => promise.catch((error: unknown) => error);

afterEach(() => vi.unstubAllGlobals());

describe("getAdministration", () => {
  const access = { view: true, create: false };
  const permissions = {
    person: access,
    group: access,
    oauth2_client: access,
    service_account: access,
    custom_field: access,
  };

  it("defaults absent registration availability to false", async () => {
    answerWith(permissions);
    await expect(getAdministration(signal)).resolves.toEqual({
      ...permissions,
      dynamic_registration_available: false,
    });
  });

  it("reads registration availability and access to outbound SCIM and settings from the server", async () => {
    const administration = {
      ...permissions,
      scim_outbound: { view: true, create: true },
      domain: { view: true, create: false },
      dynamic_registration_available: true,
    };
    answerWith(administration);
    await expect(getAdministration(signal)).resolves.toEqual(administration);
  });

  it.each([null, "false", 0])(
    "rejects malformed registration availability %j",
    async (available) => {
      answerWith({ ...permissions, dynamic_registration_available: available });
      await expect(getAdministration(signal)).rejects.toBeInstanceOf(InvalidResponseError);
    },
  );
});

describe("listEntries", () => {
  it("asks for a page by name", async () => {
    const fetch = answerWith({ totalResults: 0, resources: [] });
    const filter = contains(["name", "displayname"], 'a "b" & c');
    expect(filter).toBe('(name co "a \\"b\\" & c" or displayname co "a \\"b\\" & c")');
    const range = { start: 25, count: 25 };
    expect(await listEntries("person", { filter, range }, signal)).toEqual({
      total: 0,
      entries: [],
    });
    const url = new URL(fetch.mock.calls[0]?.[0] ?? "", "https://idm.example.com");
    expect(url.pathname).toBe("/scim/v1/Person");
    expect(Object.fromEntries(url.searchParams)).toMatchObject({
      filter,
      startIndex: "26",
      count: "25",
      sortBy: "name",
      extAccessCheck: "true",
    });
  });
});

describe("changes", () => {
  it("name what they are about", async () => {
    const fetch = answerWith(null);
    await addMember("staff", "alice");
    await deleteEntry("some id");
    expect(fetch.mock.calls.map(([path, { method, body }]) => [method, path, body])).toEqual([
      ["POST", "/v1/group/staff/_attr/member", '["alice"]'],
      ["DELETE", "/scim/v1/Entry/some%20id", undefined],
    ]);
  });
});

describe("errors", () => {
  it.each([
    ["resourcelimit", isTooMany],
    ["sc0029paginationoutofbounds", isPastEnd],
    [{ plugin: { referentialintegrity: "Uuid referenced not found" } }, isUnknownName],
  ])("recognises %j", async (body, matches) => {
    answerWith(body, 400);
    const error = await errorOf(listEntries("group", {}, signal));
    expect(error).toBeInstanceOf(ApiError);
    expect([isTooMany, isPastEnd, isUnknownName].filter((is) => is(error))).toEqual([matches]);
  });

  it("does not take another plugin for an unknown name", async () => {
    answerWith({ plugin: { base: "Something" } }, 400);
    expect(isUnknownName(await errorOf(listEntries("group", {}, signal)))).toBe(false);
  });
});
