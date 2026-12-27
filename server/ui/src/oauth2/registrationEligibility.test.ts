import { afterEach, expect, it, vi } from "vitest";
import { resolveEligible } from "./registrationEligibility";

const PERSON = "aaaaaaaa-0000-0000-0000-000000000001";
const GROUP = "aaaaaaaa-0000-0000-0000-000000000002";
const signal = new AbortController().signal;
const access = { delete: false, search: "Grant", modifyPresent: "Deny", modifyRemove: "Deny" };

function show(id: string, classes: string[]) {
  return { id, class: classes, extAccessCheck: access };
}

/** Each is the entry that the server finds, or a status. */
function respond(person: object | number, group: object | number) {
  const fetch = vi.fn<(path: string) => Promise<Response>>(async (path) => {
    const answer = path.startsWith("/scim/v1/Person/") ? person : group;
    return typeof answer === "number"
      ? Response.json(answer === 404 ? "nomatchingentries" : null, { status: answer })
      : Response.json(answer);
  });
  vi.stubGlobal("fetch", fetch);
  return fetch;
}

afterEach(() => vi.unstubAllGlobals());

it("resolves an exact SPN via typed directory endpoints, including dynamic groups", async () => {
  const fetch = respond(404, show(GROUP, ["group", "dyngroup"]));
  await expect(resolveEligible("team@example.com", signal)).resolves.toBe(GROUP);
  expect(fetch.mock.calls.map(([path]) => path)).toEqual([
    "/scim/v1/Person/team%40example.com?extAccessCheck=true",
    "/scim/v1/Group/team%40example.com?extAccessCheck=true",
  ]);
});

it("resolves a UUID without a visible name", async () => {
  const fetch = respond(show(PERSON, []), 404);
  await expect(resolveEligible(PERSON.toUpperCase(), signal)).resolves.toBe(PERSON);
  expect(fetch.mock.calls[0]?.[0]).toBe(`/scim/v1/Person/${PERSON}?extAccessCheck=true`);
});

it("refuses another entry than the one with the UUID", async () => {
  respond(show(GROUP, ["person"]), 404);
  await expect(resolveEligible(PERSON, signal)).rejects.toMatchObject({ reason: "unavailable" });
});

it("refuses an ambiguous name instead of selecting the first entry", async () => {
  respond(show(PERSON, ["person"]), show(GROUP, ["group"]));
  await expect(resolveEligible("team", signal)).rejects.toMatchObject({ reason: "ambiguous" });
});

it("refuses a name with no visible eligible entry", async () => {
  respond(404, 404);
  await expect(resolveEligible("unknown", signal)).rejects.toMatchObject({ reason: "missing" });
});

it("refuses a lookup that failed in part even when the other endpoint matched", async () => {
  respond(show(PERSON, ["person"]), 500);
  await expect(resolveEligible("team", signal)).rejects.toMatchObject({ reason: "unavailable" });
});

it("preserves authentication failures for the shared session handler", async () => {
  respond(401, 401);
  await expect(resolveEligible("team", signal)).rejects.toMatchObject({ status: 401 });
});

it.each(["team, other", "team other", "cn=team", "name=team,dc=example"])(
  "refuses %j, which the server would take for a part of it",
  async (name) => {
    const fetch = respond(404, show(GROUP, ["group"]));
    await expect(resolveEligible(name, signal)).rejects.toMatchObject({ reason: "missing" });
    expect(fetch).not.toHaveBeenCalled();
  },
);
