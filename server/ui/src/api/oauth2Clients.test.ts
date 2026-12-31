import { afterEach, describe, expect, it, vi } from "vitest";
import { getEntry, saveEntry } from "./entry";
import {
  addFixedId,
  addResource,
  removeAddress,
  removeFixedId,
  removeResource,
  setClaimValues,
  setImage,
  setScopes,
} from "./oauth2Clients";

const { signal } = new AbortController();
const ID = "11111111-2222-4333-8444-555555555555";
const access = (search: unknown, modifyPresent: unknown, modifyRemove: unknown) => ({
  extAccessCheck: { ident: ID, delete: false, search, modifyPresent, modifyRemove },
});

function answerWith(body: unknown) {
  const fetch = vi.fn<
    (path: string, options: { method: string; body?: unknown }) => Promise<Response>
  >(async () => Response.json(body));
  vi.stubGlobal("fetch", fetch);
  return fetch;
}

afterEach(() => vi.unstubAllGlobals());

describe("getEntry", () => {
  it("has what only an OAuth2 client has", async () => {
    const [staff, admins] = ["staff@example.com", "admins@example.com"].map((group) => ({
      group,
      groupUuid: `uuid of ${group}`,
    }));
    const reference = (group = staff) => ({ value: group?.group, uuid: group?.groupUuid });
    const fetch = answerWith({
      id: ID,
      name: "wiki",
      oauth2_rs_origin_landing: "https://wiki.example/",
      oauth2_prefer_short_username: true,
      oauth2_refresh_token_expiry: 5400,
      oauth2_rs_scope_map: [{ ...staff, scopes: ["openid"] }],
      oauth2_rs_claim_map: [
        { ...staff, claim: "role", joinChar: ",", values: ["a"] },
        { ...staff, claim: "team", joinChar: ";", values: ["b"] },
        { ...admins, claim: "role", joinChar: ",", values: ["c"] },
      ],
      image: ["a/b"],
      ...access("Grant", "Grant", "Grant"),
    });
    const { client, texts } = await getEntry("oauth2_client", ID, signal);
    expect(fetch.mock.calls[0]?.[0]).toContain(`/scim/v1/OAuth2Service/${ID}`);
    expect(texts).toEqual({
      name: "wiki",
      oauth2_rs_origin_landing: "https://wiki.example/",
      oauth2_prefer_short_username: "true",
      oauth2_refresh_token_expiry: "5400",
    });
    expect(client).toEqual({
      addresses: [],
      resources: [],
      fixedIds: [],
      scopes: [{ group: reference(), scopes: ["openid"] }],
      extraScopes: [],
      claims: [
        {
          name: "role",
          format: "csv",
          groups: [
            { group: reference(), values: ["a"] },
            { group: reference(admins), values: ["c"] },
          ],
        },
        { name: "team", format: "array", groups: [{ group: reference(), values: ["b"] }] },
      ],
      keys: [],
      image: `/v1/oauth2/${ID}/_image?a%2Fb`,
    });
  });

  it("has the settings of ADFS compatibility mode", async () => {
    answerWith({
      id: ID,
      oauth2_rs_adfs_compat: true,
      oauth2_rs_adfs_client_id: ["1b4e28ba-2fa1-41d2-883f-0016d3cca427"],
      ...access("Grant", "Grant", "Grant"),
    });
    const { client, texts } = await getEntry("oauth2_client", ID, signal);
    expect(texts.oauth2_rs_adfs_compat).toBe("true");
    expect(client.fixedIds).toEqual(["1b4e28ba-2fa1-41d2-883f-0016d3cca427"]);
  });

  it.each([
    ["one resource", "https://api.example/", ["https://api.example/"]],
    ["several resources", ["urn:a:b", "https://api.example/"], ["urn:a:b", "https://api.example/"]],
  ])("has %s", async (_name, oauth2_rs_resource_indicators, resources) => {
    answerWith({
      id: ID,
      oauth2_rs_resource_indicators,
      ...access("Grant", "Grant", "Grant"),
    });
    const { client } = await getEntry("oauth2_client", ID, signal);
    expect(client.resources).toEqual(resources);
  });

  it("only needs one kind of access for some actions", async () => {
    const all = ["key_action_rotate", "oauth2_rs_basic_secret", "oauth2_rs_origin"] as const;
    const [rotate, secret, origin] = all;
    answerWith({
      id: ID,
      ...access({ Allow: [origin] }, { Allow: [rotate, origin] }, { Allow: [secret] }),
    });
    const { canSet, canRemove, canChange } = await getEntry("oauth2_client", ID, signal);
    expect(all.filter(canSet)).toEqual([rotate, origin]);
    expect(all.filter(canRemove)).toEqual([secret]);
    expect(all.filter(canChange)).toEqual([]);
  });
});

it("saves settings with their type", async () => {
  const fetch = answerWith({ id: ID, ...access("Grant", "Grant", "Grant") });
  await saveEntry(ID, {
    name: "true",
    oauth2_consent_prompt_enable: "false",
    oauth2_refresh_token_expiry: "5400",
  });
  expect(JSON.parse(String(fetch.mock.calls[0]?.[1].body))).toMatchObject({
    name: "true",
    oauth2_consent_prompt_enable: false,
    oauth2_refresh_token_expiry: 5400,
  });
});

it("changes one thing at a time", async () => {
  const fetch = answerWith(null);
  await setScopes(ID, "_scopemap", "a/b", ["openid"]);
  await setClaimValues(ID, "role", "staff", ["a"]);
  await removeAddress(ID, "https://a.example/");
  await setImage(ID, new File(["x"], "logo.png", { type: "image/png" }));
  await addResource(ID, "urn:a:b");
  await removeResource(ID, "urn:a:b");
  await addFixedId(ID, "a");
  await removeFixedId(ID, "a");
  const [scopes, claim, address, image, added, removed, addedId, removedId] = fetch.mock.calls;
  expect(scopes).toMatchObject([`/v1/oauth2/${ID}/_scopemap/a%2Fb`, { body: '["openid"]' }]);
  expect(claim).toMatchObject([`/v1/oauth2/${ID}/_claimmap/role/staff`, { body: '["a"]' }]);
  expect(address).toMatchObject([
    `/v1/oauth2/${ID}/_attr/oauth2_rs_origin`,
    { method: "DELETE", body: '["https://a.example/"]' },
  ]);
  const ids = `/v1/oauth2/${ID}/_attr/oauth2_rs_adfs_client_id`;
  expect(addedId).toMatchObject([ids, { method: "POST", body: '["a"]' }]);
  expect(removedId).toMatchObject([ids, { method: "DELETE", body: '["a"]' }]);
  const resources = `/v1/oauth2/${ID}/_attr/oauth2_rs_resource_indicators`;
  expect(added).toMatchObject([resources, { method: "POST", body: '["urn:a:b"]' }]);
  expect(removed).toMatchObject([resources, { method: "DELETE", body: '["urn:a:b"]' }]);
  expect(image?.[1]).toMatchObject({ headers: { Accept: "application/json" } });
  expect(image?.[1].body).toBeInstanceOf(FormData);
});
