import { describe, expect, it, vi } from "vitest";
import { decide, describeScopes, nextStep } from "./authorise";
import { InvalidResponseError } from "./request";

const ACCOUNT = { uuid: "11111111-2222-4333-8444-555555555555", spn: "alice@example.com" };
const TX = "11111111-0000-4000-8000-00000000000a";

function respond(body: unknown) {
  const fetch = vi.fn<typeof globalThis.fetch>(async () =>
    Response.json(body, { headers: { "X-KANIDM-OPID": "1" } }),
  );
  vi.stubGlobal("fetch", fetch);
  return fetch;
}

describe("scopes", () => {
  it.each([
    [[], ["name"], []],
    [["openid"], ["name"], []],
    [["openid", "profile"], ["name"], []],
    [["openid", "email"], ["name", "email"], []],
    [["groups"], ["name", "groups"], []],
    [["groups_uuid"], ["name", "groups"], []],
    [["groups_name"], ["name", "groups"], []],
    [["groups_spn"], ["name", "groups"], []],
    [["groups", "groups_uuid", "groups_name", "groups_spn"], ["name", "groups"], []],
    [["ssh_publickeys", "groups", "email", "profile"], ["name", "email", "groups", "sshKeys"], []],
    [["openid", "supplement", "read"], ["name"], ["supplement", "read"]],
    // Only the exact names are known.
    [["Email", "groups_", "constructor"], ["name"], ["Email", "groups_", "constructor"]],
  ])("%j", (scopes, seen, other) => {
    expect(describeScopes(scopes)).toEqual({ seen, other });
  });
});

describe("locations", () => {
  it.each([
    ["https://app.example/callback?code=1#x", true],
    ["http://localhost:8080/", true],
    ["com.example.app:/callback?code=1", false],
    ["exampleapp://callback?code=1", false],
    // These only begin like one that is refused.
    ["database://callback", false],
    ["filesync:/callback", false],
  ])("goes to %s", async (address, isWeb) => {
    respond({ step: "redirect", location: address });
    expect(await decide(TX, "permit", "token")).toEqual({ address, isWeb });
  });

  it.each([
    "javascript:alert(1)",
    "JavaScript:alert(1)",
    " javascript:alert(1)",
    "java\tscript:alert(1)",
    "java\nscript:alert(1)",
    "\u0000javascript:alert(1)",
    "javascript://app.example/%0aalert(1)",
    "vbscript:x",
    "data:text/html,x",
    "blob:https://idm.example.com/1",
    "filesystem:https://idm.example.com/x",
    "file:///etc/passwd",
    "about:blank",
    "view-source:https://app.example/",
    "//app.example/",
    "/ui",
    "app.example",
    "",
    null,
    ["https://app.example/"],
  ])("refuses %j", async (location) => {
    respond({ step: "redirect", location });
    await expect(decide(TX, "permit", "token")).rejects.toBeInstanceOf(InvalidResponseError);
    await expect(nextStep(TX, new AbortController().signal)).rejects.toBeInstanceOf(
      InvalidResponseError,
    );
  });
});

describe("requests", () => {
  it.each(["permit", "reject"] as const)("sends the consent token to %s", async (decision) => {
    const fetch = respond({ step: "redirect", location: "https://app.example/" });
    await decide(TX, decision, "token");
    expect(fetch).toHaveBeenCalledExactlyOnceWith(
      `/v1/authorise/${TX}/_${decision}`,
      expect.objectContaining({ method: "POST", body: '{"consent_token":"token"}' }),
    );
  });

  it.each(["login", "verify", "consent", "denied"])(
    "does not accept %s as the answer to a decision",
    async (step) => {
      respond({
        step,
        client_name: "App",
        account: ACCOUNT,
        scopes: [],
        email: null,
        resources: [],
        consent_token: "token",
      });
      await expect(decide(TX, "permit", "token")).rejects.toBeInstanceOf(InvalidResponseError);
    },
  );

  it("keeps what it received out of errors", async () => {
    const consent = {
      step: "consent",
      client_name: "App",
      account: ACCOUNT,
      scopes: [],
      email: null,
      resources: [],
    };
    for (const body of [
      { ...consent, client_name: 1, consent_token: "secret-token" },
      { ...consent, account: undefined, consent_token: "secret-token" },
      { ...consent, consent_token: ["secret-token"] },
      { ...consent, consent_token: "" },
      { ...consent, resources: undefined, consent_token: "secret-token" },
      { step: "redirect", location: "data:text/html,secret-token" },
      { step: "secret-token" },
    ]) {
      respond(body);
      const error: unknown = await nextStep(TX, new AbortController().signal).catch(
        (reason: unknown) => reason,
      );
      expect(error).toBeInstanceOf(InvalidResponseError);
      expect(error).toHaveProperty("operationId", "1");
      const text = error instanceof Error ? `${error.stack} ${JSON.stringify(error.cause)}` : "";
      expect(text).not.toContain("secret-token");
    }
  });
});
