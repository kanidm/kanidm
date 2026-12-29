import { afterEach, describe, expect, it, vi } from "vitest";
import {
  applyRegistrationPolicy,
  getRegistrationGrants,
  getRegistrationStatus,
  revokeRegistration,
  type GrantFilters,
  type PolicyCommand,
} from "./dynamicRegistration";
import { InvalidResponseError, ServerUnreachableError } from "./request";

const RESOURCE = "9b1585e1-fdd7-4232-a7bd-c337770ebe00";
const GENERATION = "8279bd6c-44f5-415e-a374-cc124acbb379";
const REGISTRATION = "cd4f9920-ea0f-4fc5-b2e2-fe651eb363ae";
const PERSON = "00000000-0000-0000-0000-000000000001";
const GRANT = "f48c5c25-f978-411c-9ed8-02334b8fe57b";
const REPLICA = "07eef592-d147-44ad-9560-3d5173167c26";
const OPERATION = "bd614d85-fda7-4b17-9eae-b72b7bee194d";
const PATH = `/v1/oauth2/${RESOURCE}/_registration`;
const REVISION = "0b7d4e3a-5c1f-8a26-9d40-6e2f1c8b7a35";
const NOW = 1_800_000_000;

// The status, grants, applied and revoked fixtures match the serialized Rust Reply variants.
const STATUS = {
  policy: {
    allowed_profiles: ["interactive", "background_dpop"],
    generation: GENERATION,
    revision: REVISION,
    scopes: ["openid", "read"],
    eligible: [PERSON],
    eligible_hidden: true,
    keys: [{ id: "key-1", status: "valid", valid_from: NOW - 30 }],
  },
  conflicting_generations: [],
  introspection_requires_authentication: true,
  introspection_credential_configured: false,
};
const CURSOR = { registration: REGISTRATION, person: PERSON, grant: GRANT };
const FILTERS = {
  registration: null,
  person: null,
  include_inactive: false,
  after: null,
  limit: 100,
} satisfies GrantFilters;
const SUMMARY = { registration: REGISTRATION, people: 2, grants: 101, can_revoke: true };
const GRANT_ROW = {
  ...CURSOR,
  person_name: "sample@idm.example",
  unverified_label: "Example application",
  scopes: ["read"],
  resources: ["https://mail.example/jmap", "mail.example"],
  state: "active",
  authorised_at: NOW - 900,
  issued_at: NOW - 60,
  expires_at: NOW + 900,
};
const PAGE = {
  replica: REPLICA,
  observed_at: NOW,
  partial: true,
  registrations: [SUMMARY],
  grants: [GRANT_ROW],
  next: CURSOR,
};
const APPLIED = { generation: GENERATION };
const REVOKED = { grants: 1, observed_at: NOW };
const ENABLE = {
  enable: { allowed_profiles: ["interactive"], scopes: ["read"], eligible: [] },
} satisfies PolicyCommand;
const SET_SCOPES = {
  set_scopes: { generation: GENERATION, revision: REVISION, scopes: ["openid"] },
};
const UPDATE_ELIGIBLE = {
  update_eligible: { generation: GENERATION, revision: REVISION, add: [PERSON], remove: [] },
};
const DISABLE = { disable: { generation: GENERATION } };

function answerWith(body: unknown, status = 200) {
  const fetch = vi.fn<typeof globalThis.fetch>(async () =>
    Response.json(body, { status, headers: { "X-KANIDM-OPID": OPERATION } }),
  );
  vi.stubGlobal("fetch", fetch);
  return fetch;
}

afterEach(() => vi.unstubAllGlobals());

describe("registration status", () => {
  it("sends the unit query and reads the status reply", async () => {
    const fetch = answerWith({ status: STATUS });
    await expect(getRegistrationStatus(RESOURCE)).resolves.toEqual(STATUS);
    expect(fetch).toHaveBeenCalledExactlyOnceWith(
      `${PATH}/_query`,
      expect.objectContaining({ method: "POST", body: '"status"' }),
    );
  });

  it.each([
    { ...STATUS, policy: null, conflicting_generations: [GENERATION, REGISTRATION] },
    { ...STATUS, policy: { ...STATUS.policy, allowed_profiles: null } },
  ])("accepts a nullable policy and historical profiles", async (status) => {
    answerWith({ status });
    await expect(getRegistrationStatus(RESOURCE)).resolves.toEqual(status);
  });

  it.each([
    { grants: PAGE },
    { status: { ...STATUS, policy: undefined } },
    // A change could otherwise be sent without what the user saw.
    { status: { ...STATUS, policy: { ...STATUS.policy, revision: undefined } } },
    { status: { ...STATUS, conflicting_generations: ["bad"] } },
    { status: { ...STATUS, policy: { ...STATUS.policy, allowed_profiles: ["unknown"] } } },
  ])("rejects an invalid status response", async (reply) => {
    answerWith(reply);
    await expect(getRegistrationStatus(RESOURCE)).rejects.toBeInstanceOf(InvalidResponseError);
  });
});

describe("registration grants", () => {
  it("keeps explicit null filters and the page limit on the wire", async () => {
    const fetch = answerWith({ grants: PAGE });
    await expect(getRegistrationGrants(RESOURCE, FILTERS)).resolves.toEqual(PAGE);
    expect(fetch).toHaveBeenCalledExactlyOnceWith(
      `${PATH}/_query`,
      expect.objectContaining({ method: "POST", body: JSON.stringify({ grants: FILTERS }) }),
    );
  });

  it("sends a cursor and rejects on caller cancellation", async () => {
    const fetch = vi.fn<typeof globalThis.fetch>(
      (_path, options) =>
        new Promise((_, reject) => {
          options?.signal?.addEventListener("abort", () => reject(options.signal?.reason));
        }),
    );
    vi.stubGlobal("fetch", fetch);
    const controller = new AbortController();
    const filters = {
      ...FILTERS,
      registration: REGISTRATION,
      person: PERSON,
      include_inactive: true,
      after: CURSOR,
    };
    const pending = getRegistrationGrants(RESOURCE, filters, controller.signal);
    controller.abort();
    await expect(pending).rejects.toBe(controller.signal.reason);
    expect(fetch).toHaveBeenCalledExactlyOnceWith(
      `${PATH}/_query`,
      expect.objectContaining({ method: "POST", body: JSON.stringify({ grants: filters }) }),
    );
  });

  it("accepts omitted and null optional grant fields and defaults absent revocation metadata", async () => {
    const grant = {
      ...CURSOR,
      scopes: ["read"],
      resources: [],
      state: "blocked",
      authorised_at: -1,
      issued_at: NOW,
      revoked_at: null,
    };
    const summary = { registration: REGISTRATION, people: 1, grants: 1 };
    const page = { ...PAGE, registrations: [summary], grants: [grant], next: null };
    answerWith({ grants: page });
    await expect(getRegistrationGrants(RESOURCE, FILTERS)).resolves.toEqual({
      ...page,
      registrations: [{ ...summary, can_revoke: false }],
    });
  });

  it.each([
    ["replica", { ...PAGE, replica: "bad" }],
    ["observation time", { ...PAGE, observed_at: -1 }],
    ["cursor", { ...PAGE, next: { ...CURSOR, person: null } }],
    ["missing cursor", { ...PAGE, next: undefined }],
    ["grant state", { ...PAGE, grants: [{ ...GRANT_ROW, state: "unknown" }] }],
    ["grant label", { ...PAGE, grants: [{ ...GRANT_ROW, unverified_label: true }] }],
    ["grant resource", { ...PAGE, grants: [{ ...GRANT_ROW, resources: [true] }] }],
    ["fractional issue time", { ...PAGE, grants: [{ ...GRANT_ROW, issued_at: NOW + 0.5 }] }],
    ["out-of-range expiry", { ...PAGE, grants: [{ ...GRANT_ROW, expires_at: 8_640_000_000_001 }] }],
    ["count", { ...PAGE, registrations: [{ ...SUMMARY, grants: Number.MAX_SAFE_INTEGER + 1 }] }],
    ["revocation hint", { ...PAGE, registrations: [{ ...SUMMARY, can_revoke: null }] }],
  ])("rejects a malformed %s", async (_field, grants) => {
    answerWith({ grants });
    await expect(getRegistrationGrants(RESOURCE, FILTERS)).rejects.toBeInstanceOf(
      InvalidResponseError,
    );
  });
});

describe("registration mutations", () => {
  it.each([ENABLE, SET_SCOPES, UPDATE_ELIGIBLE])(
    "sends a policy command as tagged JSON",
    async (command) => {
      const fetch = answerWith({ applied: APPLIED });
      await expect(applyRegistrationPolicy(RESOURCE, command)).resolves.toEqual(APPLIED);
      expect(fetch).toHaveBeenCalledExactlyOnceWith(
        PATH,
        expect.objectContaining({ method: "POST", body: JSON.stringify(command) }),
      );
    },
  );

  it("accepts the revocation result when disabling a policy generation", async () => {
    answerWith({ revoked: REVOKED });
    await expect(applyRegistrationPolicy(RESOURCE, DISABLE)).resolves.toEqual(REVOKED);
  });

  it.each([
    { revoked: REVOKED },
    { applied: { generation: null } },
    { applied: { generation: REGISTRATION } },
    { applied: APPLIED, revoked: REVOKED },
  ])("rejects unrelated success replies for a policy edit", async (reply) => {
    const fetch = answerWith(reply);
    await expect(applyRegistrationPolicy(RESOURCE, SET_SCOPES)).rejects.toMatchObject({
      name: "InvalidResponseError",
      operationId: OPERATION,
    });
    expect(fetch).toHaveBeenCalledTimes(1);
  });

  it("requires the newly enabled generation in a success reply", async () => {
    const fetch = answerWith({ applied: { generation: null } });
    await expect(applyRegistrationPolicy(RESOURCE, ENABLE)).rejects.toBeInstanceOf(
      InvalidResponseError,
    );
    expect(fetch).toHaveBeenCalledTimes(1);
  });

  it("sends only the reviewed grants and returns the revocation and operation ID", async () => {
    const fetch = answerWith({ revoked: REVOKED });
    await expect(revokeRegistration(RESOURCE, REGISTRATION, [GRANT])).resolves.toEqual({
      ...REVOKED,
      operationId: OPERATION,
    });
    expect(fetch).toHaveBeenCalledExactlyOnceWith(
      PATH,
      expect.objectContaining({
        method: "POST",
        body: JSON.stringify({
          revoke_registration: { registration: REGISTRATION, reviewed: [GRANT] },
        }),
      }),
    );
  });

  it("rejects an applied reply when a revocation count is expected", async () => {
    answerWith({ applied: APPLIED });
    await expect(applyRegistrationPolicy(RESOURCE, DISABLE)).rejects.toBeInstanceOf(
      InvalidResponseError,
    );
    await expect(revokeRegistration(RESOURCE, REGISTRATION, [GRANT])).rejects.toBeInstanceOf(
      InvalidResponseError,
    );
  });

  it("redacts an unexpected credential reply when reporting an invalid response", async () => {
    answerWith({ introspection_credential: { client_id: "sample", secret: "example-password" } });
    await expect(applyRegistrationPolicy(RESOURCE, ENABLE)).rejects.toMatchObject({
      name: "InvalidResponseError",
      operationId: OPERATION,
      cause: "The cause is not kept",
    });
  });

  it("preserves a conflict as an API error", async () => {
    const fetch = answerWith("invalidstate", 409);
    await expect(revokeRegistration(RESOURCE, REGISTRATION, [GRANT])).rejects.toMatchObject({
      name: "ApiError",
      status: 409,
      operationId: OPERATION,
      code: "invalidstate",
    });
    expect(fetch).toHaveBeenCalledTimes(1);
  });

  it("leaves the result unknown on a network failure without retrying", async () => {
    const fetch = vi.fn<typeof globalThis.fetch>().mockRejectedValue(new TypeError("fetch failed"));
    vi.stubGlobal("fetch", fetch);
    await expect(revokeRegistration(RESOURCE, REGISTRATION, [GRANT])).rejects.toBeInstanceOf(
      ServerUnreachableError,
    );
    expect(fetch).toHaveBeenCalledTimes(1);
  });
});
