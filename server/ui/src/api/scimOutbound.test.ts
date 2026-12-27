import { afterEach, expect, it, vi } from "vitest";
import { InvalidResponseError } from "./request";
import {
  commit,
  createDestination,
  explain,
  getDetails,
  getStatus,
  listDestinations,
  preview,
  previewEnable,
  renameDestination,
  reviewRecovery,
  type AddressPolicy,
  type Status,
} from "./scimOutbound";

const destination = "00000000-0000-0000-0000-000000000001";
const revision = "00000000-0000-0000-0000-000000000002";
const actor = "00000000-0000-0000-0000-000000000003";
const rule = "00000000-0000-0000-0000-000000000004";
const status: Status = {
  destination,
  revision,
  enabled: false,
  paused: false,
  local_activation: "unavailable",
  last_credential_test: null,
  configured: false,
  endpoint: null,
  policy: {
    username_format: "unrestricted",
    allowed_domains: [],
    email_mode: "contacts",
    one_per_person_per_domain: false,
  },
  designation: null,
  loss_threshold: 1,
  pending_suspensions: 0,
  outstanding: 0,
  access: {
    configure: true,
    enable: true,
    endpoint: false,
    group: false,
    routing: false,
    display: false,
    designate: false,
    credential: false,
    rules: true,
    assign: false,
    retry: false,
  },
  rules: {},
};
const proposal = {
  revision,
  loss_threshold: 0,
  rules: { [rule]: { sources: [], primary: { Fixed: "sam" }, display_name: true, retired: true } },
};
const loss = { assignment: "00000000-0000-0000-0000-000000000005", person: actor, rule };
const review = { actor, destination, proposal, losses: [loss], previous_threshold: 1 };
const managedPolicy: AddressPolicy = {
  username_format: "email",
  allowed_domains: ["example.org"],
  email_mode: "managed_aliases",
  one_per_person_per_domain: true,
};

function respond(reply: unknown) {
  const fetch = vi.fn<typeof globalThis.fetch>(async () => Response.json(reply));
  vi.stubGlobal("fetch", fetch);
  return fetch;
}
afterEach(() => vi.unstubAllGlobals());

it("posts JSON and validates a built-in UUID without a standard version", async () => {
  const fetch = respond({ status });
  await expect(getStatus(destination, new AbortController().signal)).resolves.toEqual(status);
  expect(fetch).toHaveBeenCalledWith(
    `/v1/scim_outbound/${destination}/_query`,
    expect.objectContaining({
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: '"status"',
      credentials: "same-origin",
      redirect: "error",
      cache: "no-store",
    }),
  );
});

it.each([
  { input: "Generic", policy: status.policy },
  { input: { Stalwart: { domains: ["example.org"] } }, policy: managedPolicy },
  {
    input: { Stalwart: { domains: [] } },
    policy: { ...managedPolicy, allowed_domains: [] },
  },
  { input: null, policy: null },
  { input: managedPolicy, policy: managedPolicy },
  {
    input: { ...managedPolicy, allowed_domains: [] },
    policy: { ...managedPolicy, allowed_domains: [] },
  },
])("normalizes the policy in status ($input)", async ({ input, policy }) => {
  respond({ status: { ...status, policy: input } });
  const reply = await getStatus(destination, new AbortController().signal);
  expect(reply.policy).toEqual(policy);
});

it.each([
  { ...managedPolicy, username_format: "mail" },
  { ...managedPolicy, username_format: "unrestricted", allowed_domains: [] },
  { ...status.policy, allowed_domains: ["example.org"] },
  { ...status.policy, one_per_person_per_domain: true },
  { ...managedPolicy, email_mode: undefined },
  { ...managedPolicy, email_mode: "unknown" },
  { ...managedPolicy, allowed_domains: [1] },
  { ...managedPolicy, one_per_person_per_domain: "true" },
  { ...managedPolicy, Stalwart: { domains: ["example.org"] } },
  { Stalwart: { domains: ["example.org"], email_mode: "contacts" } },
])("rejects malformed policy %j", async (policy) => {
  respond({ status: { ...status, policy } });
  await expect(getStatus(destination, new AbortController().signal)).rejects.toThrow(
    InvalidResponseError,
  );
});

it.each([
  { destination: actor },
  { name: 3 },
  { rules: { [rule]: { ...proposal.rules[rule], name: 3 } } },
  { rules: { [rule]: { ...proposal.rules[rule], unknown: true } } },
  { access: { assign: true } },
  { outstanding: -1 },
])("rejects unexpected status %j", async (change) => {
  respond({ status: { ...status, ...change } });
  await expect(getStatus(destination, new AbortController().signal)).rejects.toThrow(
    InvalidResponseError,
  );
});

it("reads destination and rule names while accepting explicit null", async () => {
  for (const name of ["Provisioning", null]) {
    const reply = { ...status, name, rules: { [rule]: { ...proposal.rules[rule], name } } };
    respond({ status: reply });
    await expect(getStatus(destination, new AbortController().signal)).resolves.toEqual(reply);
  }
});

it("reads only the summaries returned by the destination catalog", async () => {
  const first = { destination, name: "Test", revision, enabled: false, paused: false };
  const second = { ...first, destination: actor, name: null, enabled: true, paused: true };
  const fetch = respond({ destinations: [first, second] });
  await expect(listDestinations()).resolves.toEqual([first, second]);
  expect(fetch).toHaveBeenCalledWith(
    "/v1/scim_outbound",
    expect.objectContaining({ method: "GET", cache: "no-store" }),
  );
  respond({ destinations: [] });
  await expect(listDestinations()).resolves.toEqual([]);
  respond({ destinations: [{ ...first, revision: "new" }] });
  await expect(listDestinations()).rejects.toThrow(InvalidResponseError);
});

it("reads revision-bound details with withheld sections kept distinct from empty sections", async () => {
  const details = {
    revision,
    outstanding: [loss],
    pending_suspensions: [{ ...loss, due_since: 1 }],
    held: [{ assignment: loss.assignment, person: null, rule: null }],
    unresolved: [{ provider_id: "synthetic", external_id: loss.assignment, active: null }],
  };
  const fetch = respond({ details });
  await expect(getDetails(status)).resolves.toEqual(details);
  expect(fetch).toHaveBeenCalledWith(
    `/v1/scim_outbound/${destination}/_query`,
    expect.objectContaining({ method: "POST", body: '"details"' }),
  );
  for (const current of [{ ...details, held: null, unresolved: [] }, null]) {
    respond({ details: current });
    await expect(getDetails(status)).resolves.toEqual(current);
  }
  for (const unexpected of [
    { ...details, revision: rule },
    { ...details, held: [{}] },
  ]) {
    respond({ details: unexpected });
    await expect(getDetails(status)).rejects.toThrow(InvalidResponseError);
  }
});

it("reads revision-bound enablement previews without treating withheld results as zero accounts", async () => {
  const enable_preview = { revision, accounts: [{ ...loss, issues: ["InvalidPrimary"] }] };
  const fetch = respond({ enable_preview });
  await expect(previewEnable(status)).resolves.toEqual(enable_preview);
  expect(fetch).toHaveBeenCalledWith(
    `/v1/scim_outbound/${destination}/_query`,
    expect.objectContaining({ method: "POST", body: '"preview_enable"' }),
  );
  respond({ enable_preview: null });
  await expect(previewEnable(status)).resolves.toBeNull();
  respond({ enable_preview: { ...enable_preview, revision: actor } });
  await expect(previewEnable(status)).rejects.toThrow(InvalidResponseError);
  respond({
    enable_preview: { ...enable_preview, accounts: [{ ...loss, issues: ["UnknownIssue"] }] },
  });
  await expect(previewEnable(status)).rejects.toThrow(InvalidResponseError);
});

it("creates with an optional name and renames the exact revision", async () => {
  const applied = { applied: { destination, revision: actor } };
  const settings = { endpoint: "https://example.org/scim/v2", policy: managedPolicy };
  for (const create of [settings, { ...settings, name: null }, { ...settings, name: "Test" }]) {
    const fetch = respond(applied);
    await expect(createDestination(create)).resolves.toEqual(applied);
    expect(fetch).toHaveBeenCalledWith(
      "/v1/scim_outbound",
      expect.objectContaining({ method: "POST", body: JSON.stringify({ command: { create } }) }),
    );
  }
  for (const name of ["Renamed", ""]) {
    const fetch = respond(applied);
    await expect(renameDestination(status, name)).resolves.toEqual(applied);
    expect(fetch).toHaveBeenCalledWith(
      "/v1/scim_outbound",
      expect.objectContaining({
        method: "POST",
        body: JSON.stringify({ destination, command: { rename_destination: { revision, name } } }),
      }),
    );
  }
  respond({ applied: { destination, revision } });
  await expect(renameDestination(status, "Renamed")).rejects.toThrow(InvalidResponseError);
});

it("uses the previous threshold at the exact boundary", async () => {
  const impact = { review, confirmation_required: false };
  respond({ impact });
  await expect(preview(status, actor, proposal)).resolves.toEqual(impact);
});

it("accepts an omitted rule name as confirmation of clearing the name", async () => {
  const clearing = {
    ...proposal,
    rules: { [rule]: { ...proposal.rules[rule], name: null } },
  };
  const impact = { review, confirmation_required: false };
  respond({ impact });
  await expect(preview(status, actor, clearing)).resolves.toEqual(impact);
});

it.each([
  review,
  { ...review, additions: [] },
  { ...review, additions: [{ ...loss, assignment: rule }] },
])("round-trips additions exactly as they appeared in the review", async (confirmation) => {
  const impact = { review: confirmation, confirmation_required: false };
  respond({ impact });
  const accepted = (await preview(status, actor, proposal)).review;
  const fetch = respond({ applied: { destination, revision: actor } });
  await commit(status, { apply: { proposal: accepted.proposal, confirmation: accepted } });
  const [path, request] = fetch.mock.calls[0]!;
  expect(path).toBe("/v1/scim_outbound");
  const body = request?.body;
  if (typeof body !== "string") throw new Error("Expected a JSON request body");
  expect(JSON.parse(body)).toEqual({
    destination,
    command: { apply: { proposal, confirmation } },
  });
});

it.each([
  { actor: rule },
  { destination: rule },
  { previous_threshold: 0 },
  { proposal: { ...proposal, revision: actor } },
  { proposal: { ...proposal, loss_threshold: 1 } },
  { proposal: { ...proposal, rules: { [rule]: { ...proposal.rules[rule], name: "Different" } } } },
  { losses: [{ ...loss, rule: actor }] },
  { additions: [{ ...loss, assignment: actor, rule: actor }] },
  { additions: [loss] },
])("rejects a mismatched review %j", async (change) => {
  respond({ impact: { review: { ...review, ...change }, confirmation_required: false } });
  await expect(preview(status, actor, proposal)).rejects.toThrow(InvalidResponseError);
});

it.each([
  "writer_unavailable",
  { applied: { destination: actor, revision: rule } },
  { applied: { destination, revision } },
])("never reports an unconfirmed write as applied (%j)", async (reply) => {
  respond(reply);
  await expect(commit(status, { apply: { proposal, confirmation: review } })).rejects.toThrow(
    InvalidResponseError,
  );
});

it("treats hidden, empty and malformed results separately", async () => {
  for (const explanation of [null, []]) {
    respond({ explanation });
    await expect(explain(destination, actor)).resolves.toEqual({ explanation });
  }
  respond({});
  await expect(explain(destination, actor)).rejects.toThrow(InvalidResponseError);
});

it("accepts sorted alias mappings and selectors but rejects a broader delivery scope", async () => {
  const selector = {
    required: true,
    sources: [{ Group: actor }, { Person: actor }],
    value: { Template: "{name}@example.org" },
  };
  const nobody = { ...selector, sources: [] };
  const mapping = {
    primary: { Fixed: "sam" },
    sources: [],
    display_name: true,
    retired: false,
    display_ownership: "ReportOnly" as const,
    display_mapping: { Template: "{displayname}" },
  };
  const change = {
    ...proposal,
    rules: { [rule]: { ...mapping, aliases: { [rule]: selector, [actor]: nobody } } },
  };
  const sorted = {
    ...mapping,
    aliases: { [actor]: nobody, [rule]: { ...selector, sources: selector.sources.toReversed() } },
  };
  function respondWith(value: unknown) {
    respond({
      impact: {
        review: { ...review, proposal: { ...proposal, rules: { [rule]: value } } },
        confirmation_required: false,
      },
    });
  }
  respondWith(sorted);
  await expect(preview(status, actor, change)).resolves.toMatchObject({
    confirmation_required: false,
  });
  for (const altered of [
    { ...sorted, aliases: { ...sorted.aliases, [actor]: { ...nobody, sources: null } } },
    { ...sorted, aliases: { ...sorted.aliases, [rule]: { ...selector, required: false } } },
    { ...sorted, display_mapping: null },
    { ...sorted, display_ownership: "Authoritative" },
  ]) {
    respondWith(altered);
    await expect(preview(status, actor, change)).rejects.toThrow(InvalidResponseError);
  }
});

it.each([
  "disabled",
  "paused",
  "inactive",
  "not_designated",
  "unavailable",
  "credential_rejected",
  "held",
  "changed",
  "busy",
])("distinguishes a blocked operation from successful reconciliation (%s)", async (reason) => {
  const blocked = { writer_blocked: reason };
  respond(blocked);
  await expect(commit(status, { retry: { person: actor, rule, revision } })).resolves.toEqual(
    blocked,
  );
});

it.each([
  "reconciled",
  "activated",
  "deactivated",
  "drained",
  { writer_blocked: "future" },
  { applied: { destination, revision: actor } },
])("rejects mismatched credential test replies %j", async (reply) => {
  respond(reply);
  await expect(commit(status, { test_credential: { revision } })).rejects.toThrow(
    InvalidResponseError,
  );
});

it("enablement requires a new revision of the requested destination", async () => {
  const command = { enable: { revision, generation: actor } };
  for (const reply of [
    "activated",
    { applied: { destination: actor, revision: rule } },
    { applied: { destination, revision } },
  ]) {
    respond(reply);
    await expect(commit(status, command)).rejects.toThrow(InvalidResponseError);
  }
  const reply = { applied: { destination, revision: rule } };
  respond(reply);
  await expect(commit(status, command)).resolves.toEqual(reply);
});

it("distinguishes a permanent drain from temporary deactivation", async () => {
  const drain = { revision, generation: actor };
  respond("deactivated");
  await expect(commit(status, { drain })).rejects.toThrow(InvalidResponseError);
  respond("drained");
  await expect(commit(status, { deactivate: drain })).rejects.toThrow(InvalidResponseError);
  respond("drained");
  await expect(commit(status, { drain })).resolves.toBe("drained");
});

it.each([{ local_activation: "force" }, { paused: "false" }, { last_credential_test: -1 }])(
  "rejects malformed writer status %j",
  async (change) => {
    respond({ status: { ...status, ...change } });
    await expect(getStatus(destination, new AbortController().signal)).rejects.toThrow(
      InvalidResponseError,
    );
  },
);

const health = {
  seen_at: 1,
  completed_at: null,
  held: 0,
  unresolved: 0,
  suspension_due_since: null,
  failure: null,
  recovery_required: false,
  drained: false,
};

it.each([
  { seen_at: -1 },
  { completed_at: 1.75 },
  { suspension_due_since: "unknown" },
  { held: null },
  { unresolved: -1 },
  { failure: { reason: "credential_rejected", since: null, quarantined_until: null } },
  { failure: { reason: "unknown", since: 1, quarantined_until: null } },
  { failure: { reason: "unavailable", since: 1, quarantined_until: -2 } },
  { recovery_required: undefined },
  { drained: 0 },
])("rejects an incomplete or invalid health report %j", async (change) => {
  respond({ status: { ...status, health: { ...health, ...change } } });
  await expect(getStatus(destination, new AbortController().signal)).rejects.toThrow(
    InvalidResponseError,
  );
});

it.each(["credential_rejected", "unreachable", "unavailable"])(
  "only exposes the typed %s failure evidence",
  async (reason) => {
    const failure = { reason, since: 0, quarantined_until: 12 };
    respond({
      status: {
        ...status,
        health: { ...health, failure: { ...failure, raw: "synthetic-private-response" } },
      },
    });
    await expect(getStatus(destination, new AbortController().signal)).resolves.toEqual({
      ...status,
      health: { ...health, failure },
    });
  },
);

const recoveryStatus = {
  ...status,
  designation: { replica: actor, generation: rule },
};
const recovery = {
  destination,
  revision,
  generation: rule,
  evidence: "opaque-inventory",
  unresolved: 2,
};

it("binds recovery review to the exact destination, revision and generation", async () => {
  const fetch = respond({ recovery_review: recovery });
  await expect(reviewRecovery(recoveryStatus)).resolves.toEqual({ recovery_review: recovery });
  expect(fetch).toHaveBeenCalledWith(
    "/v1/scim_outbound",
    expect.objectContaining({
      body: JSON.stringify({
        destination,
        command: { review_recovery: { revision, generation: rule } },
      }),
    }),
  );
});

it.each([
  { destination: actor },
  { revision: actor },
  { generation: actor },
  { unresolved: -1 },
  { evidence: "" },
  { provider_users: ["unapproved"] },
])("rejects mismatched or malformed recovery evidence %j", async (change) => {
  respond({ recovery_review: { ...recovery, ...change } });
  await expect(reviewRecovery(recoveryStatus)).rejects.toThrow(InvalidResponseError);
});

it.each([{ recovery_review: null }, "writer_unavailable", { writer_blocked: "busy" }])(
  "preserves unavailable or unnecessary recovery without inventing evidence %j",
  async (reply) => {
    respond(reply);
    await expect(reviewRecovery(recoveryStatus)).resolves.toEqual(reply);
  },
);

it("submits the complete reviewed recovery and both explicit attestations", async () => {
  const command = {
    finish_recovery: {
      review: recovery,
      previous_writer_isolated: true as const,
      inflight_work_accounted_for: true as const,
    },
  };
  const fetch = respond("recovery_finished");
  await expect(commit(recoveryStatus, command)).resolves.toBe("recovery_finished");
  expect(fetch).toHaveBeenCalledWith(
    "/v1/scim_outbound",
    expect.objectContaining({
      body: JSON.stringify({ destination, command }),
    }),
  );
  respond("reconciled");
  await expect(commit(recoveryStatus, command)).rejects.toThrow(InvalidResponseError);
  respond("recovery_finished");
  await expect(commit(status, { test_credential: { revision } })).rejects.toThrow(
    InvalidResponseError,
  );
});

it.each([undefined, null, "true", 0])(
  "requires an explicit boolean enable capability (%j)",
  async (enable) => {
    respond({ status: { ...status, access: { ...status.access, enable } } });
    await expect(getStatus(destination, new AbortController().signal)).rejects.toThrow(
      InvalidResponseError,
    );
  },
);

it("keeps stop authority independent of saved-rule enable/recovery authority", async () => {
  const repair = { ...status, access: { ...status.access, configure: true, enable: false } };
  respond({ status: repair });
  await expect(getStatus(destination, new AbortController().signal)).resolves.toEqual(repair);
});
