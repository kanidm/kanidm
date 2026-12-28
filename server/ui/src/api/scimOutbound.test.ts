import { afterEach, describe, expect, it, vi } from "vitest";
import { InvalidResponseError } from "./request";
import {
  WriterError,
  applyReview,
  change as changeDestination,
  createDestination,
  explain,
  getDetails,
  getStatus,
  listDestinations,
  operate,
  preview,
  previewAllowedDomains,
  reviewRecovery,
  saveRule,
  takeOver,
  type Status,
} from "./scimOutbound";

const destination = "00000000-0000-0000-0000-000000000001";
const revision = "00000000-0000-0000-0000-000000000002";
const actor = "00000000-0000-0000-0000-000000000003";
const rule = "00000000-0000-0000-0000-000000000004";
const generic = {
  username_format: "unrestricted" as const,
  allowed_domains: [],
  email_mode: "contacts" as const,
  one_per_person_per_domain: false,
};
const status: Status = {
  health: null,
  destination,
  name: "Chat",
  revision,
  enabled: false,
  paused: false,
  local_activation: "unavailable",
  last_credential_test: null,
  configured: false,
  endpoint: "https://chat.example.com/scim/v2",
  policy: generic,
  designation: null,
  loss_threshold: 1,
  pending_suspensions: 0,
  outstanding: 0,
  active_people: 0,
  active_accounts: {},
  access: {
    configure: true,
    allowed_domains: true,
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
const saved = {
  sources: [],
  primary: { Fixed: "sam" },
  aliases: {},
  display_mapping: null,
  display_ownership: "Authoritative" as const,
  display_name: true,
  retired: true,
};
const proposal = { revision, loss_threshold: null, rules: { [rule]: saved } };
const loss = { assignment: "00000000-0000-0000-0000-000000000005", person: actor, rule };
const review = { actor, destination, proposal, losses: [loss], previous_threshold: 1 };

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
  { destination: actor },
  { rules: { [rule]: { ...saved, unknown: true } } },
  { access: { assign: true } },
  { outstanding: -1 },
])("rejects unexpected status %j", async (change) => {
  respond({ status: { ...status, ...change } });
  await expect(getStatus(destination, new AbortController().signal)).rejects.toThrow(
    InvalidResponseError,
  );
});

it("uses the previous threshold at the exact boundary", async () => {
  const impact = { review, confirmation_required: false };
  respond({ impact });
  await expect(preview(status, actor, proposal.rules)).resolves.toEqual(review);
});

it.each([
  { actor: rule },
  { destination: rule },
  { previous_threshold: 0 },
  { proposal: { ...proposal, revision: actor } },
  { proposal: { ...proposal, loss_threshold: 1 } },
  { additions: [{ ...loss, rule: 1 }] },
  { additions: [{ ...loss, assignment: actor, rule: actor }] },
  { additions: [loss] },
  { losses: [{ ...loss, rule: actor }] },
])("rejects a mismatched review %j", async (change) => {
  respond({ impact: { review: { ...review, ...change }, confirmation_required: false } });
  await expect(preview(status, actor, proposal.rules)).rejects.toThrow(InvalidResponseError);
});

it.each([
  "writer_unavailable",
  { applied: { destination: actor, revision: rule } },
  { applied: { destination, revision } },
])("never reports an unconfirmed write as applied (%j)", async (reply) => {
  respond(reply);
  await expect(applyReview(status, review)).rejects.toThrow(Error);
});

it("treats hidden, empty and malformed results separately", async () => {
  for (const explanation of [null, []]) {
    respond({ explanation });
    await expect(explain(destination, actor)).resolves.toEqual(explanation);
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
  const rules = { [rule]: { ...mapping, aliases: { [rule]: selector, [actor]: nobody } } };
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
  await expect(preview(status, actor, rules)).resolves.toMatchObject({ losses: [loss] });
  for (const altered of [
    { ...sorted, aliases: { ...sorted.aliases, [actor]: { ...nobody, sources: null } } },
    { ...sorted, aliases: { ...sorted.aliases, [rule]: { ...selector, required: false } } },
    { ...sorted, display_mapping: null },
    { ...sorted, display_ownership: "Authoritative" },
  ]) {
    respondWith(altered);
    await expect(preview(status, actor, rules)).rejects.toThrow(InvalidResponseError);
  }
});

it.each([
  "disabled",
  "paused",
  "inactive",
  "not_designated",
  "retired",
  "unavailable",
  "credential_rejected",
  "held",
  "changed",
  "busy",
])("distinguishes a blocked operation from successful reconciliation (%s)", async (reason) => {
  respond({ writer_blocked: reason });
  const retry = operate(status, "retry", { person: actor, rule, revision });
  await expect(retry).rejects.toBeInstanceOf(WriterError);
  await expect(retry).rejects.toMatchObject({ reason });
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
  await expect(operate(status, "test_credential", { revision })).rejects.toThrow(
    InvalidResponseError,
  );
});

it("enablement requires a new revision of the requested destination", async () => {
  const enable = { enable: { revision, generation: actor } };
  for (const reply of [
    "activated",
    { applied: { destination: actor, revision: rule } },
    { applied: { destination, revision } },
  ]) {
    respond(reply);
    await expect(changeDestination(status, enable)).rejects.toThrow(InvalidResponseError);
  }
  respond({ applied: { destination, revision: rule } });
  await expect(changeDestination(status, enable)).resolves.toBe(rule);
});

it("distinguishes a permanent drain from temporary deactivation", async () => {
  const drain = { revision, generation: actor };
  respond("deactivated");
  await expect(operate(status, "drain", drain)).rejects.toThrow(InvalidResponseError);
  respond("drained");
  await expect(operate(status, "deactivate", drain)).rejects.toThrow(InvalidResponseError);
  respond("drained");
  await expect(operate(status, "drain", drain)).resolves.toBeUndefined();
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

it.each(["credential_rejected", "unreachable", "unavailable", "incomplete_addresses"])(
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
  await expect(reviewRecovery(recoveryStatus)).resolves.toEqual(recovery);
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

describe("the preview of allowed domains", () => {
  const domains = ["example.com", "example.org"];
  const expected = {
    actor,
    destination,
    change: { revision, allowed_domains: domains },
    previous_domains: [],
    blocked_removals: { "example.net": [rule] },
    assignments: [],
    evidence: "opaque",
  };
  const ask = () =>
    previewAllowedDomains(
      { ...status, policy: generic },
      actor,
      domains.toReversed(),
      new AbortController().signal,
    );

  it("accepts only an answer to this question", async () => {
    respond({ allowed_domains_preview: expected });
    await expect(ask()).resolves.toEqual(expected);
    for (const other of [
      { actor: rule },
      { destination: rule },
      { change: { ...expected.change, revision: rule } },
      { change: { ...expected.change, allowed_domains: ["example.com"] } },
      { previous_domains: ["example.com"] },
    ]) {
      respond({ allowed_domains_preview: { ...expected, ...other } });
      await expect(ask()).rejects.toThrow(InvalidResponseError);
    }
  });

  it.each([
    "not_designated",
    "designated_elsewhere",
    "recovery_required",
    "incomplete_addresses",
    { unlinked_accounts: 2 },
    { dynamic_domains: [rule] },
  ])("says why there is none (%j)", async (block) => {
    respond({ allowed_domains_blocked: block });
    await expect(ask()).rejects.toMatchObject({ name: "AllowedDomainsError", block });
  });

  it("doesn't accept another reason", async () => {
    respond({ allowed_domains_blocked: "future" });
    await expect(ask()).rejects.toThrow(InvalidResponseError);
  });
});

it("tells an unnecessary recovery from one that this server can't do", async () => {
  respond({ recovery_review: null });
  await expect(reviewRecovery(recoveryStatus)).resolves.toBeNull();
  respond("writer_unavailable");
  await expect(reviewRecovery(recoveryStatus)).rejects.toMatchObject({ reason: "not_running" });
  respond({ writer_blocked: "busy" });
  await expect(reviewRecovery(recoveryStatus)).rejects.toMatchObject({ reason: "busy" });
});

it("submits the complete reviewed recovery and both explicit attestations", async () => {
  const finished = {
    review: recovery,
    previous_writer_isolated: true as const,
    inflight_work_accounted_for: true as const,
  };
  const fetch = respond("recovery_finished");
  await expect(operate(recoveryStatus, "finish_recovery", finished)).resolves.toBeUndefined();
  expect(fetch).toHaveBeenCalledWith(
    "/v1/scim_outbound",
    expect.objectContaining({
      body: JSON.stringify({ destination, command: { finish_recovery: finished } }),
    }),
  );
  respond("reconciled");
  await expect(operate(recoveryStatus, "finish_recovery", finished)).rejects.toThrow(
    InvalidResponseError,
  );
  respond("recovery_finished");
  await expect(operate(status, "test_credential", { revision })).rejects.toThrow(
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

describe("the address policy", () => {
  const read = async (policy: unknown) => {
    respond({ status: { ...status, policy } });
    return (await getStatus(destination)).policy;
  };

  it("reads both forms from before the general policy", async () => {
    await expect(read("Generic")).resolves.toEqual(generic);
    await expect(read({ Stalwart: { domains: ["example.com"] } })).resolves.toEqual({
      username_format: "email",
      allowed_domains: ["example.com"],
      email_mode: "managed_aliases",
      one_per_person_per_domain: true,
    });
  });

  it.each([
    "Other",
    { ...generic, allowed_domains: ["example.com"] },
    { ...generic, one_per_person_per_domain: true },
    { ...generic, username_format: "phone" },
    { ...generic, more: true },
  ])("rejects one that makes no sense (%j)", async (policy) => {
    await expect(read(policy)).rejects.toThrow(InvalidResponseError);
  });
});

it("reads a status without a name or a health report", async () => {
  const { name: _name, health: _health, ...older } = status;
  respond({ status: older });
  await expect(getStatus(destination)).resolves.toMatchObject({ name: null, health: null });
});

it("lists destinations and creates one without a destination in the request", async () => {
  const summary = {
    health: null,
    destination,
    name: null,
    revision,
    enabled: false,
    paused: false,
    local_activation: "not_designated",
    designation: null,
    endpoint: "https://chat.example.com/scim/v2",
  };
  respond({ destinations: [summary] });
  await expect(listDestinations(new AbortController().signal)).resolves.toEqual([summary]);
  const fetch = respond({ applied: { destination, revision } });
  const create = { name: "Chat", endpoint: "https://chat.example.com/scim/v2", policy: generic };
  await expect(createDestination(create)).resolves.toBe(destination);
  expect(fetch).toHaveBeenCalledWith(
    "/v1/scim_outbound",
    expect.objectContaining({ body: JSON.stringify({ command: { create } }) }),
  );
});

it("tells hidden details from none", async () => {
  respond({ details: null });
  await expect(getDetails(destination, new AbortController().signal)).resolves.toBeNull();
  const reason = { issues: ["LoginConflict"], pending_reinstatement: false, failed_attempt: null };
  const accounts = [
    { ...loss, reason },
    { ...loss, reason: { ...reason, failed_attempt: { refused: 409 } } },
    { ...loss, reason: { ...reason, failed_attempt: "unknown" } },
    { ...loss, person: null, rule: null, reason: null },
    { assignment: null, person: null, rule: null, reason: null },
  ];
  for (const details of [
    {
      revision,
      outstanding: [loss],
      pending_suspensions: [{ ...loss, due_since: null }],
      held: { listed: { accounts, hidden: 2 } },
      unresolved: [{ provider_id: "7", external_id: actor, active: null }],
    },
    {
      revision,
      outstanding: null,
      pending_suspensions: null,
      held: "too_many",
      unresolved: null,
    },
  ]) {
    respond({ details });
    await expect(getDetails(destination, new AbortController().signal)).resolves.toEqual(details);
  }
});

/** Answers each request with the next reply, and returns the commands that were sent. */
function respondInOrder(...replies: unknown[]) {
  const sent: unknown[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn<typeof globalThis.fetch>(async (_url, init) => {
      sent.push(typeof init?.body === "string" ? JSON.parse(init.body) : null);
      return Response.json(replies.shift());
    }),
  );
  return sent;
}

it("saves exactly the review that ends no account", async () => {
  const harmless = { ...review, losses: [], additions: [loss] };
  const sent = respondInOrder(
    { impact: { review: harmless, confirmation_required: false } },
    { applied: { destination, revision: rule } },
  );
  await saveRule(status, actor, rule, saved);
  expect(sent).toEqual([
    { preview: proposal },
    { destination, command: { apply: { proposal, confirmation: harmless } } },
  ]);
});

it("doesn't save a rule that unexpectedly ends an account", async () => {
  const sent = respondInOrder({ impact: { review, confirmation_required: false } });
  await expect(saveRule(status, actor, rule, saved)).rejects.toThrow(WriterError);
  expect(sent).toHaveLength(1);
});

describe("taking over", () => {
  const local = { ...status, local_activation: "not_designated" as const, local_replica: actor };
  const chosen = {
    ...local,
    revision: rule,
    local_activation: "inactive" as const,
    designation: { replica: actor, generation: loss.assignment },
  };
  const activate = {
    revision: rule,
    generation: loss.assignment,
    previous_writer_isolated: true,
  };

  it("chooses this server, then starts it with the new generation", async () => {
    const applied = { applied: { destination, revision: rule } };
    const sent = respondInOrder(applied, { status: chosen }, "activated");
    await takeOver(local);
    expect(sent).toEqual([
      { destination, command: { designate: { revision, replica: actor } } },
      "status",
      { destination, command: { activate } },
    ]);
  });

  it("only starts a server that was chosen before", async () => {
    const sent = respondInOrder("activated");
    await takeOver(chosen);
    expect(sent).toEqual([{ destination, command: { activate } }]);
  });

  it("chooses a restored server again, because it can't go on with the old generation", async () => {
    const again = { ...chosen, revision, designation: { replica: actor, generation: actor } };
    const applied = { applied: { destination, revision } };
    const blocked = { writer_blocked: "retired" };
    const sent = respondInOrder(blocked, applied, { status: again }, "activated");
    await takeOver(chosen);
    expect(sent).toEqual([
      { destination, command: { activate } },
      { destination, command: { designate: { revision: rule, replica: actor } } },
      "status",
      { destination, command: { activate: { ...activate, revision, generation: actor } } },
    ]);
  });

  it("doesn't choose a server again that didn't start for another reason", async () => {
    const sent = respondInOrder({ writer_blocked: "unavailable" });
    await expect(takeOver(chosen)).rejects.toMatchObject({ reason: "unavailable" });
    expect(sent).toHaveLength(1);
  });

  it("doesn't start if somebody chose another server meanwhile", async () => {
    const other = { ...chosen, designation: { replica: destination, generation: destination } };
    const applied = { applied: { destination, revision: rule } };
    const sent = respondInOrder(applied, { status: other });
    await expect(takeOver(local)).rejects.toMatchObject({ reason: "changed" });
    expect(sent).toHaveLength(2);
  });
});
