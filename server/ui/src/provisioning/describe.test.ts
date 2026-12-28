import { describe, expect, it } from "vitest";
import type { AddressPolicy, HeldAccount, Rule, Status } from "@/api/scimOutbound";
import {
  changeRule,
  domainsIn,
  draftOfRule,
  draftOfUsername,
  fill,
  groupHeld,
  heldAccounts,
  heldCount,
  isDomain,
  mappingOf,
  mappingOfUsername,
  patternOf,
  patternProblem,
  serviceAddress,
  sortedRules,
  troubleOf,
  uuidAddressExample,
  type Health,
} from "./describe";

const ID = "00000000-0000-0000-0000-000000000001";
const NOW = 1_800_000_000;

const ANY: AddressPolicy = {
  username_format: "unrestricted",
  allowed_domains: [],
  email_mode: "contacts",
  one_per_person_per_domain: false,
};
const EMAIL: AddressPolicy = {
  username_format: "email",
  allowed_domains: ["example.com", "example.org"],
  email_mode: "managed_aliases",
  one_per_person_per_domain: true,
};
const HEALTH: Health = {
  seen_at: NOW,
  completed_at: NOW,
  held: 0,
  unresolved: 0,
  suspension_due_since: null,
  failure: null,
  recovery_required: false,
  drained: false,
};
const STATUS: Status = {
  health: HEALTH,
  destination: ID,
  name: "Mail",
  revision: ID,
  enabled: true,
  paused: false,
  local_activation: "active",
  last_credential_test: null,
  configured: true,
  endpoint: "https://mail.example.com/scim/v2",
  policy: EMAIL,
  designation: { replica: ID, generation: ID },
  loss_threshold: 0,
  outstanding: 0,
  active_people: 0,
  active_accounts: {},
  pending_suspensions: 0,
  access: {
    configure: true,
    allowed_domains: true,
    enable: true,
    endpoint: true,
    group: true,
    routing: true,
    display: true,
    designate: true,
    credential: true,
    rules: true,
    assign: true,
    retry: true,
  },
  rules: {},
};
const RULE: Rule = {
  name: "Staff",
  sources: [{ Group: ID }],
  primary: { Template: "{name}@example.com" },
  aliases: {},
  display_mapping: null,
  display_ownership: "Authoritative",
  display_name: true,
  retired: false,
};

describe("troubleOf", () => {
  const find = (health: Partial<Health>, status: Partial<Status> = {}) =>
    troubleOf({ ...STATUS, ...status, health: { ...HEALTH, ...health } }, NOW * 1000);
  const failure = (reason: NonNullable<Health["failure"]>["reason"]) => ({
    failure: { reason, since: NOW - 60, quarantined_until: null },
  });

  it("finds nothing wrong", () => {
    expect(find({})).toBeNull();
    expect(troubleOf({ ...STATUS, health: null }, NOW * 1000)).toBeNull();
    expect(find({}, { local_activation: "not_designated" })).toBeNull();
  });

  it("ignores old reports while nothing is sent", () => {
    expect(find(failure("credential_rejected"), { enabled: false })).toBeNull();
    expect(find({ ...failure("unreachable"), held: 2 }, { paused: true })).toBeNull();
  });

  it.each([
    [find({}, { designation: null }), "noServer"],
    [find({ drained: true }), "noServer"],
    [find({}, { local_activation: "inactive" }), "stopped"],
    [find(failure("credential_rejected")), "refused"],
    [find(failure("unreachable")), "unreachable"],
    [find(failure("unavailable")), "unavailable"],
    [find({ recovery_required: true }), "recovery"],
    [find(failure("incomplete_addresses")), "addresses"],
    [find({ suspension_due_since: NOW }), "overdue"],
    [find({ held: 1 }), "held"],
  ])("finds %s", (trouble, expected) => expect(trouble).toBe(expected));

  it("waits a bit longer than an hour for the next report", () => {
    expect(find({ seen_at: NOW - 65 * 60 })).toBeNull();
    expect(find({ seen_at: NOW - 65 * 60 - 1 })).toBe("silent");
  });

  it("puts what stops everything first", () => {
    const all = { recovery_required: true, suspension_due_since: NOW, held: 3 };
    expect(find({ ...all, ...failure("credential_rejected") })).toBe("refused");
    expect(find({ ...all, ...failure("incomplete_addresses") })).toBe("recovery");
    expect(find({ ...all, seen_at: 0 })).toBe("silent");
  });
});

describe("patterns", () => {
  it("shows every mapping as one", () => {
    expect(patternOf({ Template: "{name}" })).toBe("{name}");
    expect(patternOf({ Fixed: "sam" })).toBe("sam");
    expect(patternOf({ LowercaseName: { suffix: "@example.com" } })).toBe(
      "{name|lowercase}@example.com",
    );
  });

  it("fills in the values that are known", () => {
    const values = { name: "maya", displayname: "Maya Okafor" };
    expect(fill("{name}@example.com", values)).toBe("maya@example.com");
    expect(fill("{displayname|remove_whitespace|uppercase}", values)).toBe("MAYAOKAFOR");
    expect(fill("{ext_number}@example.com", values)).toBeNull();
    expect(fill("{displayname}", { name: "maya" })).toBeNull();
    expect(fill("sam", {})).toBe("sam");
  });

  it("shows an example of an address with a UUID that is nobody's", () => {
    expect(uuidAddressExample("{name}.{uuid}@example.org", EMAIL)).toBe(
      "sample.00000000-0000-0000-0000-000000000000@example.org",
    );
    expect(uuidAddressExample("{name|uppercase}.{uuid}@example.org", EMAIL)).toBe(
      "SAMPLE.00000000-0000-0000-0000-000000000000@example.org",
    );
    expect(uuidAddressExample("{uuid}@example.net", EMAIL)).toBeNull();
    expect(uuidAddressExample("{uuid|lowercase}@example.org", EMAIL)).toBeNull();
    expect(uuidAddressExample("{name}@example.org", EMAIL)).toBeNull();
  });

  it.each<[string, "username" | "displayName" | "address", AddressPolicy, string | null]>([
    ["{name}", "username", ANY, null],
    ["{ext_employee_number|lowercase}", "username", ANY, null],
    ["", "username", ANY, "empty"],
    ["{firstname}", "username", ANY, "unknown"],
    ["{name|reverse}", "username", ANY, "unknown"],
    ["{name", "username", ANY, "braces"],
    ["name}", "username", ANY, "braces"],
    ["{displayname}", "username", ANY, "notHere"],
    ["{displayname}", "displayName", ANY, null],
    ["{displayname} (staff)", "displayName", EMAIL, null],
    ["a\u0007", "displayName", ANY, "control"],
    ["{name}", "username", EMAIL, "email"],
    [".{name}@example.com", "username", EMAIL, "email"],
    ["{name}..x@example.com", "username", EMAIL, "email"],
    ["{name}@EXAMPLE.org", "username", EMAIL, null],
    ["{name}@example.net", "username", EMAIL, "domain"],
    ["{name}@mail.example.com", "address", EMAIL, "domain"],
    ["{uuid}@example.org", "address", EMAIL, null],
    ["{uuid}@example.net", "address", EMAIL, "domain"],
    [`${"x".repeat(28)}{uuid}@example.org`, "address", EMAIL, null],
    [`${"x".repeat(29)}{uuid}@example.org`, "address", EMAIL, "long"],
    [`${"x".repeat(250)}{uuid}@example.org`, "address", EMAIL, "long"],
    [`${"x".repeat(65)}@example.org`, "username", EMAIL, "long"],
    ["{uuid|lowercase}@example.org", "address", EMAIL, "uuidTransform"],
    ["{uuid}@example.org", "address", { ...EMAIL, email_mode: "contacts" }, "uuidHere"],
    ["{uuid}@example.org", "username", EMAIL, "uuidHere"],
    ["{uuid}", "displayName", EMAIL, "uuidHere"],
    ["{name}@example.net", "username", { ...EMAIL, allowed_domains: [] }, "noDomain"],
    [
      "{name}@example.net",
      "username",
      { ...EMAIL, allowed_domains: [], email_mode: "contacts" },
      null,
    ],
    ["{name}", "address", EMAIL, "email"],
  ])("checks %j as a %s", (pattern, kind, policy, expected) => {
    expect(patternProblem(pattern, kind, policy)?.problem ?? null).toBe(expected);
  });
});

describe("usernames", () => {
  it("recognises the usual ways to make them", () => {
    expect(draftOfUsername({ Template: "{name}" }, ANY)).toMatchObject({ format: "name" });
    expect(draftOfUsername({ Template: "{name}@example.org" }, EMAIL)).toEqual({
      format: "domain",
      domain: "example.org",
      pattern: "",
    });
    // The list of domains to choose from doesn't have it.
    expect(draftOfUsername({ Template: "{name}@example.net" }, EMAIL)).toMatchObject({
      format: "pattern",
      pattern: "{name}@example.net",
    });
    expect(draftOfUsername({ Fixed: "sam" }, ANY)).toMatchObject({ pattern: "sam" });
  });

  it("begins with what the application accepts", () => {
    expect(mappingOfUsername(draftOfUsername(null, ANY))).toEqual({ Template: "{name}" });
    expect(mappingOfUsername(draftOfUsername(null, EMAIL))).toEqual({
      Template: "{name}@example.com",
    });
  });
});

describe("changeRule", () => {
  const change = (rule: Rule, draft: Partial<ReturnType<typeof draftOfRule>>, edited = rule) =>
    changeRule(rule, edited, { ...draftOfRule(edited, EMAIL), ...draft }, EMAIL);

  it("keeps mappings that the form would write in another way", () => {
    const rule: Rule = {
      ...RULE,
      primary: { LowercaseName: { suffix: "@example.com" } },
      display_mapping: { Fixed: "Somebody" },
    };
    expect(change(rule, {})).toEqual(rule);
    expect(change(rule, { name: "Everybody" })).toEqual({ ...rule, name: "Everybody" });
  });

  it("changes only what the user has changed", () => {
    const username = { format: "domain" as const, domain: "example.org", pattern: "" };
    expect(change(RULE, { username, hasOwnDisplay: true, display: " {name} " })).toEqual({
      ...RULE,
      primary: { Template: "{name}@example.org" },
      display_mapping: { Template: "{name}" },
    });
    const own = { ...RULE, display_mapping: { Template: "{name}" } };
    expect(change(own, { hasOwnDisplay: false }).display_mapping).toBeNull();
  });

  it("keeps what somebody else has changed meanwhile", () => {
    const rule: Rule = { ...RULE, sources: [], display_ownership: "InitialOnly" };
    expect(change(rule, { name: "Everybody" }, RULE)).toEqual({ ...rule, name: "Everybody" });
  });
});

it("keeps the mapping of an address that stays the same", () => {
  const before = { Fixed: "info@example.com" };
  expect(mappingOf("info@example.com ", before)).toBe(before);
  expect(mappingOf("help@example.com", before)).toEqual({ Template: "help@example.com" });
});

it("lists retired rules last", () => {
  const { name: _name, ...unnamed } = RULE;
  const rules = { c: { ...RULE, name: "Old", retired: true }, b: RULE, a: unnamed };
  expect(sortedRules(rules).map(([uuid]) => uuid)).toEqual(["a", "b", "c"]);
});

it.each([
  [" https://chat.example.com/scim/v2/ ", "https://chat.example.com/scim/v2"],
  ["https://chat.example.com", "https://chat.example.com"],
  ["http://chat.example.com/scim", null],
  ["chat.example.com", null],
  ["https://", null],
  ["https://user:secret@chat.example.com", null],
  ["https://chat.example.com/scim?tenant=1", null],
  ["https://chat.example.com/scim#v2", null],
  ["https://chat.example.com/a b", null],
])("reads the address %j as %j", (text, expected) => {
  expect(serviceAddress(text)).toBe(expected);
});

it("reads a list of domains", () => {
  expect(domainsIn("Example.com, example.org  example.com,")).toEqual([
    "example.com",
    "example.org",
  ]);
  expect(["example.com", "example", "exa mple.com", "-a.com", "a@b.com"].map(isDomain)).toEqual([
    true,
    false,
    false,
    false,
    false,
  ]);
});

describe("the accounts that need attention", () => {
  const account = (number: number): HeldAccount => ({
    assignment: `00000000-0000-0000-0000-${String(number).padStart(12, "0")}`,
    person: ID,
    rule: ID,
    reason: null,
  });
  const details = { revision: ID, outstanding: null, pending_suspensions: null, unresolved: null };

  it("are only known if the server lists them", () => {
    const accounts = [account(1)];
    expect(heldAccounts({ ...details, held: { listed: { accounts, hidden: 3 } } })).toEqual(
      accounts,
    );
    for (const none of [
      null,
      undefined,
      { ...details, held: "not_reported" as const },
      { ...details, held: "too_many" as const },
    ]) {
      expect(heldAccounts(none)).toEqual([]);
    }
  });

  it("are counted from the list if there is one", () => {
    const accounts = [account(1), account(2)];
    const listed = { ...details, held: { listed: { accounts, hidden: 3 } } };
    expect(heldCount(listed, 0)).toBe(5);
    const empty = { ...details, held: { listed: { accounts: [], hidden: 0 } } };
    expect(heldCount(empty, 0)).toBe(0);
    expect(heldCount(empty, 4)).toBe(4);
    for (const none of [null, undefined, { ...details, held: "too_many" as const }]) {
      expect(heldCount(none, 7)).toBe(7);
    }
  });

  it("are grouped by their first problem, the most common one first", () => {
    const accounts = [1, 2, 3, 4, 5].map(account);
    const problems = ["rare", "common", "other", "common", "other"];
    const groups = groupHeld(accounts, (one) => problems[accounts.indexOf(one)] ?? "");
    expect(groups.map(({ problem }) => problem)).toEqual(["common", "other", "rare"]);
    expect(groups[0]?.accounts).toEqual([accounts[1], accounts[3]]);
  });
});
