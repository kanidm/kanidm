import { EMAIL } from "@/account/formats";
import {
  allowsNoDomain,
  isChosen,
  type AddressPolicy,
  type Details,
  type HeldAccount,
  type Mapping,
  type Rule,
  type Source,
  type Status,
  type Summary,
} from "@/api/scimOutbound";
import { parseUrl } from "@/api/url";
import { FIELD_NAME } from "@/customFields/names";

/** The most characters that the server accepts in the name of a destination or rule. */
export const MAX_NAME = 128;

/** What to call a destination or rule. A name is optional. */
export const titleOf = ({
  name,
  uuid,
}: {
  name?: string | null | undefined;
  uuid: string;
}): string => name ?? uuid;

/** The name that the user entered can't be used. */
export class NameProblem extends Error {
  override name = "NameProblem";
  readonly text: string;

  constructor(text: string) {
    super(text);
    this.text = text;
  }
}

export type Health = NonNullable<Status["health"]>;

/** The server that sends the changes reports every hour, so it is silent after this. */
const SILENT_AFTER_S = 65 * 60;

/** Why not everything is sent while the destination is on. The first one matters most. */
export type Trouble =
  | "noServer"
  | "stopped"
  | "silent"
  | "refused"
  | "unreachable"
  | "unavailable"
  | "recovery"
  | "addresses"
  | "overdue"
  | "held";

/** `now` is in milliseconds. */
export function troubleOf(status: Summary, now: number): Trouble | null {
  const { enabled, paused, designation, local_activation: activation, health } = status;
  if (!enabled || paused) {
    return null;
  }
  if (!designation || health?.drained) {
    return "noServer";
  }
  if (activation === "inactive") {
    return "stopped";
  }
  if (!health) {
    return null;
  }
  if (health.seen_at !== null && now / 1000 - health.seen_at > SILENT_AFTER_S) {
    return "silent";
  }
  const reason = health.failure?.reason;
  if (reason === "credential_rejected") {
    return "refused";
  }
  if (reason === "unreachable" || reason === "unavailable") {
    return reason;
  }
  if (health.recovery_required) {
    return "recovery";
  }
  if (reason === "incomplete_addresses") {
    return "addresses";
  }
  if (health.suspension_due_since !== null) {
    return "overdue";
  }
  return health.held > 0 ? "held" : null;
}

/** Whether changes are sent at all while there is this trouble. */
export const isStuck = (trouble: Trouble | null): boolean =>
  ["noServer", "stopped", "silent", "refused", "unreachable", "unavailable"].includes(
    trouble ?? "",
  );

/** The accounts that need attention, as far as the user can see who they belong to. */
export const heldAccounts = (details: Details | null | undefined): HeldAccount[] =>
  typeof details?.held === "object" ? details.held.listed.accounts : [];

/**
 * How many accounts need attention. The list and the number in the status come from two requests, so
 * they can be from different moments. The number has to fit the list that is shown, but an empty list
 * doesn't show that nobody needs attention while the status counts somebody.
 */
export function heldCount(details: Details | null | undefined, reported: number): number {
  if (typeof details?.held !== "object") {
    return reported;
  }
  const { accounts, hidden } = details.held.listed;
  return accounts.length + hidden || reported;
}

/** The accounts with the same first problem, the most common one first. */
export function groupHeld(
  accounts: HeldAccount[],
  problemOf: (account: HeldAccount) => string,
): { problem: string; accounts: HeldAccount[] }[] {
  return [...Map.groupBy(accounts, problemOf)]
    .map(([problem, members]) => ({ problem, accounts: members }))
    .toSorted((one, other) => other.accounts.length - one.accounts.length);
}

/** This server can test the token and check an account again. */
export const canOperate = (status: Status): boolean =>
  status.enabled &&
  !status.paused &&
  status.configured &&
  status.local_activation === "active" &&
  !status.health?.drained;

/** This server sends the changes now, or would if the destination was on. */
export const isActive = (status: Status): boolean =>
  isChosen(status) && status.local_activation === "active";

/** Another server may have sent changes, and has to stop first. */
export const hadServer = ({ designation, health }: Status): boolean =>
  designation !== null || (health !== null && health.seen_at !== null);

/** The rules in the order in which they are shown. Those that give nobody an account are last. */
export const sortedRules = (rules: Record<string, Rule>): [string, Rule][] =>
  Object.entries(rules).toSorted(
    ([a, first], [b, second]) =>
      Number(first.retired) - Number(second.retired) ||
      titleOf({ ...first, uuid: a }).localeCompare(titleOf({ ...second, uuid: b })),
  );

export const uuidOf = (source: Source): string =>
  "Person" in source ? source.Person : source.Group;

export const isSame = (a: Source, b: Source): boolean =>
  "Person" in a === "Person" in b && uuidOf(a) === uuidOf(b);

/** A mapping as a pattern, which is how the user can change it. */
export function patternOf(mapping: Mapping): string {
  if ("Template" in mapping) {
    return mapping.Template;
  }
  return "Fixed" in mapping ? mapping.Fixed : `{name|lowercase}${mapping.LowercaseName.suffix}`;
}

const VALUE = /\{([^{}]*)\}/g;
const UUID_TOKEN = "{uuid}";
const SAMPLE_UUID = "00000000-0000-0000-0000-000000000000";
const TRANSFORMS: Record<string, (value: string) => string> = {
  lowercase: (value) => value.toLowerCase(),
  uppercase: (value) => value.toUpperCase(),
  remove_whitespace: (value) => value.replaceAll(/\s/g, ""),
};

const applyAll = (value: string, transforms: string[]): string =>
  transforms.reduce((result, key) => TRANSFORMS[key]?.(result) ?? result, value);

/** What a pattern makes of these values, or null if it needs one that isn't there. */
export function fill(
  pattern: string,
  values: { name?: string | undefined; displayname?: string | undefined },
): string | null {
  let isComplete = true;
  const text = pattern.replaceAll(VALUE, (_, expression: string) => {
    const [name, ...transforms] = expression.split("|");
    const value = name === "name" ? values.name : name === "displayname" && values.displayname;
    isComplete &&= Boolean(value);
    return applyAll(value || "", transforms);
  });
  return isComplete ? text : null;
}

export type PatternProblem =
  | {
      problem:
        | "empty"
        | "braces"
        | "email"
        | "long"
        | "domain"
        | "noDomain"
        | "control"
        | "uuidHere"
        | "uuidTransform";
    }
  | { problem: "unknown" | "notHere"; value: string };

const isAllowed = (address: string, domains: string[]) =>
  domains.some((domain) => address.toLowerCase().endsWith(`@${domain.toLowerCase()}`));

/** The same with the values that the server checks a pattern with, which are nobody's. */
const patternSample = (pattern: string): string =>
  pattern.replaceAll(VALUE, (value, expression: string) =>
    applyAll(value === UUID_TOKEN ? SAMPLE_UUID : "sample", expression.split("|").slice(1)),
  );

/** Whether an address tells everybody who sees it a person's UUID. */
export const hasUuid = (pattern: string): boolean => pattern.includes(UUID_TOKEN);

/** An example of an address with a UUID, or null if there is no UUID or the address isn't valid. */
export const uuidAddressExample = (pattern: string, policy: AddressPolicy): string | null =>
  hasUuid(pattern) && !patternProblem(pattern, "address", policy) ? patternSample(pattern) : null;

/** Why the server would not accept a pattern, or null if it would. */
export function patternProblem(
  pattern: string,
  kind: "username" | "address" | "displayName",
  policy: AddressPolicy,
): PatternProblem | null {
  if (!pattern.trim()) {
    return { problem: "empty" };
  }
  for (const [value, expression = ""] of pattern.matchAll(VALUE)) {
    const [name = "", ...transforms] = expression.split("|");
    if (name === "uuid") {
      if (kind !== "address" || policy.email_mode !== "managed_aliases") {
        return { problem: "uuidHere" };
      }
      if (value !== UUID_TOKEN) {
        return { problem: "uuidTransform" };
      }
      continue;
    }
    const isKnown = name === "name" || name === "displayname" || FIELD_NAME.test(name);
    if (!isKnown || !transforms.every((transform) => Object.hasOwn(TRANSFORMS, transform))) {
      return { problem: "unknown", value };
    }
    if (name === "displayname" && kind === "username") {
      return { problem: "notHere", value };
    }
  }
  const sample = patternSample(pattern);
  if (/[{}]/.test(sample)) {
    return { problem: "braces" };
  }
  if (/\p{Cc}/u.test(sample)) {
    return { problem: "control" };
  }
  if (kind === "displayName" || (kind === "username" && policy.username_format !== "email")) {
    return null;
  }
  const local = sample.slice(0, sample.lastIndexOf("@"));
  const hasOddDots = local.startsWith(".") || local.endsWith(".") || local.includes("..");
  if (!EMAIL.test(sample) || hasOddDots) {
    return { problem: "email" };
  }
  if (local.length > 64) {
    return { problem: "long" };
  }
  if (sample.length > 254) {
    return { problem: "email" };
  }
  if (allowsNoDomain(policy)) {
    return { problem: "noDomain" };
  }
  const { allowed_domains: domains } = policy;
  return domains.length > 0 && !isAllowed(sample, domains) ? { problem: "domain" } : null;
}

export const isDomain = (text: string): boolean =>
  text.length <= 253 && text.includes(".") && EMAIL.test(`x@${text}`);

/** The usual ways to make a username, or a pattern of the user's own. */
export type UsernameFormat = "name" | "domain" | "pattern";
export interface UsernameDraft {
  format: UsernameFormat;
  domain: string;
  pattern: string;
}

export function draftOfUsername(
  mapping: Mapping | null,
  { username_format: format, allowed_domains: domains }: AddressPolicy,
): UsernameDraft {
  const [domain = ""] = domains;
  if (!mapping) {
    return { format: format === "email" ? "domain" : "name", domain, pattern: "" };
  }
  if ("Template" in mapping) {
    if (mapping.Template === "{name}") {
      return { format: "name", domain, pattern: "" };
    }
    const own = /^\{name\}@([^{}@]+)$/.exec(mapping.Template)?.[1];
    if (own && (domains.length === 0 || domains.includes(own))) {
      return { format: "domain", domain: own, pattern: "" };
    }
  }
  return { format: "pattern", domain, pattern: patternOf(mapping) };
}

export function mappingOfUsername({ format, domain, pattern }: UsernameDraft): Mapping {
  const Template = {
    name: "{name}",
    domain: `{name}@${domain.trim()}`,
    pattern: pattern.trim(),
  }[format];
  return { Template };
}

/** The mapping that a pattern stands for. An existing one stays as it is if it means the same. */
export const mappingOf = (pattern: string, before?: Mapping | null): Mapping =>
  before && patternOf(before) === pattern.trim() ? before : { Template: pattern.trim() };

/** The address of the application's SCIM service, or null if the server would not accept it. */
export function serviceAddress(text: string): string | null {
  const url = /^https:\/\/\S+$/i.test(text.trim()) ? parseUrl(text.trim()) : null;
  if (!url || url.username || url.password || /[?#]/.test(url.href)) {
    return null;
  }
  // The server has its own slash before what follows.
  return url.href.replace(/\/+$/, "") || null;
}

/** The domains in a text, which spaces or commas separate. */
export const domainsIn = (text: string): string[] => [
  ...new Set(
    text
      .toLowerCase()
      .split(/[\s,]+/)
      .filter(Boolean),
  ),
];

/** What the user can change about a rule in its form. */
export interface RuleDraft {
  name: string;
  username: UsernameDraft;
  hasOwnDisplay: boolean;
  display: string;
  ownership: Rule["display_ownership"];
}

export const draftOfRule = (rule: Rule, policy: AddressPolicy): RuleDraft => ({
  name: rule.name ?? "",
  username: draftOfUsername(rule.primary, policy),
  hasOwnDisplay: rule.display_mapping !== null,
  display: rule.display_mapping ? patternOf(rule.display_mapping) : "",
  ownership: rule.display_ownership,
});

/**
 * A rule with what the user has changed since they began. Everything else stays as it is now, also
 * if the form would write it in another way.
 */
export function changeRule(
  rule: Rule,
  edited: Rule,
  { name, username, hasOwnDisplay, display, ownership }: RuleDraft,
  policy: AddressPolicy,
): Rule {
  const before = draftOfRule(edited, policy);
  const next = { ...rule };
  if (name.trim() !== before.name) {
    next.name = name.trim();
  }
  const primary = mappingOfUsername(username);
  if (patternOf(primary) !== patternOf(edited.primary)) {
    next.primary = primary;
  }
  const isSameDisplay = hasOwnDisplay
    ? before.hasOwnDisplay && display.trim() === before.display
    : !before.hasOwnDisplay;
  if (!isSameDisplay) {
    next.display_mapping = hasOwnDisplay ? { Template: display.trim() } : null;
  }
  if (ownership !== before.ownership) {
    next.display_ownership = ownership;
  }
  return next;
}

/**
 * Whether people can have accounts from before. The numbers don't have the accounts that somebody
 * turned back on in the application while nothing was sent, so an earlier check is enough.
 */
export const canHaveAccounts = ({
  active_people: active,
  pending_suspensions: suspensions,
  outstanding,
  health,
}: Status): boolean =>
  active + suspensions + outstanding > 0 || (health !== null && health.seen_at !== null);
