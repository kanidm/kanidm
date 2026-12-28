import * as v from "valibot";
import { request } from "./request";
import { parseUuid } from "./uuid";

/**
 * Accounts that the server creates and updates in other applications, using SCIM.
 *
 * "Destination policy API handoff" in the outbound SCIM design describes the requests and replies.
 */

// Built-in account UUIDs need not have a standard version.
const Id = v.pipe(
  v.string(),
  v.check((id) => parseUuid(id) !== null),
);
const Count = v.pipe(v.number(), v.safeInteger(), v.minValue(0));
const Timestamp = v.pipe(Count, v.maxValue(8640000000000));
const UnixSeconds = v.nullable(Timestamp);
const Threshold = v.pipe(Count, v.maxValue(4294967295));
const Source = v.union([v.strictObject({ Person: Id }), v.strictObject({ Group: Id })]);
const Mapping = v.union([
  v.strictObject({ Template: v.string() }),
  v.strictObject({ Fixed: v.string() }),
  v.strictObject({ LowercaseName: v.strictObject({ suffix: v.string() }) }),
]);
const Alias = v.strictObject({
  value: Mapping,
  required: v.boolean(),
  sources: v.nullable(v.array(Source)),
});
const Rule = v.strictObject({
  /** Missing if the rule has none. */
  name: v.optional(v.string()),
  sources: v.array(Source),
  /** The username. */
  primary: Mapping,
  aliases: v.optional(v.record(Id, Alias), {}),
  /** Null for the display name here. */
  display_mapping: v.optional(v.nullable(Mapping), null),
  /** What happens if somebody changes the display name in the application. */
  display_ownership: v.optional(
    v.picklist(["Authoritative", "InitialOnly", "ReportOnly"]),
    "Authoritative",
  ),
  /** The approval to send display names, which every rule needs. */
  display_name: v.boolean(),
  /** This can't be undone. The rule stays because of the accounts that it made. */
  retired: v.boolean(),
});
const Rules = v.record(Id, Rule);

const AddressPolicy = v.pipe(
  v.strictObject({
    username_format: v.picklist(["unrestricted", "email"]),
    allowed_domains: v.array(v.string()),
    email_mode: v.picklist(["contacts", "managed_aliases"]),
    one_per_person_per_domain: v.boolean(),
  }),
  // Everything else is only about email addresses.
  v.check(
    ({ username_format, allowed_domains, email_mode, one_per_person_per_domain }) =>
      username_format === "email" ||
      (allowed_domains.length === 0 && email_mode === "contacts" && !one_per_person_per_domain),
  ),
);
/** How usernames and addresses work in the application. */
export type AddressPolicy = v.InferOutput<typeof AddressPolicy>;

/**
 * Whether no address is allowed at all. A destination from before the general policy can be like
 * this. For all others, no domains means that every domain is allowed.
 */
export const allowsNoDomain = ({ allowed_domains: domains, email_mode: mode }: AddressPolicy) =>
  mode === "managed_aliases" && domains.length === 0;

/** A rehearsal server from before the general policy has two fixed ones. */
const AddressPolicyReply = v.union([
  AddressPolicy,
  v.pipe(
    v.literal("Generic"),
    v.transform((): AddressPolicy => ({
      username_format: "unrestricted",
      allowed_domains: [],
      email_mode: "contacts",
      one_per_person_per_domain: false,
    })),
  ),
  v.pipe(
    v.strictObject({ Stalwart: v.strictObject({ domains: v.array(v.string()) }) }),
    v.transform(({ Stalwart: { domains } }): AddressPolicy => ({
      username_format: "email",
      allowed_domains: domains,
      email_mode: "managed_aliases",
      one_per_person_per_domain: true,
    })),
  ),
]);

/** What the user can do. The server says that this is nothing until editing is unlocked. */
const Access = v.object({
  configure: v.boolean(),
  allowed_domains: v.boolean(),
  enable: v.boolean(),
  endpoint: v.boolean(),
  group: v.boolean(),
  routing: v.boolean(),
  display: v.boolean(),
  designate: v.boolean(),
  credential: v.boolean(),
  rules: v.boolean(),
  assign: v.boolean(),
  retry: v.boolean(),
});
/** What the server that sends the changes last reported. */
const Health = v.object({
  /** It reports at least every hour. */
  seen_at: UnixSeconds,
  /** When it last compared every account. */
  completed_at: UnixSeconds,
  /** The accounts that wait until somebody does something. */
  held: Count,
  /** The accounts there that nobody here is linked to. */
  unresolved: Count,
  /** Since when somebody has an account that should have been suspended. */
  suspension_due_since: UnixSeconds,
  failure: v.nullable(
    v.object({
      reason: v.picklist([
        "credential_rejected",
        "unreachable",
        "unavailable",
        "incomplete_addresses",
      ]),
      since: Timestamp,
      quarantined_until: UnixSeconds,
    }),
  ),
  recovery_required: v.boolean(),
  drained: v.boolean(),
});

const Summary = v.object({
  // There may be no report yet.
  health: v.nullish(Health, null),
  destination: Id,
  name: v.nullish(v.string(), null),
  revision: Id,
  enabled: v.boolean(),
  paused: v.boolean(),
  /** Whether the server that answered sends the changes. */
  local_activation: v.picklist(["active", "inactive", "not_designated", "unavailable"]),
  /** The server that was chosen to send the changes. */
  designation: v.nullable(v.object({ replica: Id, generation: Id })),
  endpoint: v.pipe(v.string(), v.url(), v.startsWith("https://")),
});
export type Summary = v.InferOutput<typeof Summary>;

const Status = v.object({
  ...Summary.entries,
  /** The server that answered, for somebody who can choose it. */
  local_replica: v.optional(Id),
  /** When this server last tested the token, and whether it worked. */
  last_credential_test: v.nullable(v.object({ at: v.number(), verified: v.boolean() })),
  /** Whether there is a token. */
  configured: v.boolean(),
  policy: v.nullable(AddressPolicyReply),
  loss_threshold: Threshold,
  outstanding: Count,
  /** How many people have an account that isn't suspended. */
  active_people: Count,
  /** How many of those accounts each rule gave, or null if the user can't see everybody. */
  active_accounts: v.nullable(v.record(v.string(), Count)),
  pending_suspensions: Count,
  access: Access,
  /** Null if the user can't see everybody and everything that they use. */
  rules: v.nullable(Rules),
});
const Issue = v.picklist([
  "UnknownPerson",
  "UnknownScope",
  "UnapprovedPrimary",
  "MissingName",
  "MissingDisplayName",
  "MissingExtension",
  "UnapprovedDisplayName",
  "InvalidPrimary",
  "DomainNotAllowed",
  "DomainConflict",
  "LoginConflict",
  "AliasConflict",
  "ReservedLogin",
  "UnknownClaims",
  "IncompleteProvider",
  "UnverifiedOwnership",
  "MissingLinkedUser",
  "DisputedLogin",
  "InvalidMapping",
  "InvalidAlias",
  "MissingRequiredAlias",
  "MissingOptionalAlias",
  "UnapprovedRouting",
  "UnmanagedAlias",
  "DisplayNameDifference",
]);
export type Issue = v.InferOutput<typeof Issue>;
/** What the directory says about one person and one rule. */
const Explanation = v.object({
  rule: Id,
  assignment: Id,
  eligibility: v.picklist(["Assigned", "ConfirmedRemoval", "Unknown"]),
  paths: v.array(Source),
  action: v.picklist([
    "UpdateAliases",
    "Create",
    "UpdateDisplayName",
    "Suspend",
    "PendingReinstatement",
    "NoChange",
    "Hold",
  ]),
  issues: v.array(Issue),
  warnings: v.optional(v.array(Issue), []),
  desired_aliases: v.optional(v.array(v.string()), []),
  primary_difference: v.nullable(v.string()),
  observed_at: UnixSeconds,
  outstanding: v.boolean(),
});
const Proposal = v.strictObject({
  revision: Id,
  rules: Rules,
  loss_threshold: v.nullable(Threshold),
});
const Assignment = v.strictObject({ assignment: Id, person: Id, rule: Id });
/** The account that a rule gives a person. */
export type Assignment = v.InferOutput<typeof Assignment>;
const Review = v.strictObject({
  actor: Id,
  destination: Id,
  proposal: Proposal,
  losses: v.array(Assignment),
  // This goes back as it came, so it has to stay missing.
  additions: v.optional(v.array(Assignment)),
  previous_threshold: Threshold,
});
const AllowedDomainsChange = v.strictObject({
  revision: Id,
  allowed_domains: v.array(v.string()),
});
const AllowedDomainsReview = v.strictObject({
  actor: Id,
  destination: Id,
  change: AllowedDomainsChange,
  previous_domains: v.array(v.string()),
  /** The domains that have to stay, with the rules that use them. An account has or had the others. */
  blocked_removals: v.record(v.string(), v.array(Id)),
  assignments: v.array(
    v.strictObject({
      ...Assignment.entries,
      before_issues: v.array(Issue),
      after_issues: v.array(Issue),
      before_alias_additions: Count,
      after_alias_additions: Count,
      possible_alias_removals: Count,
    }),
  ),
  evidence: v.pipe(v.string(), v.nonEmpty()),
});
const AllowedDomainsBlock = v.union([
  v.picklist([
    "not_designated",
    "designated_elsewhere",
    "recovery_required",
    "incomplete_addresses",
  ]),
  /** How many accounts nobody here is linked to. */
  v.strictObject({ unlinked_accounts: Count }),
  /** The rules that take a domain from a value of each person. */
  v.strictObject({ dynamic_domains: v.array(Id) }),
]);
export type AllowedDomainsBlock = v.InferOutput<typeof AllowedDomainsBlock>;
export type Alias = v.InferOutput<typeof Alias>;
export type Mapping = v.InferOutput<typeof Mapping>;
export type Rule = v.InferOutput<typeof Rule>;
export type Source = v.InferOutput<typeof Source>;
export type Status = v.InferOutput<typeof Status>;
export type Explanation = v.InferOutput<typeof Explanation>;
export type Proposal = v.InferOutput<typeof Proposal>;
export type Review = v.InferOutput<typeof Review>;
export type AllowedDomainsReview = v.InferOutput<typeof AllowedDomainsReview>;

/** Every destination that the user can see. */
export async function listDestinations(signal: AbortSignal): Promise<Summary[]> {
  const Destinations = v.object({ destinations: v.array(Summary) });
  return (await request("GET", PATH, Destinations, { signal })).destinations;
}

const PATH = "/v1/scim_outbound";
const queryPath = (destination: string) => `${PATH}/${destination}/_query` as const;

export function getStatus(destination: string, signal?: AbortSignal): Promise<Status> {
  return request(
    "POST",
    queryPath(destination),
    v.pipe(
      v.object({ status: Status }),
      v.check((r) => r.status.destination === destination),
      v.transform((r) => r.status),
    ),
    { ...(signal && { signal }), body: "status" },
  );
}

/** Why an account waits for somebody. All of it can be empty, because only the application knows. */
const HeldReason = v.object({
  issues: v.array(Issue),
  pending_reinstatement: v.boolean(),
  /** What the application answered to the last change, if it didn't accept it. */
  failed_attempt: v.nullable(v.union([v.literal("unknown"), v.object({ refused: Count })])),
});
export type HeldReason = v.InferOutput<typeof HeldReason>;

const HeldAccount = v.object({
  /** Null for some accounts of nobody. */
  assignment: v.nullable(Id),
  /** This and the rule are null if nobody here has this account. */
  person: v.nullable(Id),
  rule: v.nullable(Id),
  /** Null if the user can't see everything that it depends on. */
  reason: v.nullable(HeldReason),
});
export type HeldAccount = v.InferOutput<typeof HeldAccount>;

const Details = v.object({
  revision: Id,
  /** Both are null if the user can't see everybody in them. */
  outstanding: v.nullable(v.array(Assignment)),
  pending_suspensions: v.nullable(
    v.array(v.object({ ...Assignment.entries, due_since: UnixSeconds })),
  ),
  /** `hidden` counts the accounts of people that the user can't see. */
  held: v.union([
    v.object({ listed: v.object({ accounts: v.array(HeldAccount), hidden: Count }) }),
    v.picklist(["not_reported", "too_many"]),
  ]),
  /**
   * Null if the user can't see all of them, if there are too many, or until the server that sends
   * the changes has reported about this revision.
   */
  unresolved: v.nullable(
    v.array(
      v.object({ provider_id: v.string(), external_id: Id, active: v.nullable(v.boolean()) }),
    ),
  ),
});
export type Details = v.InferOutput<typeof Details>;

/** Who the numbers in the status are about. Null if the user can't see the rules. */
export async function getDetails(
  destination: string,
  signal: AbortSignal,
): Promise<Details | null> {
  const Reply = v.object({ details: v.nullable(Details) });
  return (await request("POST", queryPath(destination), Reply, { signal, body: "details" }))
    .details;
}

const EnablePreview = v.object({
  revision: Id,
  accounts: v.array(v.object({ ...Assignment.entries, issues: v.array(Issue) })),
});
export type EnablePreview = v.InferOutput<typeof EnablePreview>;

/**
 * Who gets a new account once the destination is turned on, with the rules of this status. Null if
 * the user can't see everybody, or if editing is locked.
 */
export async function previewEnable(
  { destination, revision }: Status,
  signal: AbortSignal,
): Promise<EnablePreview | null> {
  const Reply = v.object({ enable_preview: v.nullable(EnablePreview) });
  const body = "preview_enable";
  const { enable_preview: found } = await request("POST", queryPath(destination), Reply, {
    signal,
    body,
  });
  if (found && found.revision !== revision) {
    throw new WriterError("changed");
  }
  return found;
}

/** Null if the user can't see everything that decides about this person. */
export async function explain(destination: string, person: string): Promise<Explanation[] | null> {
  const Reply = v.object({ explanation: v.nullable(v.array(Explanation)) });
  const body = { explain: { person } };
  return (await request("POST", queryPath(destination), Reply, { body })).explanation;
}

// Rust sends sorted maps and sets. Keep null (all) distinct from [] (nobody).
function sourceSet(sources: Source[]) {
  return sources.map((source) => JSON.stringify(source)).toSorted();
}

/** The same for two rules that are the same to the server. */
export function canonicalRule(rule: Rule): string {
  return JSON.stringify([
    rule.name ?? null,
    rule.primary,
    rule.display_name,
    rule.retired,
    sourceSet(rule.sources),
    Object.entries(rule.aliases)
      .toSorted(([a], [b]) => (a < b ? -1 : 1))
      .map(([id, { value, required, sources }]) => [
        id,
        value,
        required,
        sources && sourceSet(sources),
      ]),
    rule.display_mapping,
    rule.display_ownership,
  ]);
}

function canonical(proposal: Proposal) {
  const { revision, rules, loss_threshold } = v.parse(Proposal, proposal);
  return JSON.stringify([
    revision,
    loss_threshold,
    Object.keys(rules)
      .toSorted()
      .map((id) => [id, canonicalRule(rules[id]!)]),
  ]);
}

/** Whether each account is there once, and is from one of these rules. */
const isAboutEach = (accounts: Assignment[], rules: Record<string, Rule>) =>
  accounts.every(({ rule }) => Object.hasOwn(rules, rule)) &&
  new Set(accounts.map(({ assignment }) => assignment)).size === accounts.length;

/** Who would lose their account if these rules were saved, which needs editing to be unlocked. */
export function preview(status: Status, actor: string, rules: Record<string, Rule>) {
  const { destination, revision } = status;
  const proposal: Proposal = { revision, rules, loss_threshold: null };
  return request(
    "POST",
    queryPath(destination),
    v.pipe(
      v.object({ impact: v.object({ review: Review, confirmation_required: v.boolean() }) }),
      v.check(
        ({ impact: { review, confirmation_required } }) =>
          review.actor === actor &&
          review.destination === destination &&
          review.previous_threshold === status.loss_threshold &&
          canonical(review.proposal) === canonical(proposal) &&
          confirmation_required === review.losses.length > review.previous_threshold &&
          isAboutEach([...review.losses, ...(review.additions ?? [])], rules),
      ),
      v.transform(({ impact }): Review => impact.review),
    ),
    { body: { preview: proposal } },
  );
}

/** The server can't say what a shorter list of domains changes. */
export class AllowedDomainsError extends Error {
  override name = "AllowedDomainsError";
  readonly block: AllowedDomainsBlock;

  constructor(block: AllowedDomainsBlock) {
    super(`The domains can't be limited: ${JSON.stringify(block)}`);
    this.block = block;
  }
}

const domainSet = (domains: string[]) => JSON.stringify(domains.toSorted());

/** What a list of allowed domains would change at a destination. */
export async function previewAllowedDomains(
  status: Status,
  actor: string,
  domains: string[],
  signal: AbortSignal,
): Promise<AllowedDomainsReview> {
  const { destination, revision, policy } = status;
  const body = { preview_allowed_domains: { revision, allowed_domains: domains } };
  const Reply = v.union([
    v.pipe(
      v.strictObject({ allowed_domains_preview: AllowedDomainsReview }),
      v.check(
        ({ allowed_domains_preview: review }) =>
          review.actor === actor &&
          review.destination === destination &&
          review.change.revision === revision &&
          domainSet(review.change.allowed_domains) === domainSet(domains) &&
          domainSet(review.previous_domains) === domainSet(policy?.allowed_domains ?? []),
      ),
    ),
    v.strictObject({ allowed_domains_blocked: AllowedDomainsBlock }),
  ]);
  const reply = await request("POST", queryPath(destination), Reply, { body, signal });
  if ("allowed_domains_blocked" in reply) {
    throw new AllowedDomainsError(reply.allowed_domains_blocked);
  }
  return reply.allowed_domains_preview;
}

/** All that this server found in the application. */
const RecoveryReview = v.strictObject({
  destination: Id,
  revision: Id,
  generation: Id,
  /** Only the server can read this. */
  evidence: v.pipe(v.string(), v.nonEmpty()),
  unresolved: Count,
});
export type RecoveryReview = v.InferOutput<typeof RecoveryReview>;

const WriterBlock = v.picklist([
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
]);
export type WriterBlock = v.InferOutput<typeof WriterBlock> | "not_running";

/** The server that sends the changes did not do something. */
export class WriterError extends Error {
  override name = "WriterError";
  readonly reason: WriterBlock;

  constructor(reason: WriterBlock) {
    super(`The writer answered with ${reason}`);
    this.reason = reason;
  }
}

/** What an operation answers instead of its own reply. */
const Blocked = v.union([
  v.literal("writer_unavailable"),
  v.strictObject({ writer_blocked: WriterBlock }),
]);

function orThrow<Reply>(reply: Reply | v.InferOutput<typeof Blocked>): Reply {
  if (v.is(Blocked, reply)) {
    throw new WriterError(reply === "writer_unavailable" ? "not_running" : reply.writer_blocked);
  }
  return reply;
}

/** Read every account in the application. Null if there is nothing to recover any more. */
export async function reviewRecovery(status: Status): Promise<RecoveryReview | null> {
  const { destination, revision, designation } = status;
  if (!designation) {
    throw new WriterError("not_designated");
  }
  const { generation } = designation;
  const Reply = v.pipe(
    v.strictObject({ recovery_review: v.nullable(RecoveryReview) }),
    v.check(
      ({ recovery_review: review }) =>
        review === null ||
        (review.destination === destination &&
          review.revision === revision &&
          review.generation === generation),
    ),
  );
  const command = { review_recovery: { revision, generation } };
  const reply = await request("POST", PATH, v.union([Reply, Blocked]), {
    body: { destination, command },
  });
  return orThrow(reply).recovery_review;
}

const Applied = v.pipe(
  v.object({ applied: v.object({ destination: Id, revision: Id }) }),
  v.transform(({ applied }) => applied),
);

export interface NewDestination {
  name: string;
  endpoint: string;
  policy: AddressPolicy;
}

/** Create a destination that is turned off, and return its UUID. */
export async function createDestination(create: NewDestination): Promise<string> {
  return (await request("POST", PATH, Applied, { body: { command: { create } } })).destination;
}

/** Changes to a destination, which have a new revision. */
type Change =
  | { rename_destination: { revision: string; name: string } }
  | { endpoint: { revision: string; endpoint: string } }
  | { designate: { revision: string; replica: string } }
  | { set_credential: { revision: string; token: string } }
  | { clear_credential: { revision: string } }
  | { enable: { revision: string; generation: string } }
  | { pause: { revision: string } }
  | { resume: { revision: string } }
  | { reapprove: { revision: string; rule: string } }
  | { apply_allowed_domains: { review: AllowedDomainsReview } }
  | { apply: { proposal: Proposal; confirmation: Review } };

/** Make a change, and return the revision that results. */
export async function change(status: Status, command: Change): Promise<string> {
  const { destination, revision } = status;
  const Reply = v.pipe(
    Applied,
    v.check((applied) => applied.destination === destination && applied.revision !== revision),
  );
  return (await request("POST", PATH, Reply, { body: { destination, command } })).revision;
}

/** Save the rules of a review, exactly as the user has seen it. */
export const applyReview = (status: Status, review: Review): Promise<string> =>
  change(status, { apply: { proposal: review.proposal, confirmation: review } });

/** Save the domains, if they still do exactly what the user has seen. */
export const applyAllowedDomains = (
  status: Status,
  review: AllowedDomainsReview,
): Promise<string> => change(status, { apply_allowed_domains: { review } });

/** Save a rule in a way that ends no account. Another change needs `preview` and the user's consent. */
export async function saveRule(
  status: Status,
  actor: string,
  uuid: string,
  rule: Rule,
): Promise<void> {
  const review = await preview(status, actor, { [uuid]: rule });
  if (review.losses.length > 0) {
    throw new WriterError("changed");
  }
  await applyReview(status, review);
}

/** What only the server that sends the changes can do, with its answer to each. */
const DONE = {
  activate: "activated",
  deactivate: "deactivated",
  drain: "drained",
  test_credential: "credential_verified",
  retry: "reconciled",
  finish_recovery: "recovery_finished",
} as const;

interface Operations {
  activate: { revision: string; generation: string; previous_writer_isolated: true };
  deactivate: { revision: string; generation: string };
  /** Stop for good, so that another server can take over. */
  drain: { revision: string; generation: string };
  test_credential: { revision: string };
  retry: { revision: string; person: string; rule: string };
  finish_recovery: {
    review: RecoveryReview;
    previous_writer_isolated: true;
    inflight_work_accounted_for: true;
  };
}

export async function operate<Name extends keyof Operations>(
  { destination }: Status,
  name: Name,
  operation: Operations[Name],
): Promise<void> {
  const reply = await request("POST", PATH, v.union([v.literal(DONE[name]), Blocked]), {
    body: { destination, command: { [name]: operation } },
  });
  orThrow(reply);
}

/** Let the server that answers send the changes from now on. No other server may do so any more. */
export async function takeOver(status: Status): Promise<void> {
  if (isChosen(status)) {
    try {
      await activate(status);
      return;
    } catch (error) {
      // After a restore, a server can't go on from where it was. It has to be chosen again.
      if (!(error instanceof WriterError && error.reason === "retired")) {
        throw error;
      }
    }
  }
  const { local_replica: replica, destination } = status;
  if (!replica) {
    throw new WriterError("not_designated");
  }
  const revision = await change(status, { designate: { revision: status.revision, replica } });
  const current = await getStatus(destination);
  if (current.revision !== revision || current.designation?.replica !== replica) {
    throw new WriterError("changed");
  }
  await activate(current);
}

async function activate(status: Status): Promise<void> {
  const { revision, designation } = status;
  if (!designation) {
    throw new WriterError("changed");
  }
  const { generation } = designation;
  await operate(status, "activate", { revision, generation, previous_writer_isolated: true });
}

/** The server that answered was chosen, and has not stopped for good. It perhaps has to start. */
export const isChosen = ({ local_activation: activation, health }: Status): boolean =>
  (activation === "active" || activation === "inactive") && !health?.drained;
