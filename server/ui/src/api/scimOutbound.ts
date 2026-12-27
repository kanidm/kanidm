import * as v from "valibot";
import { request } from "./request";

// Built-in account UUIDs need not have a standard version.
export const uuidPattern = "[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}";
const Id = v.pipe(v.string(), v.regex(new RegExp(`^${uuidPattern}$`)));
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
  name: v.nullish(v.string()),
  sources: v.array(Source),
  primary: Mapping,
  aliases: v.optional(v.record(Id, Alias)),
  display_mapping: v.optional(v.nullable(Mapping)),
  display_ownership: v.optional(v.picklist(["Authoritative", "InitialOnly", "ReportOnly"])),
  display_name: v.boolean(),
  retired: v.boolean(),
});
const Rules = v.record(Id, Rule);
const Access = v.object({
  configure: v.boolean(),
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
const Health = v.object({
  seen_at: UnixSeconds,
  completed_at: UnixSeconds,
  held: Count,
  unresolved: Count,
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

// An older destination can have managed aliases and an empty list that permits no domains.
const AddressPolicy = v.pipe(
  v.strictObject({
    username_format: v.picklist(["unrestricted", "email"]),
    allowed_domains: v.array(v.string()),
    email_mode: v.picklist(["contacts", "managed_aliases"]),
    one_per_person_per_domain: v.boolean(),
  }),
  v.check(
    ({ username_format, allowed_domains, email_mode, one_per_person_per_domain }) =>
      username_format === "email" ||
      (allowed_domains.length === 0 && email_mode === "contacts" && !one_per_person_per_domain),
  ),
);
export type AddressPolicy = v.InferOutput<typeof AddressPolicy>;

// Older rehearsal daemons publish the vendor enum. Normalize it at the wire boundary.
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

const Status = v.object({
  // A replica may have no health report yet, or predate health reporting.
  health: v.nullish(Health),
  destination: Id,
  name: v.nullish(v.string()),
  revision: Id,
  enabled: v.boolean(),
  paused: v.boolean(),
  local_replica: v.optional(Id),
  local_activation: v.picklist(["active", "inactive", "not_designated", "unavailable"]),
  last_credential_test: UnixSeconds,
  configured: v.boolean(),
  endpoint: v.nullable(v.pipe(v.string(), v.url(), v.startsWith("https://"))),
  policy: v.nullable(AddressPolicyReply),
  designation: v.nullable(v.object({ replica: Id, generation: Id })),
  loss_threshold: Threshold,
  outstanding: Count,
  pending_suspensions: Count,
  access: Access,
  rules: v.nullable(Rules),
});
const DestinationSummary = v.object({
  destination: Id,
  name: v.nullable(v.string()),
  revision: Id,
  enabled: v.boolean(),
  paused: v.boolean(),
});
const AssignmentRef = v.strictObject({ assignment: Id, person: Id, rule: Id });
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
const Details = v.object({
  revision: Id,
  outstanding: v.array(AssignmentRef),
  pending_suspensions: v.array(v.object({ ...AssignmentRef.entries, due_since: UnixSeconds })),
  held: v.nullable(
    v.array(v.object({ assignment: Id, person: v.nullable(Id), rule: v.nullable(Id) })),
  ),
  unresolved: v.nullable(
    v.array(
      v.object({ provider_id: v.string(), external_id: Id, active: v.nullable(v.boolean()) }),
    ),
  ),
});
const EnablePreview = v.object({
  revision: Id,
  accounts: v.array(v.object({ ...AssignmentRef.entries, issues: v.array(Issue) })),
});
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
  warnings: v.optional(v.array(Issue)),
  desired_aliases: v.optional(v.array(v.string())),
  primary_difference: v.nullable(v.string()),
  observed_at: UnixSeconds,
  outstanding: v.boolean(),
});
const Proposal = v.strictObject({
  revision: Id,
  rules: Rules,
  loss_threshold: v.nullable(Threshold),
});
const Review = v.strictObject({
  actor: Id,
  destination: Id,
  proposal: Proposal,
  losses: v.array(AssignmentRef),
  additions: v.optional(v.array(AssignmentRef)),
  previous_threshold: Threshold,
});
export type Alias = v.InferOutput<typeof Alias>;
export type Mapping = v.InferOutput<typeof Mapping>;
export type Rule = v.InferOutput<typeof Rule>;
export type Source = v.InferOutput<typeof Source>;
export type Status = v.InferOutput<typeof Status>;
export type DestinationSummary = v.InferOutput<typeof DestinationSummary>;
export type Details = v.InferOutput<typeof Details>;
export type EnablePreview = v.InferOutput<typeof EnablePreview>;
export type Explanation = v.InferOutput<typeof Explanation>;
export type Proposal = v.InferOutput<typeof Proposal>;
export type Review = v.InferOutput<typeof Review>;

export function listDestinations(signal?: AbortSignal) {
  return request(
    "GET",
    "/v1/scim_outbound",
    v.pipe(
      v.object({ destinations: v.array(DestinationSummary) }),
      v.transform(({ destinations }) => destinations),
    ),
    signal && { signal },
  );
}

export function getStatus(destination: string, signal: AbortSignal) {
  return request(
    "POST",
    `/v1/scim_outbound/${destination}/_query`,
    v.pipe(
      v.object({ status: Status }),
      v.check((r) => r.status.destination === destination),
      v.transform((r) => r.status),
    ),
    { signal, body: "status" },
  );
}

type DestinationRevision = Pick<Status, "destination" | "revision">;

export function getDetails({ destination, revision }: DestinationRevision, signal?: AbortSignal) {
  return request(
    "POST",
    `/v1/scim_outbound/${destination}/_query`,
    v.pipe(
      v.object({ details: v.nullable(Details) }),
      v.transform(({ details }) => details),
      v.check((details) => details === null || details.revision === revision),
    ),
    { body: "details", ...(signal && { signal }) },
  );
}

export function previewEnable(
  { destination, revision }: DestinationRevision,
  signal?: AbortSignal,
) {
  return request(
    "POST",
    `/v1/scim_outbound/${destination}/_query`,
    v.pipe(
      v.object({ enable_preview: v.nullable(EnablePreview) }),
      v.transform(({ enable_preview }) => enable_preview),
      v.check((result) => result === null || result.revision === revision),
    ),
    { body: "preview_enable", ...(signal && { signal }) },
  );
}

export function explain(destination: string, person: string) {
  return request(
    "POST",
    `/v1/scim_outbound/${destination}/_query`,
    v.object({ explanation: v.nullable(v.array(Explanation)) }),
    { body: { explain: { person } } },
  );
}

// Rust sends sorted maps and sets. Keep null (all) distinct from [] (nobody).
function sourceSet(sources: Source[]) {
  return sources.map((source) => JSON.stringify(source)).toSorted();
}

export function canonicalRule(rule: Rule) {
  const aliases = rule.aliases ?? {};
  return JSON.stringify([
    rule.name ?? null,
    rule.primary,
    rule.display_name,
    rule.retired,
    sourceSet(rule.sources),
    Object.keys(aliases)
      .toSorted()
      .map((id) => {
        const alias = aliases[id]!;
        return [
          id,
          alias.value,
          alias.required,
          alias.sources === null ? null : sourceSet(alias.sources),
        ];
      }),
    rule.display_mapping ?? null,
    rule.display_ownership ?? "Authoritative",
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

export function preview(status: Status, actor: string, proposal: Proposal) {
  const { destination } = status;
  return request(
    "POST",
    `/v1/scim_outbound/${destination}/_query`,
    v.pipe(
      v.object({ impact: v.object({ review: Review, confirmation_required: v.boolean() }) }),
      v.transform((r) => r.impact),
      v.check(({ review, confirmation_required }) => {
        const assignments = [...review.losses, ...(review.additions ?? [])];
        return (
          review.actor === actor &&
          review.destination === destination &&
          review.previous_threshold === status.loss_threshold &&
          review.proposal.revision === status.revision &&
          canonical(review.proposal) === canonical(proposal) &&
          confirmation_required === review.losses.length > review.previous_threshold &&
          assignments.every(({ rule }) => Object.hasOwn(proposal.rules, rule)) &&
          new Set(assignments.map(({ assignment }) => assignment)).size === assignments.length
        );
      }),
    ),
    { body: { preview: proposal } },
  );
}

const RecoveryReview = v.strictObject({
  destination: Id,
  revision: Id,
  generation: Id,
  evidence: v.pipe(v.string(), v.nonEmpty()),
  unresolved: Count,
});
export type RecoveryReview = v.InferOutput<typeof RecoveryReview>;

const WriterBlock = v.picklist([
  "disabled",
  "paused",
  "inactive",
  "not_designated",
  "unavailable",
  "credential_rejected",
  "held",
  "changed",
  "busy",
]);
const WriterReply = v.union([
  v.picklist([
    "activated",
    "deactivated",
    "drained",
    "credential_verified",
    "reconciled",
    "recovery_finished",
    "writer_unavailable",
  ]),
  v.strictObject({ writer_blocked: WriterBlock }),
]);
export type WriterReply = v.InferOutput<typeof WriterReply>;

export function reviewRecovery(status: Status) {
  const generation = status.designation?.generation;
  if (!generation) throw new Error("No writer designation");
  return request(
    "POST",
    "/v1/scim_outbound",
    v.union([
      v.pipe(
        v.strictObject({ recovery_review: v.nullable(RecoveryReview) }),
        v.check(
          ({ recovery_review: review }) =>
            review === null ||
            (review.destination === status.destination &&
              review.revision === status.revision &&
              review.generation === generation),
        ),
      ),
      v.literal("writer_unavailable"),
      v.strictObject({ writer_blocked: WriterBlock }),
    ]),
    {
      body: {
        destination: status.destination,
        command: { review_recovery: { revision: status.revision, generation } },
      },
    },
  );
}

type Command =
  | {
      finish_recovery: {
        review: RecoveryReview;
        previous_writer_isolated: true;
        inflight_work_accounted_for: true;
      };
    }
  | { activate: { revision: string; generation: string; previous_writer_isolated: true } }
  | { deactivate: { revision: string; generation: string } }
  | { drain: { revision: string; generation: string } }
  | { test_credential: { revision: string } }
  | { retry: { revision: string; person: string; rule: string } }
  | { enable: { revision: string; generation: string } }
  | { pause: { revision: string } }
  | { resume: { revision: string } }
  | { apply: { proposal: Proposal; confirmation: Review } }
  | { rename_destination: { revision: string; name: string } }
  | { reapprove: { revision: string; rule: string } }
  | { endpoint: { revision: string; endpoint: string } }
  | { designate: { revision: string; replica: string } }
  | { set_credential: { revision: string; token: string } }
  | { clear_credential: { revision: string } };

const Applied = v.object({ applied: v.object({ destination: Id, revision: Id }) });

export function createDestination(settings: {
  name?: string | null;
  endpoint: string;
  policy: AddressPolicy;
}) {
  return request("POST", "/v1/scim_outbound", Applied, {
    body: { command: { create: settings } },
  });
}

export function renameDestination(status: DestinationRevision, name: string) {
  return applyDestinationChange(status, {
    rename_destination: { revision: status.revision, name },
  });
}

function writerSuccess(command: Command) {
  if ("activate" in command) return "activated";
  if ("deactivate" in command) return "deactivated";
  if ("drain" in command) return "drained";
  if ("test_credential" in command) return "credential_verified";
  if ("retry" in command) return "reconciled";
  if ("finish_recovery" in command) return "recovery_finished";
  return null;
}

export async function commit(status: Status, command: Command) {
  const { destination } = status;
  const expected = writerSuccess(command);
  if (expected) {
    return request(
      "POST",
      "/v1/scim_outbound",
      v.pipe(
        WriterReply,
        v.check(
          (reply) =>
            typeof reply !== "string" || reply === "writer_unavailable" || reply === expected,
        ),
      ),
      { body: { destination, command } },
    );
  }
  return applyDestinationChange(status, command);
}

function applyDestinationChange({ destination, revision }: DestinationRevision, command: Command) {
  return request(
    "POST",
    "/v1/scim_outbound",
    v.pipe(
      Applied,
      v.check(
        ({ applied }) => applied.destination === destination && applied.revision !== revision,
      ),
    ),
    { body: { destination, command } },
  );
}
