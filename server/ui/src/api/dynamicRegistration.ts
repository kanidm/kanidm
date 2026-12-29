import * as v from "valibot";
import { request, requestWithOperationId } from "./request";
import { parseUuid } from "./uuid";

const Uuid = v.pipe(
  v.string(),
  v.check((value) => parseUuid(value) !== null, "Invalid UUID"),
);
const Count = v.pipe(v.number(), v.safeInteger(), v.minValue(0));
// Bound Unix seconds to the range that a JavaScript Date can represent.
const DATE_LIMIT_SECONDS = 8_640_000_000_000;
const Timestamp = v.pipe(Count, v.maxValue(DATE_LIMIT_SECONDS));
const SignedTimestamp = v.pipe(
  v.number(),
  v.safeInteger(),
  v.minValue(-DATE_LIMIT_SECONDS),
  v.maxValue(DATE_LIMIT_SECONDS),
);
const DynamicProfile = v.picklist(["interactive", "background_dpop"]);
export type DynamicProfile = v.InferOutput<typeof DynamicProfile>;

const RegistrationStatus = v.object({
  policy: v.nullable(
    v.object({
      // A historical policy can lack this field's value.
      allowed_profiles: v.nullable(v.array(DynamicProfile)),
      generation: Uuid,
      revision: Uuid,
      scopes: v.array(v.string()),
      eligible: v.array(Uuid),
      eligible_hidden: v.boolean(),
      keys: v.array(v.object({ id: v.string(), status: v.string(), valid_from: Timestamp })),
    }),
  ),
  conflicting_generations: v.array(Uuid),
  introspection_requires_authentication: v.boolean(),
  introspection_credential_configured: v.boolean(),
});
export type RegistrationStatus = v.InferOutput<typeof RegistrationStatus>;

const RegistrationCursor = v.object({ registration: Uuid, person: Uuid, grant: Uuid });
export type RegistrationCursor = v.InferOutput<typeof RegistrationCursor>;

const Grant = v.object({
  grant: Uuid,
  registration: Uuid,
  person: Uuid,
  person_name: v.nullish(v.string()),
  unverified_label: v.nullish(v.string()),
  scopes: v.array(v.string()),
  /** Empty if the app didn't name any, so that its access is for the client itself. */
  resources: v.array(v.string()),
  state: v.picklist(["pending", "active", "blocked", "expired", "revoked"]),
  authorised_at: SignedTimestamp,
  issued_at: SignedTimestamp,
  expires_at: v.nullish(SignedTimestamp),
  revoked_at: v.nullish(SignedTimestamp),
});
export type Grant = v.InferOutput<typeof Grant>;

const RegistrationSummary = v.object({
  registration: Uuid,
  people: Count,
  grants: Count,
  can_revoke: v.optional(v.boolean(), false),
});
export type RegistrationSummary = v.InferOutput<typeof RegistrationSummary>;

const GrantPage = v.object({
  replica: Uuid,
  observed_at: Timestamp,
  partial: v.boolean(),
  registrations: v.array(RegistrationSummary),
  grants: v.array(Grant),
  next: v.nullable(RegistrationCursor),
});
export type GrantPage = v.InferOutput<typeof GrantPage>;

export interface GrantFilters {
  registration: string | null;
  person: string | null;
  include_inactive: boolean;
  after: RegistrationCursor | null;
  limit: 100;
}

export type PolicyCommand =
  | { enable: { allowed_profiles: DynamicProfile[]; scopes: string[]; eligible: string[] } }
  | { set_scopes: { generation: string; revision: string; scopes: string[] } }
  | {
      update_eligible: { generation: string; revision: string; add: string[]; remove: string[] };
    }
  | { disable: { generation: string } };

const StatusReply = v.strictObject({ status: RegistrationStatus });
const GrantsReply = v.strictObject({ grants: GrantPage });
const AppliedReply = v.strictObject({ applied: v.object({ generation: Uuid }) });
const RevokedReply = v.strictObject({
  revoked: v.object({ grants: Count, observed_at: Timestamp }),
});

const registrationPath = (resource: string) =>
  `/v1/oauth2/${encodeURIComponent(resource)}/_registration` as const;

// The shared reply enum also has an introspection credential variant. Keep unexpected response
// bodies out of parser errors.
const RESPONSE_OPTIONS = { hasSecret: true };

function query<Schema extends v.GenericSchema>(
  resource: string,
  schema: Schema,
  body: "status" | { grants: GrantFilters },
  signal?: AbortSignal,
) {
  return request("POST", `${registrationPath(resource)}/_query`, schema, {
    ...RESPONSE_OPTIONS,
    body,
    ...(signal && { signal }),
  });
}

export async function getRegistrationStatus(
  resource: string,
  signal?: AbortSignal,
): Promise<RegistrationStatus> {
  return (await query(resource, StatusReply, "status", signal)).status;
}

export async function getRegistrationGrants(
  resource: string,
  filters: GrantFilters,
  signal?: AbortSignal,
): Promise<GrantPage> {
  return (await query(resource, GrantsReply, { grants: filters }, signal)).grants;
}

export async function applyRegistrationPolicy(resource: string, command: PolicyCommand) {
  const path = registrationPath(resource);
  const options = { ...RESPONSE_OPTIONS, body: command };
  if ("disable" in command) {
    return (await request("POST", path, RevokedReply, options)).revoked;
  }
  const generation =
    "set_scopes" in command
      ? command.set_scopes.generation
      : "update_eligible" in command
        ? command.update_eligible.generation
        : null;
  const schema = v.pipe(
    AppliedReply,
    v.check(
      ({ applied }) =>
        generation === null || applied.generation.toLowerCase() === generation.toLowerCase(),
    ),
  );
  return (await request("POST", path, schema, options)).applied;
}

export async function revokeRegistration(
  resource: string,
  registration: string,
  reviewed: string[],
) {
  const { data, operationId } = await requestWithOperationId(
    "POST",
    registrationPath(resource),
    RevokedReply,
    { ...RESPONSE_OPTIONS, body: { revoke_registration: { registration, reviewed } } },
  );
  return { ...data.revoked, operationId };
}
