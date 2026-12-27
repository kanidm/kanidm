import * as v from "valibot";
import { ApiError, requestWithOperationId } from "./request";
import { parseUrl } from "./url";

/**
 * Everything that depends on the contract of `/v1/authorise`. See "Slice 3: OAuth2 sign-in and
 * consent" in the web client and HTTP API design.
 */

/**
 * A browser that opens one of these can run a script here, or show content that is not from the
 * application. The server refuses them too. Applications can register any other scheme.
 */
const REFUSED_SCHEMES = [
  "javascript:",
  "vbscript:",
  "data:",
  "blob:",
  "filesystem:",
  "about:",
  "view-source:",
  "file:",
];

export const isRefusedScheme = (protocol: string): boolean => REFUSED_SCHEMES.includes(protocol);

/** Where to go in the application. It can contain an authorisation code. */
export interface AppLocation {
  address: string;
  /** Whether the browser opens it in this tab, and not in an application of its own. */
  isWeb: boolean;
}

export const AppLocation = v.pipe(
  v.string(),
  v.transform((value) => parseUrl(value)),
  v.instance(URL),
  v.check(({ protocol }) => !isRefusedScheme(protocol)),
  v.transform(({ href, protocol }): AppLocation => {
    // This is the address as it was checked.
    return { address: href, isWeb: protocol === "https:" || protocol === "http:" };
  }),
);

const NonEmptyText = v.pipe(v.string(), v.nonEmpty());

/** The account that the server decided the step for. */
const Account = v.object({ uuid: NonEmptyText, spn: NonEmptyText });
export type Account = v.InferOutput<typeof Account>;

const RedirectStep = v.object({ step: v.literal("redirect"), location: AppLocation });

// Match the registration limit. The label is unverified even when it passes these checks.
const AppLabel = v.pipe(
  NonEmptyText,
  v.maxCodePoints(64),
  v.check(
    (label) =>
      !/[\p{Cc}\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff\u061c\u00ad\u180e\u{e0000}-\u{e007f}]/u.test(
        label,
      ),
  ),
);

const Step = v.variant("step", [
  v.object({
    step: v.literal("login"),
    client_name: v.string(),
    login_hint: v.nullish(v.string()),
  }),
  v.object({ step: v.literal("verify"), client_name: v.string(), account: Account }),
  v.object({
    step: v.literal("consent"),
    client_name: v.string(),
    account: Account,
    scopes: v.array(v.string()),
    /** The address that the application gets, or null if absent or its scope wasn't requested. */
    email: v.nullable(v.string()),
    /** The resource that the access token is for, or null if the application didn't name one. */
    resource: v.nullish(NonEmptyText),
    consent_token: NonEmptyText,
  }),
  v.object({
    step: v.literal("dynamic_consent"),
    service_name: NonEmptyText,
    unverified_label: v.nullish(AppLabel),
    registration: v.pipe(v.string(), v.uuid()),
    account: Account,
    scopes: v.pipe(v.array(NonEmptyText), v.nonEmpty()),
    pii_scopes: v.array(NonEmptyText),
    background_access: v.boolean(),
    resource: v.nullish(NonEmptyText),
    consent_token: NonEmptyText,
  }),
  RedirectStep,
  v.object({ step: v.literal("denied"), client_name: v.string(), account: Account }),
]);
export type AuthoriseStep = v.InferOutput<typeof Step>;

/** The answers have consent tokens and authorisation codes. */
function post<Schema extends v.GenericSchema>(
  tx: string,
  action: "_next" | "_permit" | "_reject",
  schema: Schema,
  options: { body?: unknown; signal?: AbortSignal },
) {
  const path = `/v1/authorise/${encodeURIComponent(tx)}/${action}` as const;
  return requestWithOperationId("POST", path, schema, { ...options, hasSecret: true });
}

/** Ask the server what the user has to do next. This can be repeated. */
export function nextStep(tx: string, signal: AbortSignal) {
  return post(tx, "_next", Step, { signal });
}

/**
 * Tell the server what the user decided. This can't be aborted, because the server may already have
 * acted on it.
 */
export async function decide(
  tx: string,
  decision: "permit" | "reject",
  consentToken: string,
): Promise<AppLocation> {
  const body = { consent_token: consentToken };
  return (await post(tx, `_${decision}`, RedirectStep, { body })).data.location;
}

/** The transaction is over, or another one has replaced it. The user has to begin again. */
export function hasTransactionEnded(error: unknown): boolean {
  return error instanceof ApiError && error.code === "ui0003invalidoauth2resume";
}

/** The consent has expired, or belongs to another session. The user has to decide again. */
export function isConsentRefused(error: unknown): boolean {
  return (
    error instanceof ApiError && (error.code === "invalidsessionstate" || error.status === 401)
  );
}

/** What an application can see, in the order to show it. */
const SEEN = [
  { item: "email", scopes: ["email"] },
  { item: "groups", scopes: ["groups", "groups_uuid", "groups_name", "groups_spn"] },
  { item: "sshKeys", scopes: ["ssh_publickeys"] },
] as const;
export type SeenItem = "name" | (typeof SEEN)[number]["item"];

/** Scopes that add nothing to what every application can see. */
const BASIC_SCOPES = ["openid", "profile"];

/** What scopes give access to, and the names of those that are unknown here. */
export function describeScopes(scopes: string[]): { seen: SeenItem[]; other: string[] } {
  const known: string[] = [...BASIC_SCOPES, ...SEEN.flatMap((entry) => entry.scopes)];
  const found = SEEN.filter((entry) => entry.scopes.some((scope) => scopes.includes(scope)));
  return {
    seen: ["name", ...found.map(({ item }) => item)],
    other: scopes.filter((scope) => !known.includes(scope)),
  };
}
