import * as v from "valibot";
import { request } from "./request";
import { Timestamp } from "./session";

/** What is signed in to an account: its login sessions, and the applications that have access. */

const Application = v.pipe(
  v.object({
    id: v.string(),
    parent: v.nullable(v.string()),
    expires: v.nullable(Timestamp),
    issued_at: Timestamp,
    /** The name of the client, or its UUID if the user can't see it. */
    oauth_client: v.string(),
    oauth_client_display_name: v.optional(v.string()),
    authorised_at: v.optional(Timestamp),
    dynamic: v.optional(
      v.object({ unverified_label: v.nullable(v.string()), authorised_at: Timestamp }),
    ),
  }),
  v.transform((session) => ({
    id: session.id,
    client: session.oauth_client_display_name ?? null,
    /** For an application that registered itself: the name that it chose, if it did. */
    unverified: session.dynamic ? { name: session.dynamic.unverified_label } : null,
    /** The login with which the user approved it. If that ends early, this ends too. */
    login: session.parent,
    /** Null if the access ends with the login at the latest. */
    signedInAt: session.authorised_at ?? session.dynamic?.authorised_at ?? null,
    renewedAt: session.issued_at,
    /** When the access ends, unless the application renews it before that. */
    expiresAt: session.expires,
  })),
);
/** The access that an OAuth2 client has to an account. */
export type Application = v.InferOutput<typeof Application>;

const Seconds = v.pipe(
  v.number(),
  v.transform((seconds) => seconds * 1000),
);

const Login = v.pipe(
  v.object({
    session_id: v.string(),
    issued_at: Seconds,
    state: v.union([v.picklist(["neverexpires", "revoked"]), v.object({ expiresat: Seconds })]),
    /** Whether it has reached its expiry. Only the server's clock can tell. */
    expired: v.boolean(),
  }),
  v.transform(({ session_id, issued_at, state, expired }) => ({
    id: session_id,
    signedInAt: issued_at,
    /** Null if it has no expiry. */
    expiresAt: typeof state === "object" ? state.expiresat : null,
    hasEnded: expired || state === "revoked",
  })),
);
/** A session of the account with Kanidm itself. */
export type Login = v.InferOutput<typeof Login>;

const applicationsOf = (person: string) =>
  `/v1/person/${encodeURIComponent(person)}/_oauth2_sessions` as const;
const loginsOf = (account: string) =>
  `/v1/account/${encodeURIComponent(account)}/_user_auth_token` as const;

/** The applications that have access to an account now, the latest first. */
export async function listApplications(
  person: string,
  signal: AbortSignal,
): Promise<Application[]> {
  const list = await request("GET", applicationsOf(person), v.array(Application), { signal });
  const approvedAt = ({ signedInAt, renewedAt }: Application) => signedInAt ?? renewedAt;
  return list.toSorted((a, b) => approvedAt(b) - approvedAt(a));
}

/** The logins that still work. `current` is always one of them, and is the first. */
export async function listLogins(
  account: string,
  current: string,
  signal: AbortSignal,
): Promise<Login[]> {
  const list = await request("GET", loginsOf(account), v.array(Login), { signal });
  // The server also keeps some that ended.
  return list
    .filter(({ id, hasEnded }) => id === current || !hasEnded)
    .toSorted(
      (a, b) => Number(b.id === current) - Number(a.id === current) || b.signedInAt - a.signedInAt,
    );
}

/** End the access of an application. */
export async function endApplication(person: string, id: string): Promise<void> {
  await request("DELETE", `${applicationsOf(person)}/${encodeURIComponent(id)}`, v.null());
}

/** End a login, and the access of every application that the user approved with it. */
export async function endLogin(account: string, id: string): Promise<void> {
  await request("DELETE", `${loginsOf(account)}/${encodeURIComponent(id)}`, v.null());
}
