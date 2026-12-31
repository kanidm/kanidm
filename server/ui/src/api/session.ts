import * as v from "valibot";
import { ApiError, request } from "./request";

/** An RFC 3339 time, as milliseconds since the epoch. */
export const Timestamp = v.pipe(
  v.string(),
  v.isoTimestamp(),
  v.transform((value) => Date.parse(value)),
  v.number(),
);

const Privilege = v.variant("state", [
  v.object({ state: v.literal("active"), expires_at: Timestamp }),
  v.object({ state: v.literal("reauth_required") }),
  v.object({ state: v.literal("read_only") }),
]);

const Session = v.variant("state", [
  v.object({
    state: v.literal("authenticated"),
    /** Identifies this one among the logins of the account. */
    session_id: v.string(),
    /** Those of built-in accounts have no valid version, so a check for UUIDs can reject them. */
    uuid: v.string(),
    spn: v.string(),
    display_name: v.string(),
    /** Values of `UiHint`. A newer server can send some that this client doesn't know. */
    ui_hints: v.array(v.string()),
    /** Null if the session has no expiry. */
    expires_at: v.nullable(Timestamp),
    privilege: Privilege,
  }),
  v.object({ state: v.literal("anonymous") }),
  v.object({ state: v.literal("expired") }),
]);

export type Session = v.InferOutput<typeof Session>;
export type AuthenticatedSession = Extract<Session, { state: "authenticated" }>;

export async function getSession(signal: AbortSignal): Promise<Session> {
  try {
    return await request("GET", "/v1/session", Session, { signal });
  } catch (error) {
    // The browser has a valid credential that is not a session, such as an API token.
    if (error instanceof ApiError && error.status === 401) {
      return { state: "anonymous" };
    }
    throw error;
  }
}

/** End the session. This succeeds if there is none. */
export async function logout(): Promise<void> {
  await request("POST", "/v1/logout", v.null());
}
