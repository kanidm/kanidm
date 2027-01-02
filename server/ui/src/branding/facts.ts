import type { Administration } from "@/api/administration";
import { BRANDING_ATTRIBUTE } from "@/api/branding";
import type { Entry } from "@/api/entry";
import { isRefused } from "@/api/request";
import type { Session } from "@/api/session";
import { isOffered } from "@/entry/queries";
import type { Read } from "./query";

/**
 * What the answers of the server say about the branding. `accessOf` decides what follows from that.
 *
 * Only the last answer counts, if it came without an error, is for the session as it is now, and the
 * client is not asking again. Everything else is unknown, whatever an earlier answer said.
 */

/** What the query client has of an answer. */
export interface Answer<Data> {
  status: "pending" | "error" | "success";
  fetchStatus: "fetching" | "paused" | "idle";
  /** Whether this is for the session as it was before editing was last unlocked or locked. */
  isPlaceholderData: boolean;
  data: Data | undefined;
  error: Error | null;
}

export interface Answers {
  session: Answer<Session>;
  administration: Answer<Administration>;
  domain: Answer<Pick<Entry, "canSee" | "canChange" | "canRemove">>;
  branding: Answer<Read>;
}

/** Nobody knows, either because there is no answer yet or because the user has to ask again. */
type Unknown = "loading" | "failed";
export type Fact = "yes" | "no" | Unknown;
type Lock = "unlocked" | "locked" | "readOnly";

export interface Facts {
  session: Lock | Unknown;
  /** Whether the user can see the branding, from what they can administer. */
  administration: Fact;
  /** The same from the settings that it is a part of, and from the branding itself. */
  domain: Fact;
  branding: Fact;
  publish: Fact;
  reset: Fact;
  /**
   * What there was before the client asked again. The page shows this so that controls don't come and
   * go with every check. It is no reason to permit or refuse anything.
   */
  last: {
    lock: Lock;
    publish: boolean | null;
    reset: boolean | null;
    hasBranding: boolean;
  };
}

/** `says` returns undefined if the answer doesn't have that, which only another answer can change. */
function known<Data, Said>(
  { status, fetchStatus, isPlaceholderData, data, error }: Answer<Data>,
  says: (data: Data) => Said | undefined,
): Said | Unknown {
  if (status === "error" || error !== null) {
    return "failed";
  }
  // The client pauses what it has to try again while the page is in the background.
  const isCurrent = status === "success" && fetchStatus === "idle" && !isPlaceholderData;
  return isCurrent && data !== undefined ? (says(data) ?? "failed") : "loading";
}

/** Whether the server has just refused this. Only that is an answer among the errors. */
const isDenied = ({ status, fetchStatus, isPlaceholderData, error }: Answer<unknown>): boolean =>
  status === "error" && fetchStatus === "idle" && !isPlaceholderData && isRefused(error);

const factOf = (said: boolean | undefined): "yes" | "no" | undefined =>
  said === undefined ? undefined : said ? "yes" : "no";

function lockOf(session: Session | undefined): Lock {
  if (session?.state !== "authenticated" || session.privilege.state === "reauth_required") {
    return "locked";
  }
  return session.privilege.state === "active" ? "unlocked" : "readOnly";
}

/** Undefined if the server has not said anything about the settings of the whole server. */
export const canSeeSettings = ({ domain }: Administration): boolean | undefined =>
  domain && isOffered(domain);

export function factsOf({ session, administration, domain, branding }: Answers): Facts {
  const rights = domain.isPlaceholderData ? undefined : domain.data;
  const isHidden =
    (administration.data && canSeeSettings(administration.data)) === false ||
    domain.data?.canSee(BRANDING_ATTRIBUTE) === false;
  return {
    session: known(session, lockOf),
    administration: known(administration, (data) => factOf(canSeeSettings(data))),
    domain: isDenied(domain)
      ? "no"
      : known(domain, ({ canSee }) => factOf(canSee(BRANDING_ATTRIBUTE))),
    branding: isDenied(branding) ? "no" : known(branding, () => "yes" as const),
    publish: known(domain, ({ canChange }) => factOf(canChange(BRANDING_ATTRIBUTE))),
    reset: known(domain, ({ canRemove }) => factOf(canRemove(BRANDING_ATTRIBUTE))),
    last: {
      lock: lockOf(session.data),
      publish: rights?.canChange(BRANDING_ATTRIBUTE) ?? null,
      reset: rights?.canRemove(BRANDING_ATTRIBUTE) ?? null,
      // The page forgets it in a moment.
      hasBranding: branding.data !== undefined && !isHidden,
    },
  };
}
