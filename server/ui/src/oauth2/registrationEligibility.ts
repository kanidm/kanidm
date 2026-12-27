import { getEntry } from "@/api/entry";
import { ApiError } from "@/api/request";
import { parseUuid } from "@/api/uuid";

export class EligibilityError extends Error {
  readonly reason: "missing" | "ambiguous" | "unavailable" | "used";
  readonly principal: string;

  constructor(reason: EligibilityError["reason"], principal: string) {
    super("Could not resolve an eligible person or group");
    this.reason = reason;
    this.principal = principal;
  }
}

/**
 * Whether this can be the name, SPN or UUID of an entry. The server also takes a DN, but only looks
 * at its first part, so "sales, engineering" would mean "sales".
 */
export const isEntryName = (text: string): boolean => /^[^\s,=]+$/.test(text);

/** The UUID of the person or group with exactly this name, SPN or UUID, if the user can see it. */
export async function resolveEligible(name: string, signal: AbortSignal): Promise<string> {
  if (!isEntryName(name)) {
    throw new EligibilityError("missing", name);
  }
  const id = parseUuid(name)?.toLowerCase();
  // The server knows what a name means. Its filters can't compare an SPN.
  const find = async (type: "person" | "group"): Promise<string | null> => {
    try {
      const uuid = parseUuid((await getEntry(type, id ?? name, signal)).uuid)?.toLowerCase();
      if (uuid && (!id || uuid === id)) {
        return uuid;
      }
    } catch (error) {
      if (error instanceof ApiError && (error.status === 401 || error.status === 403)) {
        // The session and its editing privileges are refreshed by the shared error handling.
        throw error;
      }
      if (error instanceof ApiError && error.status === 404) {
        return null;
      }
    }
    throw new EligibilityError("unavailable", name);
  };
  const [person, group] = await Promise.all([find("person"), find("group")]);
  if (person && group) {
    throw new EligibilityError("ambiguous", name);
  }
  const uuid = person ?? group;
  if (!uuid) {
    throw new EligibilityError("missing", name);
  }
  return uuid;
}
