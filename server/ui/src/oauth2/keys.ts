import type { Key } from "@/api/oauth2Clients";

export type KeyState = "used" | "later" | "replaced" | "revoked";

/** The clocks of the server and the browser can differ by this much. */
const TOLERANCE_MS = 60_000;

/** What the server signs tokens with, unless a setting says otherwise. */
export const DEFAULT_ALGORITHM = "ES256";
/** What it always signs with on the ADFS endpoints. */
export const ADFS_ALGORITHM = "RS256";

/**
 * What a key does now. The server signs and encrypts with the latest valid key of each algorithm, and
 * gives the ones before it the same status. It keeps the keys of algorithms that it used before.
 * Null if the user can't see whether it is in use.
 */
export function stateOf(
  key: Key,
  keys: Key[],
  algorithms: string[],
  now: number,
  /** Algorithms that can be in use, but that the user can't see the setting for. */
  unknown: string[] = [],
): KeyState | null {
  const start = ({ validFrom }: Key) => Date.parse(validFrom);
  const hasStarted = (other: Key) => start(other) <= now + TOLERANCE_MS;
  if (key.status === "revoked") {
    return "revoked";
  }
  const isOneOf = (names: string[]) =>
    names.some((algorithm) => key.usage === `jws_${algorithm.toLowerCase()}`);
  const isUsed = key.usage === "jwe_a256gcm" || isOneOf(algorithms);
  if (key.status === "retained" || !(isUsed || isOneOf(unknown))) {
    return "replaced";
  }
  if (!hasStarted(key)) {
    return isUsed ? "later" : null;
  }
  const isReplaced = keys.some(
    (other) =>
      other.status === "valid" &&
      other.usage === key.usage &&
      hasStarted(other) &&
      start(other) > start(key),
  );
  if (isReplaced) {
    return "replaced";
  }
  return isUsed ? "used" : null;
}
