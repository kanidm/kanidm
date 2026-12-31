import { shortName, type Entry, type EntryType } from "@/api/entry";

/** What to call an entry, from what the user can see of it. */
export function titleOf({ texts, uuid }: Pick<Entry, "texts" | "uuid">): string {
  return texts.displayname ?? texts.name ?? (texts.spn ? shortName(texts.spn) : uuid);
}

export type Validity = { name: "active" | "expired" } | { name: "starts" | "ends"; date: string };

/** Whether an account can be used now, or null if the user can't see that. */
export function validityOf({ texts, canSee }: Entry, now: number): Validity | null {
  if (!canSee("account_valid_from") || !canSee("account_expire")) {
    return null;
  }
  const { account_valid_from: from, account_expire: until } = texts;
  if (until && Date.parse(until) <= now) {
    return { name: "expired" };
  }
  if (from && Date.parse(from) > now) {
    return { name: "starts", date: from };
  }
  return until ? { name: "ends", date: until } : { name: "active" };
}

const hasClass = (name: string) => (entry: Pick<Entry, "classes">) => entry.classes.includes(name);

/** The entry came with the server. */
export const isBuiltIn = hasClass("builtin");
/** The server decides who is in the group. */
export const isDynamic = hasClass("dyngroup");
/** The entry comes from another directory, which overwrites changes. */
export const isSynced = hasClass("sync_object");
export const isGroup = hasClass("group");
export const isPerson = hasClass("person");
export const isClient = hasClass("oauth2_resource_server");
export const isServiceAccount = hasClass("service_account");
/** The OAuth2 client is an application that can't keep a secret, such as one on a device. */
export const isPublicClient = hasClass("oauth2_resource_server_public");
/** The server also serves the client on its ADFS endpoints. It ignores this for other clients. */
export const hasAdfs = (entry: Pick<Entry, "classes" | "texts">): boolean =>
  isPublicClient(entry) && entry.texts.oauth2_rs_adfs_compat === "true";
/** Also if the user isn't allowed to see whether it does. */
export const canHaveAdfs = (entry: Pick<Entry, "classes" | "texts" | "canSee">): boolean =>
  hasAdfs(entry) || (isPublicClient(entry) && !entry.canSee("oauth2_rs_adfs_compat"));

/** Null for something that has no page, or whose type the user can't see. */
export function typeOf(entry: Pick<Entry, "classes">): EntryType | null {
  if (isPerson(entry)) {
    return "person";
  }
  if (isGroup(entry)) {
    return "group";
  }
  if (isClient(entry)) {
    return "oauth2_client";
  }
  return isServiceAccount(entry) ? "service_account" : null;
}

const CREDENTIALS = ["attested_passkeys", "passkeys", "primary_credential"];
/** Only people with a UNIX account have these. */
const UNIX_CREDENTIALS = ["ssh_publickey", "unix_password"];
const hasUnixAccount = hasClass("posixaccount");

/** Whether the server lets the user create a link to set the credentials of a person. */
export const canResetCredentials = (person: Entry): boolean =>
  CREDENTIALS.some(person.canChange) ||
  (hasUnixAccount(person) && UNIX_CREDENTIALS.some(person.canChange));
