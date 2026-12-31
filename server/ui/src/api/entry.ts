import * as v from "valibot";
import { ClientAttributes, clientOf, type OAuth2Client } from "./oauth2Clients";
import { ApiError, NOT_UNIQUE, request } from "./request";
import { ServiceAccountAttributes, type ApiToken } from "./serviceAccounts";

/** Everything that depends on how SCIM represents a person, group, OAuth2 client or service account. */

/** The attributes that the caller can use in a way: all of them, or these. */
const Access = v.union([
  v.pipe(
    v.literal("Grant"),
    v.transform(() => "all" as const),
  ),
  v.pipe(
    v.literal("Deny"),
    v.transform((): string[] => []),
  ),
  v.pipe(
    v.strictObject({ Allow: v.array(v.string()) }),
    v.transform(({ Allow }) => Allow),
  ),
]);

const allows = (access: v.InferOutput<typeof Access>, attribute: string) =>
  access === "all" || access.includes(attribute);

/** The name of the attribute of a custom field. */
export type CustomField = `ext_${string}`;

const isCustom = (attribute: string): attribute is CustomField => attribute.startsWith("ext_");

/** The attributes that have one value, which is shown and changed as text. */
const TEXTS = [
  "name",
  "spn",
  "displayname",
  "legalname",
  "description",
  "account_valid_from",
  "account_expire",
  "entry_managed_by",
  "oauth2_rs_origin_landing",
  "oauth2_id_token_algorithm",
] as const;
/** The same for values that are not text in SCIM. */
const SETTINGS = {
  oauth2_prefer_short_username: "boolean",
  oauth2_consent_prompt_enable: "boolean",
  oauth2_allow_insecure_client_disable_pkce: "boolean",
  oauth2_allow_localhost_redirect: "boolean",
  oauth2_rs_adfs_compat: "boolean",
  domain_allow_email_login: "boolean",
  // In seconds.
  oauth2_refresh_token_expiry: "number",
  oauth2_grant_lifetime: "number",
  oauth2_refresh_token_reuse: "number",
} as const;
export type TextAttribute = (typeof TEXTS)[number] | keyof typeof SETTINGS | CustomField;

export interface Mail {
  value: string;
  primary: boolean;
}

export const Reference = v.object({
  uuid: v.string(),
  /** The SPN. */
  value: v.string(),
});
/** Another entry, of which the caller can perhaps see nothing else. */
export type Reference = v.InferOutput<typeof Reference>;

/** A person, group, OAuth2 client or service account, and what the caller can do with it now. */
export interface Entry {
  uuid: string;
  classes: string[];
  /** The attributes that have a value which the caller can see. */
  texts: Partial<Record<TextAttribute, string>>;
  /** The primary address is first. */
  mail: Mail[];
  managedBy: Reference | null;
  /** The members of a group, including those that the server adds. */
  members: Reference[];
  /** The groups that this is a direct member of. */
  groups: Reference[];
  /** The custom fields that the caller can see, with or without a value, by the name. */
  customFields: CustomField[];
  /** All of it is empty for something else. */
  client: OAuth2Client;
  /** The API tokens of a service account. */
  tokens: ApiToken[];
  canSee: (attribute: string) => boolean;
  /** Whether the caller can see, set and remove an attribute. */
  canChange: (attribute: string) => boolean;
  /** Whether the caller can set an attribute, which they perhaps can't see. */
  canSet: (attribute: string) => boolean;
  /** The same for removing it. */
  canRemove: (attribute: string) => boolean;
  canDelete: boolean;
}

const References = v.optional(v.array(Reference), []);

export const Entry = v.pipe(
  v.looseObject({
    id: v.string(),
    class: v.optional(v.array(v.string()), []),
    mail: v.optional(v.array(v.object({ value: v.string(), primary: v.boolean() })), []),
    entry_managed_by: v.optional(Reference),
    member: References,
    dynmember: References,
    directmemberof: References,
    ...ClientAttributes.entries,
    ...ServiceAccountAttributes.entries,
    extAccessCheck: v.object({
      delete: v.boolean(),
      search: Access,
      modifyPresent: Access,
      modifyRemove: Access,
    }),
  }),
  v.rawTransform(({ dataset: { value }, addIssue, NEVER }): Entry => {
    const { entry_managed_by: managedBy = null, extAccessCheck, ...other } = value;
    const texts: Entry["texts"] = managedBy ? { entry_managed_by: shortName(managedBy.value) } : {};
    for (const [attribute, text] of Object.entries(other)) {
      if (isCustom(attribute) || isText(attribute) || isSetting(attribute)) {
        const expected = isSetting(attribute) ? SETTINGS[attribute] : "string";
        // The attribute has another type or more than one value.
        if (typeof text !== expected) {
          addIssue({ message: `The attribute ${attribute} is not a ${expected}` });
          return NEVER;
        }
        texts[attribute] = String(text);
      }
    }
    const { search, modifyPresent, modifyRemove } = extAccessCheck;
    const readable = search === "all" ? [] : search;
    const customFields = new Set([...Object.keys(texts), ...readable].filter(isCustom));
    return {
      uuid: value.id,
      classes: value.class,
      texts,
      mail: value.mail.toSorted((a, b) => Number(b.primary) - Number(a.primary)),
      managedBy,
      // Somebody can be both added to a dynamic group and match its filter.
      members: distinct([...value.member, ...value.dynmember]),
      groups: value.directmemberof,
      customFields: [...customFields].toSorted(),
      client: clientOf(value.id, value),
      tokens: value.api_token_session,
      canSee: (attribute) => allows(search, attribute),
      // Without seeing the value, the caller would replace it unknowingly.
      canChange: (attribute) =>
        [search, modifyPresent, modifyRemove].every((access) => allows(access, attribute)),
      canSet: (attribute) => allows(modifyPresent, attribute),
      canRemove: (attribute) => allows(modifyRemove, attribute),
      canDelete: extAccessCheck.delete,
    };
  }),
);

const distinct = (references: Reference[]): Reference[] => [
  ...new Map(references.map((reference) => [reference.uuid, reference])).values(),
];

const isText = (attribute: string): attribute is (typeof TEXTS)[number] =>
  (TEXTS as readonly string[]).includes(attribute);

const isSetting = (attribute: string): attribute is keyof typeof SETTINGS =>
  Object.hasOwn(SETTINGS, attribute);

/** An SPN without the domain. The server accepts either. */
export const shortName = (spn: string): string => spn.split("@")[0] ?? spn;

/** Attributes to set. Null removes one. */
export type Changes = Partial<Record<TextAttribute, string | null>> & { mail?: Mail[] | null };

export type EntryType = "person" | "group" | "oauth2_client" | "service_account";
export const PATHS = {
  person: "/scim/v1/Person",
  group: "/scim/v1/Group",
  oauth2_client: "/scim/v1/OAuth2Service",
  service_account: "/scim/v1/ServiceAccount",
} as const;

export function getEntry(type: EntryType, id: string, signal?: AbortSignal): Promise<Entry> {
  const path = `${PATHS[type]}/${encodeURIComponent(id)}?extAccessCheck=true` as const;
  return request("GET", path, Entry, signal ? { signal } : {});
}

/** The entry with the settings of the whole server. */
export const DOMAIN = "00000000-0000-0000-0000-ffffff000025";

export function getDomain(signal: AbortSignal): Promise<Entry> {
  return request("GET", `/scim/v1/Entry/${DOMAIN}?extAccessCheck=true`, Entry, { signal });
}

/** Change only these attributes, and return the entry that results. */
export function saveEntry(id: string, changes: Changes): Promise<Entry> {
  const values = Object.entries(changes).map(([attribute, value]) => [
    attribute,
    isSetting(attribute) && typeof value === "string" ? JSON.parse(value) : value,
  ]);
  const body = { id, extAccessCheck: true, ...Object.fromEntries(values) };
  return request("PUT", "/scim/v1/Entry", Entry, { body });
}

/** The attributes with values that somebody else has already. */
export function conflictsOf(error: unknown): string[] {
  const isConflict = error instanceof ApiError && error.code === NOT_UNIQUE;
  return isConflict ? v.parse(v.array(v.string()), error.details) : [];
}
