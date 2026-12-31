import * as v from "valibot";
import { Entry, getEntry, PATHS, type Changes, type EntryType, type Reference } from "./entry";
import { ApiError, request } from "./request";

/** Listing, creating and deleting people, groups, OAuth2 clients and service accounts. See "Slice 5" of the web client design. */

const TypeAccess = v.object({
  /** Whether the user can see such an entry other than their own. */
  view: v.boolean(),
  /** Whether the user can create one once editing is unlocked. */
  create: v.boolean(),
});
const Administration = v.object({
  person: TypeAccess,
  group: TypeAccess,
  oauth2_client: TypeAccess,
  service_account: TypeAccess,
  custom_field: TypeAccess,
  /** Missing from a server that has no list of destinations. */
  scim_outbound: v.optional(TypeAccess),
  /** The settings of the whole server, which always exist. */
  domain: v.optional(TypeAccess),
  dynamic_registration_available: v.optional(v.boolean(), false),
});
export type Administration = v.InferOutput<typeof Administration>;

/** What to offer the user. The server decides about each request by itself. */
export function getAdministration(signal: AbortSignal): Promise<Administration> {
  return request("GET", "/v1/self/_administration", Administration, { signal });
}

const List = v.pipe(
  v.object({ totalResults: v.number(), resources: v.array(Entry) }),
  v.transform(({ totalResults, resources }) => ({ total: totalResults, entries: resources })),
);
export type List = v.InferOutput<typeof List>;

export interface ListOptions {
  filter?: string | undefined;
  /** Counted from 0. Without this, the list has every entry. */
  range?: { start: number; count: number };
}

const LIST_ATTRIBUTES = [
  "account_expire",
  "account_valid_from",
  "api_token_session",
  "class",
  "description",
  "displayname",
  "entry_managed_by",
  "mail",
  "name",
  "oauth2_rs_origin_landing",
  "spn",
].join(",");

/** The entries that the user can see, by name. These don't have every attribute. */
export function listEntries(
  type: EntryType | "any",
  { filter, range }: ListOptions,
  signal: AbortSignal,
): Promise<List> {
  const query = new URLSearchParams({
    attributes: LIST_ATTRIBUTES,
    extAccessCheck: "true",
    sortBy: "name",
    ...(filter && { filter }),
    ...(range && { startIndex: String(range.start + 1), count: String(range.count) }),
  });
  const path = type === "any" ? "/scim/v1/Entry" : PATHS[type];
  return request("GET", `${path}?${query}`, List, { signal });
}

/** A filter for a part of the value of any of these attributes, ignoring case. */
export const contains = (attributes: string[], text: string): string =>
  `(${attributes.map((attribute) => `${attribute} co ${JSON.stringify(text)}`).join(" or ")})`;

/** The entry with exactly this name, or null if the user can't see one of these types. */
export async function findEntry(
  types: ("person" | "group")[],
  name: string,
): Promise<Entry | null> {
  const found = await Promise.all(
    types.map(async (type) => {
      try {
        return await getEntry(type, name);
      } catch (error) {
        if (error instanceof ApiError && error.status === 404) {
          return null;
        }
        throw error;
      }
    }),
  );
  return found.find((entry) => entry !== null) ?? null;
}

/** An OAuth2 client is created as one of these, which can't change later. */
export type ClientKind = "_basic" | "_public";

/** Create an entry, and return its UUID. */
export async function createEntry(
  type: EntryType,
  attributes: Changes,
  kind?: ClientKind,
): Promise<string> {
  const Created = v.object({ id: v.string() });
  const path = kind ? (`${PATHS[type]}/${kind}` as const) : PATHS[type];
  return (await request("POST", path, Created, { body: attributes })).id;
}

/** Move an entry to the recycle bin. */
export function deleteEntry(uuid: string): Promise<null> {
  return request("DELETE", `/scim/v1/Entry/${encodeURIComponent(uuid)}`, v.null());
}

/** Both can be a name or UUID. */
export function addMember(group: string, member: string): Promise<null> {
  return request("POST", membersOf(group), v.null(), { body: [member] });
}

export function removeMember(group: string, member: Reference["uuid"]): Promise<null> {
  return request("DELETE", membersOf(group), v.null(), { body: [member] });
}

const membersOf = (group: string) => `/v1/group/${encodeURIComponent(group)}/_attr/member` as const;

const hasCode = (error: unknown, code: string) => error instanceof ApiError && error.code === code;

/** The server refuses to list this many entries. */
export const isTooMany = (error: unknown): boolean => hasCode(error, "resourcelimit");

/** The page begins after the end of the list. */
export const isPastEnd = (error: unknown): boolean => hasCode(error, "sc0029paginationoutofbounds");

/** A name in the request does not belong to anything. */
export const isUnknownName = (error: unknown): boolean =>
  hasCode(error, "plugin") &&
  error instanceof ApiError &&
  v.is(v.object({ referentialintegrity: v.string() }), error.details);
