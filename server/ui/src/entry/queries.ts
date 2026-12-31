import {
  keepPreviousData,
  queryOptions,
  type QueryClient,
  type QueryKey,
} from "@tanstack/react-query";
import {
  getAdministration,
  listEntries,
  type Administration,
  type ListOptions,
} from "@/api/administration";
import { listCustomFields } from "@/api/customFields";
import { getDomain, getEntry, type EntryType } from "@/api/entry";
import type { AuthenticatedSession } from "@/api/session";

/**
 * The key of everything about people, groups, OAuth2 clients, service accounts, custom fields,
 * provisioning and settings, which one change can affect in several places.
 */
export const ENTRIES_KEY = ["entries"];

/** What an answer is for: this account, since editing was last unlocked or locked. */
export const viewer = ({ uuid, privilege }: AuthenticatedSession) => ({ uuid, privilege });

/**
 * An entry, for a component that only ever shows this one. What the user can see and change
 * depends on their session.
 */
export const entryQuery = (type: EntryType, uuid: string, session: AuthenticatedSession) =>
  queryOptions({
    queryKey: [...ENTRIES_KEY, type, uuid, viewer(session)],
    queryFn: ({ signal }) => getEntry(type, uuid, signal),
    placeholderData: keepPreviousData,
  });

/** The settings of the whole server, and what the user can do with them. */
export const domainQuery = (session: AuthenticatedSession) =>
  queryOptions({
    queryKey: [...ENTRIES_KEY, "domain", viewer(session)],
    queryFn: ({ signal }) => getDomain(signal),
    placeholderData: keepPreviousData,
  });

/** Entries by name. `session` is only necessary to know what the user can change. */
export const listQuery = (
  type: EntryType | "any",
  options: ListOptions,
  session?: AuthenticatedSession,
) =>
  queryOptions({
    queryKey: [...ENTRIES_KEY, "list", type, options, session && viewer(session)],
    queryFn: ({ signal }) => listEntries(type, options, signal),
    placeholderData: keepPreviousData,
  });

const CUSTOM_FIELDS_KEY = [...ENTRIES_KEY, "customFields"];

/** All custom fields that the user can see, and what they can do with them. */
export const customFieldsQuery = (session: AuthenticatedSession) =>
  queryOptions({
    queryKey: [...CUSTOM_FIELDS_KEY, viewer(session)],
    queryFn: ({ signal }) => listCustomFields(signal),
    placeholderData: keepPreviousData,
  });

/** Load what is shown of this again, after a change whose answer does not have it. */
export async function refresh(client: QueryClient, queryKey: QueryKey): Promise<void> {
  try {
    await client.invalidateQueries({ queryKey }, { throwOnError: true });
  } catch {
    // The earlier answer would look as if the change was not made.
    void client.resetQueries({ queryKey });
  }
}

export const refreshCustomFields = (client: QueryClient): Promise<void> =>
  refresh(client, CUSTOM_FIELDS_KEY);

/** Whether the user can do something with this type of entry. The first one can be theirs to create. */
export const isOffered = (access: Administration["person"] | undefined): boolean =>
  access !== undefined && (access.view || access.create);

const ADMINISTRATION_INTERVAL_MS = 60_000;

/** What the user can administer. Others can change this, also while the user stays on one page. */
export const administrationQuery = queryOptions({
  queryKey: [...ENTRIES_KEY, "administration"],
  queryFn: ({ signal }) => getAdministration(signal),
  staleTime: ADMINISTRATION_INTERVAL_MS,
  refetchInterval: ADMINISTRATION_INTERVAL_MS,
});
