import {
  keepPreviousData,
  queryOptions,
  useQueries,
  type QueryClient,
} from "@tanstack/react-query";
import { getDetails, getStatus, listDestinations } from "@/api/scimOutbound";
import type { Entry } from "@/api/entry";
import type { AuthenticatedSession } from "@/api/session";
import { ENTRIES_KEY, listQuery, refresh, viewer } from "@/entry/queries";

const PROVISIONING_KEY = [...ENTRIES_KEY, "provisioning"];
/** The server that sends the changes reports about this often while it has work. */
const INTERVAL_MS = 60_000;

export const destinationsQuery = (session: AuthenticatedSession) =>
  queryOptions({
    queryKey: [...PROVISIONING_KEY, "list", viewer(session)],
    queryFn: ({ signal }) => listDestinations(signal),
    placeholderData: keepPreviousData,
    refetchInterval: INTERVAL_MS,
  });

export const statusQuery = (destination: string, session: AuthenticatedSession) =>
  queryOptions({
    queryKey: [...PROVISIONING_KEY, "status", destination, viewer(session)],
    queryFn: ({ signal }) => getStatus(destination, signal),
    placeholderData: keepPreviousData,
    refetchInterval: INTERVAL_MS,
  });

/** Null if the user can't see everybody, so that there are only numbers. */
export const detailsQuery = (destination: string, session: AuthenticatedSession) =>
  queryOptions({
    queryKey: [...PROVISIONING_KEY, "details", destination, viewer(session)],
    queryFn: ({ signal }) => getDetails(destination, signal),
    placeholderData: keepPreviousData,
    refetchInterval: INTERVAL_MS,
  });

export const refreshProvisioning = (client: QueryClient): Promise<void> =>
  refresh(client, PROVISIONING_KEY);

/** The server limits how many conditions a filter can have, and how deep they are. */
const AT_ONCE = 8;

/** The entries with these UUIDs that the user can see. */
export function useEntries(uuids: string[]): Map<string, Entry> {
  const all = [...new Set(uuids)].toSorted();
  const parts = Array.from({ length: Math.ceil(all.length / AT_ONCE) }, (_, index) =>
    all.slice(index * AT_ONCE, (index + 1) * AT_ONCE),
  );
  return useQueries({
    queries: parts.map((part) =>
      listQuery("any", { filter: part.map((uuid) => `uuid eq "${uuid}"`).join(" or ") }),
    ),
    combine: (results) =>
      new Map(
        results
          .flatMap(({ data }) => data?.entries ?? [])
          .map((entry) => [entry.uuid, entry] as const),
      ),
  });
}
