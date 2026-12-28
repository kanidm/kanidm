import {
  keepPreviousData,
  queryOptions,
  useQueries,
  type QueryClient,
} from "@tanstack/react-query";
import { useState } from "react";
import { getDetails, getStatus, listDestinations } from "@/api/scimOutbound";
import type { Entry } from "@/api/entry";
import type { AuthenticatedSession } from "@/api/session";
import { ENTRIES_KEY, listQuery, refresh, viewer } from "@/entry/queries";
import { inBatches, nextBatches } from "./batches";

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

/** Null if the user can't see the rules, so that there are only numbers. */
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

/** The entries that the user can see, with one request for each batch of UUIDs. */
const useBatches = (batches: string[][]): Map<string, Entry> =>
  useQueries({
    queries: batches.map((batch) =>
      listQuery("any", { filter: batch.map((uuid) => `uuid eq "${uuid}"`).join(" or ") }),
    ),
    combine: (results) =>
      new Map(
        results
          .flatMap(({ data }) => data?.entries ?? [])
          .map((entry) => [entry.uuid, entry] as const),
      ),
  });

/** The entries with these UUIDs that the user can see. */
export const useEntries = (uuids: string[]): Map<string, Entry> =>
  useBatches(inBatches([...new Set(uuids)].toSorted(), AT_ONCE));

/**
 * The same for a list that grows, or that people leave. Those that are shown stay in their batch, so
 * they keep their name while the others load, and only new ones need another request. What a batch
 * finds when it is loaded again replaces what it found before.
 */
export function useChangingEntries(uuids: string[]): Map<string, Entry> {
  const [batches, setBatches] = useState<string[][]>([]);
  const next = nextBatches(batches, uuids, AT_ONCE);
  if (next !== batches) {
    setBatches(next);
  }
  return useBatches(next);
}
