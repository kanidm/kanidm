import { queryOptions } from "@tanstack/react-query";
import type { AuthenticatedSession } from "@/api/session";
import { listApplications, listLogins } from "@/api/sessions";
import { ENTRIES_KEY } from "@/entry/queries";

/** Other devices sign in and out while the page is open. */
const INTERVAL_MS = 60_000;

const SESSIONS_KEY = [...ENTRIES_KEY, "sessions"];

export const applicationsQuery = (person: string) =>
  queryOptions({
    queryKey: [...SESSIONS_KEY, "applications", person],
    queryFn: ({ signal }) => listApplications(person, signal),
    refetchInterval: INTERVAL_MS,
  });

/** Everything that is signed in to the user's own account. */
export const ownSessionsQuery = ({ uuid, session_id }: AuthenticatedSession) =>
  queryOptions({
    queryKey: [...SESSIONS_KEY, "own", uuid, session_id],
    queryFn: async ({ signal }) => {
      const [applications, logins] = await Promise.all([
        listApplications(uuid, signal),
        listLogins(uuid, session_id, signal),
      ]);
      return { applications, logins };
    },
    refetchInterval: INTERVAL_MS,
  });
