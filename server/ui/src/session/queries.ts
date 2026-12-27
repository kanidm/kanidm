import {
  MutationCache,
  QueryCache,
  QueryClient,
  focusManager,
  mutationOptions,
  queryOptions,
  type Query,
} from "@tanstack/react-query";
import { ApiError, ServerUnreachableError, isRefused } from "@/api/request";
import { getSession, logout, type Session } from "@/api/session";
import { getSite } from "@/api/site";

/** How often to check that the session was not revoked, or ended in another tab. */
const CHECK_INTERVAL_MS = 60_000;

const SESSION_KEY = ["session"];
const SITE_KEY = ["site"];

export const siteQuery = queryOptions({
  queryKey: SITE_KEY,
  queryFn: ({ signal }) => getSite(signal),
  staleTime: Infinity,
});

/**
 * The current session. This is the only source of the signed-in account, and the server decides
 * its state. Every change of account passes through here or `signOutMutation`.
 */
export const sessionQuery = queryOptions({
  queryKey: SESSION_KEY,
  queryFn: async ({ client, signal }) => {
    const session = await getSession(signal);
    if (currentAccount(client) !== accountOf(session)) {
      clearAccountData(client);
    }
    return session;
  },
  staleTime: 0,
  gcTime: Infinity,
  refetchInterval: ({ state }) => (state.data ? nextCheck(state.data, Date.now()) : false),
  refetchIntervalInBackground: true,
  // `checkSessionOnReturn` does this instead.
  refetchOnWindowFocus: false,
});

/**
 * Check the session whenever the user returns to the page, as it could have changed in another
 * tab. This replaces a check that is in progress, which could have the answer from before that.
 */
export function checkSessionOnReturn(client: QueryClient): () => void {
  return focusManager.subscribe((isFocused) => {
    if (isFocused) {
      void client.refetchQueries({ queryKey: SESSION_KEY });
    }
  });
}

/** Get the session after a login. A check that is in progress could have the answer from before it. */
export async function refreshSession(client: QueryClient): Promise<Session> {
  await client.cancelQueries({ queryKey: SESSION_KEY });
  return client.fetchQuery(sessionQuery);
}

export function signOutMutation(client: QueryClient) {
  return mutationOptions({
    mutationFn: logout,
    onMutate: () => currentAccount(client),
    onSuccess: async (_data, _variables, account) => {
      // A check that began before signing out would restore the old session.
      await client.cancelQueries({ queryKey: SESSION_KEY });
      // Another account can have signed in since, in another tab.
      if (currentAccount(client) === account) {
        clearAccountData(client);
        client.setQueryData<Session>(SESSION_KEY, { state: "anonymous" });
      }
      // A TLS client certificate still authenticates the user.
      void client.invalidateQueries({ queryKey: SESSION_KEY });
    },
    // The server can clear the cookies and still fail to end the session.
    onError: () => client.invalidateQueries({ queryKey: SESSION_KEY }),
  });
}

/** The UUID of the account, or null without a session. */
export function accountOf(session: Session): string | null {
  return session.state === "authenticated" ? session.uuid : null;
}

function currentAccount(client: QueryClient): string | null {
  const session = client.getQueryData<Session>(SESSION_KEY);
  return session ? accountOf(session) : null;
}

/** Whether this depends on what the account can see. */
const isOfAccount = ({ queryKey }: Pick<Query, "queryKey">): boolean =>
  queryKey[0] !== SESSION_KEY[0] && queryKey[0] !== SITE_KEY[0];

/** Remove everything that was read or submitted by the previous account. */
function clearAccountData(client: QueryClient): void {
  client.removeQueries({ predicate: isOfAccount });
  client.getMutationCache().clear();
}

/** The time until the state of the session could next change, up to the usual interval. */
export function nextCheck(session: Session, now: number): number {
  if (session.state !== "authenticated") {
    return CHECK_INTERVAL_MS;
  }
  const { expires_at, privilege } = session;
  const changes = [expires_at, privilege.state === "active" ? privilege.expires_at : null]
    // The server's clock decides. If ours is ahead, wait for the usual interval.
    .filter((time) => time !== null && time > now)
    // Check just after the change and not just before it.
    .map((time) => Number(time) - now + 1000);
  return Math.min(CHECK_INTERVAL_MS, ...changes);
}

export function createQueryClient(): QueryClient {
  // Any request can be the first to find that the session has ended.
  const onError = (error: Error) => {
    if (error instanceof ApiError && error.status === 401) {
      void client.invalidateQueries({ queryKey: SESSION_KEY });
    }
  };

  const client: QueryClient = new QueryClient({
    queryCache: new QueryCache({
      onError: (error, query) => {
        if (query.queryKey[0] !== SESSION_KEY[0]) {
          onError(error);
        }
        // This is the only place that takes away what the user can't see any more. Pages and open
        // dialogs show what is left, and don't need to know why.
        if (isRefused(error) && isOfAccount(query)) {
          query.setState({ data: undefined });
        }
      },
    }),
    mutationCache: new MutationCache({ onError }),
    defaultOptions: {
      queries: {
        // Try even if the browser reports that it is offline, so that a failure is shown.
        networkMode: "always",
        retry: (failures, error) => error instanceof ServerUnreachableError && failures < 1,
        retryDelay: 1000,
      },
      // The server may have made the change, so never repeat it automatically.
      mutations: { networkMode: "always", retry: false },
    },
  });
  return client;
}
