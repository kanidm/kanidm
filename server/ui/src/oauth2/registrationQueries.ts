import {
  hashKey,
  infiniteQueryOptions,
  queryOptions,
  type Query,
  type QueryClient,
  type QueryFunctionContext,
} from "@tanstack/react-query";
import {
  getRegistrationGrants,
  getRegistrationStatus,
  type GrantFilters,
  type RegistrationCursor,
} from "@/api/dynamicRegistration";
import { ApiError } from "@/api/request";
import type { AuthenticatedSession } from "@/api/session";
import { refresh } from "@/entry/queries";
import {
  GRANT_PAGE_SIZE,
  RegistrationReviewChanged,
  reviewRegistrationGrants,
} from "./registrationReview";

const viewer = ({ uuid, expires_at, privilege }: AuthenticatedSession) =>
  [uuid, expires_at, privilege] as const;

const resourceKey = (resource: string) => ["dynamicRegistration", resource] as const;

/**
 * What an answer is for. A component that keeps an earlier answer while it loads another must only
 * ever show one account.
 */
const registrationQueryKey = (session: AuthenticatedSession, resource: string) =>
  [...resourceKey(resource), ...viewer(session)] as const;

/** Whether the server says that the user must not see this, or that it is not there. */
export const isHidden = (error: Error | null): error is ApiError =>
  error instanceof ApiError && (error.status === 403 || error.status === 404);

/**
 * If the server refuses one of these answers, the user must not see the others from earlier either.
 * Those that are shown are loaded again.
 */
async function read<Data>(
  { client, queryKey }: Pick<QueryFunctionContext, "client" | "queryKey">,
  resource: string,
  request: () => Promise<Data>,
): Promise<Data> {
  try {
    return await request();
  } catch (error) {
    if (error instanceof Error && isHidden(error)) {
      const isEarlier = (query: Query) =>
        query.queryHash !== hashKey(queryKey) && query.state.status === "success";
      const isStatus = (query: Query) => query.queryKey.at(-1) === "status";
      const all = { queryKey: resourceKey(resource) };
      // Otherwise this would be there again if the next request fails for another reason.
      client
        .getQueryCache()
        .find({ queryKey })
        ?.setState({ data: undefined, dataUpdatedAt: 0, status: "pending" });
      client.removeQueries({ ...all, type: "inactive", predicate: isEarlier });
      // The page has the settings around the list of apps. Without them, the list would be loaded
      // from the start once they are back, which would not end while the server refuses it.
      void client.invalidateQueries({
        ...all,
        predicate: (query) => isStatus(query) && isEarlier(query),
      });
      void client.resetQueries({
        ...all,
        type: "active",
        predicate: (query) => !isStatus(query) && isEarlier(query),
      });
    }
    throw error;
  }
}

/** Show an answer until the next one is here, unless the server refused to give it again since. */
const keepAllowed = <Data>(
  previous: Data | undefined,
  query: Pick<Query, "state"> | undefined,
): Data | undefined => (isHidden(query?.state.error ?? null) ? undefined : previous);

export const registrationStatusQuery = (session: AuthenticatedSession, resource: string) =>
  queryOptions({
    queryKey: [...registrationQueryKey(session, resource), "status"],
    queryFn: (context) =>
      read(context, resource, () => getRegistrationStatus(resource, context.signal)),
    placeholderData: keepAllowed,
  });

export type AppFilters = Omit<GrantFilters, "after" | "limit">;

/** Who approved which apps. The server lists these by app, and not by time. */
export const grantsQuery = (
  session: AuthenticatedSession,
  resource: string,
  filters: AppFilters,
) => {
  const what = JSON.stringify(filters);
  return infiniteQueryOptions({
    queryKey: [...registrationQueryKey(session, resource), "grants", what],
    queryFn: ({ pageParam, signal, ...context }) =>
      read(context, resource, () =>
        getRegistrationGrants(
          resource,
          { ...filters, after: pageParam, limit: GRANT_PAGE_SIZE },
          signal,
        ),
      ),
    // A later answer for another filter can show that the user has lost access to some of this.
    gcTime: 0,
    initialPageParam: null as RegistrationCursor | null,
    getNextPageParam: ({ next }) => next,
    // Not an answer about something else.
    placeholderData: (previous, query) =>
      query?.queryKey.at(-1) === what ? keepAllowed(previous, query) : undefined,
  });
};

const readApp = (
  context: Pick<QueryFunctionContext, "client" | "queryKey" | "signal">,
  resource: string,
  app: string,
) =>
  read(context, resource, () =>
    reviewRegistrationGrants(getRegistrationGrants, resource, app, context.signal),
  );

/**
 * The same for the user to confirm. It must not change by itself while they read it, and is only for
 * this session and for this one `attempt`.
 */
export const reviewQuery = (
  session: AuthenticatedSession,
  resource: string,
  app: string,
  attempt: string,
) =>
  queryOptions({
    // The key is not one of those that are loaded again.
    queryKey: ["dynamicRegistrationReview", resource, ...viewer(session), app, attempt],
    queryFn: async (context) => {
      const review = await readApp(context, resource, app);
      // The page must not know less, or show somebody that this doesn't. A request from before
      // this one could still do that.
      const { queryKey } = appQuery(session, resource, app);
      await context.client.cancelQueries({ queryKey });
      context.client.setQueryData(queryKey, review);
      return review;
    },
    staleTime: "static",
    gcTime: 0,
    retry: false,
  });

/** Everybody who approved one app, for a page about it. */
export const appQuery = (session: AuthenticatedSession, resource: string, app: string) =>
  queryOptions({
    queryKey: [...registrationQueryKey(session, resource), "app", app],
    queryFn: (context) => readApp(context, resource, app),
    placeholderData: keepAllowed,
    gcTime: 0,
    retry: (failures, error) => error instanceof RegistrationReviewChanged && failures < 2,
  });

/** Load all of this that is shown again. */
export const refreshRegistration = (client: QueryClient, resource: string): Promise<void> =>
  refresh(client, resourceKey(resource));

/** Show none of this until it is loaded again, because nobody knows whether it is still true. */
export const forgetRegistration = (client: QueryClient, resource: string): Promise<void> =>
  client.resetQueries({ queryKey: resourceKey(resource) });
