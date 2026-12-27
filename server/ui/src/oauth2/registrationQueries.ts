import {
  infiniteQueryOptions,
  keepPreviousData,
  queryOptions,
  type QueryClient,
} from "@tanstack/react-query";
import {
  getRegistrationGrants,
  getRegistrationStatus,
  type GrantFilters,
  type RegistrationCursor,
} from "@/api/dynamicRegistration";
import type { AuthenticatedSession } from "@/api/session";
import { refresh, viewer } from "@/entry/queries";
import {
  GRANT_PAGE_SIZE,
  RegistrationReviewChanged,
  reviewRegistrationGrants,
} from "./registrationReview";

const resourceKey = (resource: string) => ["dynamicRegistration", resource] as const;

export const registrationStatusQuery = (session: AuthenticatedSession, resource: string) =>
  queryOptions({
    queryKey: [...resourceKey(resource), "status", viewer(session)],
    queryFn: ({ signal }) => getRegistrationStatus(resource, signal),
    placeholderData: keepPreviousData,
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
    queryKey: [...resourceKey(resource), "grants", viewer(session), what],
    queryFn: ({ pageParam, signal }) =>
      getRegistrationGrants(
        resource,
        { ...filters, after: pageParam, limit: GRANT_PAGE_SIZE },
        signal,
      ),
    // A later answer for another filter can show that the user has lost access to some of this.
    gcTime: 0,
    initialPageParam: null as RegistrationCursor | null,
    getNextPageParam: ({ next }) => next,
    // Not an answer about something else.
    placeholderData: (previous, query) => (query?.queryKey.at(-1) === what ? previous : undefined),
  });
};

/** Everybody who approved one app, for its page and for the dialog that disconnects it. */
export const appQuery = (session: AuthenticatedSession, resource: string, app: string) =>
  queryOptions({
    queryKey: [...resourceKey(resource), "app", app, viewer(session)],
    queryFn: ({ signal }) => reviewRegistrationGrants(getRegistrationGrants, resource, app, signal),
    placeholderData: keepPreviousData,
    gcTime: 0,
    retry: (failures, error) => error instanceof RegistrationReviewChanged && failures < 2,
  });

/** Load all of this that is shown again. */
export const refreshRegistration = (client: QueryClient, resource: string): Promise<void> =>
  refresh(client, resourceKey(resource));

/** Show none of this until it is loaded again, because nobody knows whether it is still true. */
export const forgetRegistration = (client: QueryClient, resource: string): Promise<void> =>
  client.resetQueries({ queryKey: resourceKey(resource) });
