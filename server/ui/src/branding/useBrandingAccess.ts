import { useQuery, useQueryClient, type UseQueryResult } from "@tanstack/react-query";
import { useLayoutEffect } from "react";
import type { Administration } from "@/api/administration";
import { BRANDING_ATTRIBUTE } from "@/api/branding";
import type { Entry } from "@/api/entry";
import { isRefused } from "@/api/request";
import { administrationQuery, domainQuery } from "@/entry/queries";
import { useSession } from "@/session/SessionGate";
import { sessionQuery } from "@/session/queries";
import { accessOf } from "./access";
import { canSeeSettings, factsOf, type Answer } from "./facts";
import { brandingQuery } from "./query";

/**
 * Whether the user can see the branding, as far as the server has last said. This only decides what to
 * load. Once the server has said that they can't see it, what had loaded is forgotten, so that only
 * another answer can show it again.
 */
export function useBrandingView(
  administration: Pick<UseQueryResult<Administration>, "data">,
  domain: Pick<UseQueryResult<Entry>, "data" | "error">,
): { administration: boolean | undefined; domain: boolean | undefined } {
  const client = useQueryClient();
  const canSee = {
    administration: administration.data && canSeeSettings(administration.data),
    domain: isRefused(domain.error) ? false : domain.data?.canSee(BRANDING_ATTRIBUTE),
  };
  const isDenied = canSee.administration === false || canSee.domain === false;
  useLayoutEffect(() => {
    if (isDenied) {
      // This also ends a request that is still on its way.
      client.removeQueries({ queryKey: brandingQuery.queryKey });
    }
  }, [client, isDenied]);
  return canSee;
}

/** A component only renders again for what it has read of this. */
const answerOf = <Data>({
  status,
  fetchStatus,
  isPlaceholderData,
  data,
  error,
}: UseQueryResult<Data>): Answer<Data> => ({
  status,
  fetchStatus,
  isPlaceholderData,
  data,
  error,
});

/** The branding, and everything that decides what the user can see of it and do with it. */
export function useBrandingAccess() {
  // The session is checked elsewhere. This only follows that.
  const check = useQuery({ ...sessionQuery, enabled: false });
  const administration = useQuery(administrationQuery);
  const { data } = administration;
  const domain = useQuery({
    ...domainQuery(useSession()),
    enabled: data !== undefined && canSeeSettings(data) !== false,
  });
  const canSee = useBrandingView(administration, domain);
  const branding = useQuery({
    ...brandingQuery,
    enabled: canSee.administration !== false && canSee.domain === true,
  });

  const facts = factsOf({
    session: answerOf(check),
    administration: answerOf(administration),
    domain: answerOf(domain),
    branding: answerOf(branding),
  });
  const access = accessOf(facts);
  return {
    ...access,
    branding,
    /** What the server has said, if the user can see it. */
    shown: access.view === "shown" ? (branding.data ?? null) : null,
    /** Whether it is known what the user can change in the session as it is now. */
    hasRights: facts.publish === "yes" || facts.publish === "no",
    /** Loads again what could not be loaded, or did not say what the page has to know. */
    onRetry: () => {
      for (const [fact, { refetch }] of [
        [facts.session, check],
        [facts.administration, administration],
        [facts.domain, domain],
        [facts.branding, branding],
      ] as const) {
        if (fact === "failed") {
          void refetch();
        }
      }
    },
    /** The first of these that could not be loaded. The page already shows that for the session. */
    error: administration.error ?? domain.error ?? branding.error,
    /** Why it is not known what the user can do, if there was an error. */
    accessError: administration.error ?? domain.error ?? check.error,
  };
}
