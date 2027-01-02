import type { QueryClient, QueryState } from "@tanstack/react-query";
import { administrationQuery, domainQuery } from "@/entry/queries";
import { sessionQuery } from "@/session/queries";
import { accessOf } from "./access";
import { factsOf, type Answer } from "./facts";
import type { Confirmation } from "./model";
import { brandingQuery } from "./query";

/** Only components get something in place of an answer that is not there yet. */
const answerOf = <Data>(state: QueryState<Data> | undefined): Answer<Data> => ({
  status: state?.status ?? "pending",
  fetchStatus: state?.fetchStatus ?? "idle",
  isPlaceholderData: false,
  data: state?.data,
  error: state?.error ?? null,
});

/**
 * Whether the page can send what the user has confirmed, at this moment. The client can already be
 * asking again, or have other branding, before React renders the page with that. This is why it looks
 * at the client itself, and only returns something for the same task.
 */
export function maySend(client: QueryClient, { kind, from }: Confirmation): boolean {
  const session = client.getQueryState(sessionQuery.queryKey);
  if (session?.data?.state !== "authenticated") {
    return false;
  }
  const branding = client.getQueryState(brandingQuery.queryKey);
  const { gate } = accessOf(
    factsOf({
      session: answerOf(session),
      administration: answerOf(client.getQueryState(administrationQuery.queryKey)),
      domain: answerOf(client.getQueryState(domainQuery(session.data).queryKey)),
      branding: answerOf(branding),
    }),
  );
  return gate[kind] === "send" && branding?.data?.epoch === from.epoch;
}
