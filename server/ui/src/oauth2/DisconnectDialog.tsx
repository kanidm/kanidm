import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useId, useState } from "react";
import { useTranslation } from "react-i18next";
import { ActionDialog } from "@/administration/ActionDialog";
import { revokeRegistration } from "@/api/dynamicRegistration";
import { ApiError, InvalidResponseError, isRefused } from "@/api/request";
import { Badge } from "@/components/Badge";
import { useSay } from "@/components/Toast";
import { formatDateTime } from "@/entry/dates";
import { ErrorNote, Note } from "@/layout/Note";
import { useSession } from "@/session/SessionGate";
import { personName } from "./registeredApps";
import {
  SessionCheckError,
  isChanged,
  isUnconfirmed,
  useConfirmSession,
} from "./registrationChange";
import { appQuery, forgetRegistration, refreshRegistration } from "./registrationQueries";
import { RegistrationReviewChanged, type RegistrationReview } from "./registrationReview";
import { useStateBadge } from "./useStateBadge";

/** What the user confirms: who loses access, and that the server lets them do this. */
const contentOf = ({ open, canRevoke }: RegistrationReview): string =>
  JSON.stringify([canRevoke, open.map((grant) => [grant.grant, personName(grant)])]);

/** Whether the latest answer is about something else than what the user confirms. */
const isOther = (
  review: RegistrationReview,
  { data, error }: { data: RegistrationReview | undefined; error: Error | null },
): boolean =>
  error instanceof RegistrationReviewChanged ||
  (data !== undefined && contentOf(data) !== contentOf(review));

/**
 * Ends the access of an app for everybody who approved it. The user sees who that is, and only that
 * is sent. Whatever goes wrong, another attempt needs another dialog, and so another look at who
 * loses access.
 */
export function DisconnectDialog({
  client,
  clientName,
  app,
  appName,
  onClose,
}: {
  client: string;
  clientName: string;
  app: string;
  /** Null if it has none. */
  appName: string | null;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const session = useSession();
  const queries = useQueryClient();
  const say = useSay();
  const confirm = useConfirmSession();
  const isLocked = session.privilege.state !== "active";
  // The page behind this shows the same answer, so there is nothing that only one of them knows.
  const query = appQuery(session, client, app);
  const { data, error, isPlaceholderData, isFetchedAfterMount, refetch } = useQuery({
    ...query,
    refetchOnMount: false,
    // If the pages of the answer don't fit together, the user should know.
    retry: false,
  });
  useEffect(() => {
    // This replaces a request from before the user opened this.
    void refetch();
  }, [refetch]);

  // What the user reads and confirms. It must not change by itself.
  const [review, setReview] = useState<RegistrationReview | null>(null);
  const [isSent, setSent] = useState(false);
  const [failure, setFailure] = useState<Error | null>(null);
  // Another server can say again what the first one did, but by then the user has to look again.
  const [hasChanged, setHasChanged] = useState(false);
  const isRead = isFetchedAfterMount && !isPlaceholderData && !error;
  const isGone = isRefused(error) || data?.grants.length === 0;
  const isStale =
    review !== null &&
    !isSent &&
    isOther(review, { data: isPlaceholderData ? undefined : data, error });
  if (isLocked && review) {
    // It is read again once editing is unlocked, unless it was sent.
    setReview(null);
  } else if ((isGone || (isStale && !isLocked)) && !hasChanged) {
    setHasChanged(true);
  } else if (isRead && data && !review && !isLocked && !isSent && !hasChanged) {
    setReview(data);
  }
  const canConfirm = review !== null && review.canRevoke && review.open.length > 0;
  const mustUnlock = isLocked && !isSent;
  const isListed = canConfirm && !isLocked && !hasChanged;
  const readError = review || isLocked || isSent || hasChanged ? null : error;

  const disconnect = async () => {
    // This is for the types: until then there is no button.
    if (!review || !isListed || isSent) {
      throw new SessionCheckError();
    }
    setSent(true);
    try {
      await confirm();
      // The page can have loaded something else since the click.
      const latest = queries.getQueryState(query.queryKey);
      if (latest && isOther(review, latest)) {
        throw new RegistrationReviewChanged();
      }
      const { grants, operationId } = await revokeRegistration(client, app, [...review.reviewed]);
      // The server says 0 if nothing was left to end.
      if (grants !== 0 && grants !== review.reviewed.length) {
        throw new InvalidResponseError(operationId, "Another number of approvals was ended");
      }
      return grants;
    } catch (reason) {
      if (reason instanceof Error) {
        setFailure(reason);
      }
      const isUnknown = reason instanceof Error && isUnconfirmed(reason);
      void (isUnknown ? forgetRegistration : refreshRegistration)(queries, client);
      throw reason;
    }
  };

  const isReady = () => {
    if (failure || readError || hasChanged || (review && !canConfirm) || (isSent && !isListed)) {
      return "never";
    }
    return mustUnlock || canConfirm;
  };
  const description = () => {
    if (mustUnlock) {
      return t("connectedApps.disconnectLocked");
    }
    if (isSent && !isListed) {
      return failure ? t("connectedApps.disconnectHidden") : t("connectedApps.disconnectWaiting");
    }
    if (!review && !readError && !hasChanged) {
      return t("connectedApps.reading");
    }
    return review && isListed
      ? t("connectedApps.disconnectText", { count: review.people, name: clientName })
      : t("connectedApps.disconnectNothing");
  };
  return (
    <ActionDialog
      title={
        appName && !hasChanged
          ? t("connectedApps.disconnectTitle", { name: appName })
          : t("connectedApps.disconnectUnnamed")
      }
      description={description()}
      action={mustUnlock ? t("unlock.title") : t("connectedApps.disconnect")}
      isDestructive={!mustUnlock}
      isReady={isReady()}
      change={disconnect}
      refused={t("connectedApps.disconnectRefused")}
      invalid={t("connectedApps.disconnectInvalid")}
      explain={(reason) => {
        if (reason instanceof SessionCheckError) {
          return t("connectedApps.disconnectNotSent");
        }
        return isChanged(reason) || reason instanceof RegistrationReviewChanged
          ? t("connectedApps.disconnectChanged")
          : null;
      }}
      unconfirmed={t("connectedApps.disconnectUnconfirmed")}
      onDone={async (count) => {
        await refreshRegistration(queries, client);
        onClose();
        // Screen readers only say this once the dialog is gone. If there was nothing to end, it can
        // be over already, or this server doesn't know of it yet. The page shows which.
        say(count > 0 ? t("connectedApps.disconnected") : t("connectedApps.disconnectedNone"));
      }}
      onClose={onClose}
    >
      {() => (
        <>
          {/* `ActionDialog` says this itself if there was no answer. */}
          {failure instanceof ApiError && isUnconfirmed(failure) && (
            <Note>{t("connectedApps.disconnectUnconfirmed")}</Note>
          )}
          {readError && !(readError instanceof RegistrationReviewChanged) && (
            <ErrorNote error={readError} />
          )}
          {!isSent && (hasChanged || readError instanceof RegistrationReviewChanged) && (
            <Note>{t("connectedApps.disconnectChanged")}</Note>
          )}
          {review && review.open.length > 0 && !review.canRevoke && (
            <Note>{t("connectedApps.disconnectRefused")}</Note>
          )}
          {review && isListed && <Reviewed review={review} />}
        </>
      )}
    </ActionDialog>
  );
}

function Reviewed({ review: { open, people, partial } }: { review: RegistrationReview }) {
  const { t } = useTranslation();
  const badgeOf = useStateBadge();
  const id = useId();
  const rows = open
    .map((grant) => ({ grant, name: personName(grant) }))
    .toSorted((a, b) => a.name.localeCompare(b.name));
  return (
    <div className="flex flex-col gap-1.5">
      <p id={id} className="font-medium">
        {t("connectedApps.peopleCount", { count: people })}
      </p>
      <section
        aria-labelledby={id}
        // oxlint-disable-next-line jsx-a11y/no-noninteractive-tabindex -- Lets keyboard users scroll.
        tabIndex={0}
        className="max-h-72 overflow-auto rounded-xl border"
      >
        <ul className="divide-y">
          {rows.map(({ grant, name }) => (
            <li key={grant.grant} className="flex items-center gap-3 px-3.5 py-2.5">
              <div className="min-w-0 flex-1 wrap-anywhere">
                <p className="font-medium">{name}</p>
                <p className="text-sm text-muted-foreground">
                  {t("connectedApps.approvedOn", {
                    date: formatDateTime(new Date(grant.authorised_at * 1000)),
                  })}
                </p>
              </div>
              {grant.state !== "active" && <Badge {...badgeOf(grant.state)} />}
            </li>
          ))}
        </ul>
      </section>
      <p className="text-sm text-muted-foreground">
        {t("connectedApps.justRead")} {partial && t("connectedApps.partialPeople")}
      </p>
    </div>
  );
}
