import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useId, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { ActionDialog } from "@/administration/ActionDialog";
import { revokeRegistration, type Grant } from "@/api/dynamicRegistration";
import { ApiError, InvalidResponseError } from "@/api/request";
import { Badge } from "@/components/Badge";
import { useSay } from "@/components/Toast";
import { formatDateTime } from "@/entry/dates";
import { ErrorNote, Note } from "@/layout/Note";
import { useSession } from "@/session/SessionGate";
import { personName } from "./registeredApps";
import {
  AccessLostError,
  RegistrationCheckError,
  changedMeanwhile,
  isChanged,
  isUnconfirmed,
  useConfirmAccess,
} from "./registrationAccess";
import {
  forgetRegistration,
  isHidden,
  refreshRegistration,
  reviewQuery,
} from "./registrationQueries";
import { RegistrationReviewChanged, type RegistrationReview } from "./registrationReview";
import { useStateBadge } from "./useStateBadge";

/** Whether these have all of the others, of the same people as far as the user can see. */
const includes = (grants: Grant[], others: Grant[]): boolean =>
  others.every((other) =>
    grants.some((grant) => grant.grant === other.grant && personName(grant) === personName(other)),
  );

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
  page,
  onClose,
}: {
  client: string;
  clientName: string;
  app: string;
  /** Null if it has none. */
  appName: string | null;
  /** What the page behind this shows, and when the browser got it. Null if that isn't known. */
  page: {
    review: Pick<RegistrationReview, "open" | "canRevoke"> & {
      /** Null if the server gave different answers. */
      grants: Grant[] | null;
    };
    at: number;
  } | null;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const session = useSession();
  const queries = useQueryClient();
  const say = useSay();
  const confirm = useConfirmAccess(client);
  const attempt = useId();
  const isLocked = session.privilege.state !== "active";
  // The answer is for this session only. If editing locks, it is gone.
  const { data, error, dataUpdatedAt } = useQuery({
    ...reviewQuery(session, client, app, attempt),
    enabled: !isLocked,
  });
  // What the user confirmed, which is sent once.
  const [sent, setSent] = useState<{ review: RegistrationReview; at: number } | null>(null);
  const [failure, setFailure] = useState<Error | null>(null);
  const review = sent?.review ?? data;
  const now = page && page.at > (sent?.at ?? dataUpdatedAt) ? page.review : null;
  const canConfirm = review !== undefined && review.canRevoke && review.open.length > 0;
  const mustUnlock = isLocked && !sent;
  // The page can know better by now.
  const isOther =
    review !== undefined &&
    now !== null &&
    (now.canRevoke !== review.canRevoke ||
      !includes(now.open, review.open) ||
      !includes(review.open, now.open));
  // Another server can say again what the first one did, but by then the user has to look again.
  const [isRetired, setRetired] = useState(false);
  if (isOther && !sent && !isRetired) {
    setRetired(true);
  }
  // This is for what happens between the click and the request.
  const isOtherNow = useRef(false);
  useEffect(() => {
    isOtherNow.current ||= isOther;
  }, [isOther]);
  // What was sent changes the approvals, but not who they are of.
  const isGone = review !== undefined && !!now?.grants && !includes(now.grants, review.open);
  // Nor is it shown again if the user unlocks editing or gets the access back.
  const [isConcealed, setConcealed] = useState(false);
  if (sent && (isLocked || isGone) && !isConcealed) {
    setConcealed(true);
  }
  const isStale = isGone || isRetired || (isOther && !sent);
  // What was sent goes on, but it's not for the user to see any more.
  const isListed = canConfirm && !isLocked && !isStale && !isConcealed;

  const disconnect = async () => {
    // This is for the types: until then there is no button.
    if (!review || !isListed || sent) {
      throw new RegistrationCheckError();
    }
    setSent({ review, at: dataUpdatedAt });
    try {
      isOtherNow.current = false;
      await confirm();
      if (isOtherNow.current) {
        throw changedMeanwhile();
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
        if (reason instanceof AccessLostError) {
          setConcealed(true);
        }
      }
      const isUnknown = reason instanceof Error && isUnconfirmed(reason);
      void (isUnknown ? forgetRegistration : refreshRegistration)(queries, client);
      throw reason;
    }
  };

  const isReady = () => {
    if (failure || error || (review && !isListed)) {
      return "never";
    }
    return mustUnlock || canConfirm;
  };
  const description = () => {
    if (mustUnlock) {
      return t("connectedApps.disconnectLocked");
    }
    if (!review && !error) {
      return t("connectedApps.reading");
    }
    if (sent && !isListed) {
      return failure ? t("connectedApps.disconnectHidden") : t("connectedApps.disconnectWaiting");
    }
    return review && isListed
      ? t("connectedApps.disconnectText", { count: review.people, name: clientName })
      : t("connectedApps.disconnectNothing");
  };
  return (
    <ActionDialog
      title={
        appName && !isStale && !isHidden(error)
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
        if (reason instanceof RegistrationCheckError) {
          return t("connectedApps.disconnectNotSent");
        }
        return isChanged(reason) ? t("connectedApps.disconnectChanged") : null;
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
          {error &&
            (error instanceof RegistrationReviewChanged || isChanged(error) ? (
              <Note>{t("connectedApps.disconnectChanged")}</Note>
            ) : (
              <ErrorNote error={error} />
            ))}
          {review && isStale && !sent && <Note>{t("connectedApps.disconnectChanged")}</Note>}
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
