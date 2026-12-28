import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { ApiError } from "@/api/request";
import { parseUuid } from "@/api/uuid";
import { buttonVariants } from "@/components/ui/button";
import { Message } from "@/layout/Message";
import { InfoNote } from "@/layout/Note";
import { LoadError, LoadingCard } from "@/layout/PageStatus";
import { useSession } from "@/session/SessionGate";
import { titleOf, troubleOf } from "./describe";
import { detailsQuery, statusQuery } from "./queries";
import type { DestinationState } from "./useActions";

/** Shows a destination once it is there. The address can have any `id`. */
export function DestinationGate({
  id,
  children,
}: {
  id: string;
  children: (state: DestinationState) => ReactNode;
}) {
  const { t } = useTranslation();
  const uuid = parseUuid(id)?.toLowerCase();
  const session = useSession();
  const query = useQuery({ ...statusQuery(uuid ?? "", session), enabled: uuid !== undefined });
  const { data: status, error, isPlaceholderData, dataUpdatedAt } = query;
  const { data: details, error: detailsError } = useQuery({
    ...detailsQuery(uuid ?? "", session),
    enabled: status !== undefined,
    retry: false,
  });
  if (!uuid || (error instanceof ApiError && error.status === 404)) {
    return <Missing title={t("provisioning.missing")} />;
  }
  if (status) {
    const isCurrent = !isPlaceholderData;
    const page = children({
      status,
      // Older details could name people that the numbers are not about any more.
      details: detailsError
        ? null
        : details && details.revision !== status.revision
          ? undefined
          : details,
      app: titleOf({ name: status.name, uuid: status.destination }),
      trouble: troubleOf(status, dataUpdatedAt),
      isCurrent,
      isKnown: isCurrent && session.privilege.state === "active",
    });
    // It keeps asking, but what the page says about problems can be old until then.
    return (
      <>
        {error && <InfoNote>{t("errors.stale")}</InfoNote>}
        {page}
      </>
    );
  }
  return error ? <LoadError error={error} onRetry={() => void query.refetch()} /> : <LoadingCard />;
}

export function Missing({ title }: { title: string }) {
  const { t } = useTranslation();
  return (
    <Message title={title} description={<p>{t("provisioning.missingText")}</p>}>
      <Link to="/provisioning" className={buttonVariants()}>
        {t("provisioning.goToList")}
      </Link>
    </Message>
  );
}
