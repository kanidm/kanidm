import { Link, getRouteApi } from "@tanstack/react-router";
import { useTranslation } from "react-i18next";
import { buttonVariants } from "@/components/ui/button";
import { HomeLink } from "@/layout/HomeLink";
import { Message } from "@/layout/Message";
import { PublicLayout } from "@/layout/PublicLayout";
import { WithOperationId } from "@/layout/errorText";
import { SessionCheck } from "@/session/SessionCheck";

const route = getRouteApi("/login/external-failed");

/** The server sends the browser here if an external provider did not confirm the user. */
export function ExternalFailedPage() {
  const { t } = useTranslation();
  const { opid } = route.useSearch();
  return (
    <SessionCheck>
      {({ state }) => (
        <PublicLayout>
          <Message
            title={t("externalFailed.title")}
            description={
              <WithOperationId operationId={opid ?? null}>
                {t("externalFailed.description")}
              </WithOperationId>
            }
          >
            {state === "authenticated" ? (
              <HomeLink />
            ) : (
              // Until cutover, kanidmd serves another UI at this address, as for `HomeLink`.
              <Link to="/login" reloadDocument className={buttonVariants()}>
                {t("actions.retry")}
              </Link>
            )}
          </Message>
        </PublicLayout>
      )}
    </SessionCheck>
  );
}
