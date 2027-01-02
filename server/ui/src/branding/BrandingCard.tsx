import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { useTranslation } from "react-i18next";
import { RowsCard } from "@/administration/RowsCard";
import { Problem } from "@/administration/listParts";
import { isRefused } from "@/api/request";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button, buttonVariants } from "@/components/ui/button";
import { WithOperationId, useErrorText } from "@/layout/errorText";
import { brandingQuery } from "./query";

/** Says that this could not be loaded again. What is shown below is from before. */
export function OldNote({ error, onRetry }: { error: Error; onRetry: () => void }) {
  const { t } = useTranslation();
  const { description, operationId } = useErrorText()(error);
  return (
    <Alert>
      <AlertTitle>{t("branding.stale.title")}</AlertTitle>
      <AlertDescription>
        <WithOperationId operationId={operationId}>
          {`${t("branding.stale.text")} ${description}`}
        </WithOperationId>
        <Button variant="outline" className="mt-2.5" onClick={onRetry}>
          {t("actions.retry")}
        </Button>
      </AlertDescription>
    </Alert>
  );
}

/** Says in the settings whether there is branding, and leads to it. */
export function BrandingCard({ canChange }: { canChange: boolean }) {
  const { t } = useTranslation();
  const { data: last, error, refetch } = useQuery(brandingQuery);
  const isDenied = error !== null && isRefused(error);
  const data = isDenied ? undefined : last?.branding;
  const texts = {
    ready: t("branding.card.published"),
    unset: t("branding.card.none"),
    unavailable: t("branding.card.broken"),
  };
  let action = { text: t("branding.card.view"), name: t("branding.card.viewNamed") };
  if (canChange) {
    action =
      data?.state === "unset"
        ? { text: t("branding.card.setUp"), name: t("branding.card.setUpNamed") }
        : { text: t("actions.change"), name: t("branding.card.changeNamed") };
  }
  return (
    <RowsCard
      title={t("branding.title")}
      description={t("branding.card.text")}
      button={
        data && (
          <Link
            to="/settings/branding"
            aria-label={action.name}
            className={buttonVariants({ variant: "outline" })}
          >
            {action.text}
          </Link>
        )
      }
      none={false}
    >
      {data ? (
        <li className="flex flex-col gap-3 border-t px-5 py-3 max-md:px-4">
          {error ? (
            <>
              <OldNote error={error} onRetry={() => void refetch()} />
              <p>{t("branding.stale.last", { text: texts[data.state] })}</p>
            </>
          ) : (
            texts[data.state]
          )}
        </li>
      ) : (
        <li className="border-t">
          <Problem
            texts={{ failed: t("branding.card.failed"), denied: t("branding.denied") }}
            isDenied={isDenied}
            error={error}
            onRetry={() => void refetch()}
          />
        </li>
      )}
    </RowsCard>
  );
}
