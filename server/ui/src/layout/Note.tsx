import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { ServerUnreachableError } from "@/api/request";
import { Alert } from "@/components/ui/alert";
import { WithOperationId, useErrorText } from "./errorText";

/** Why something did not work, inside of a card. */
export function Note({ id, children }: { id?: string; children: ReactNode }) {
  return (
    <Alert id={id} className="rounded-md px-3.5 py-3">
      {children}
    </Alert>
  );
}

/** A note about a request that failed, after which the user can try again. */
export function ErrorNote({ id, error }: { id?: string; error: unknown }) {
  const { t } = useTranslation();
  const { description, operationId } = useErrorText()(error);
  const text =
    error instanceof ServerUnreachableError
      ? `${t("unreachable.title")}. ${t("unreachable.description")}`
      : description;
  return (
    <Note {...(id && { id })}>
      <WithOperationId operationId={operationId}>{text}</WithOperationId>
    </Note>
  );
}

/** Something to know about what a page or card shows. */
export function InfoNote({ children }: { children: ReactNode }) {
  return <div className="rounded-md bg-secondary px-3.5 py-2.5">{children}</div>;
}
