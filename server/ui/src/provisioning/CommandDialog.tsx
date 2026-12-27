import { useQueryClient } from "@tanstack/react-query";
import { useState, type ComponentProps, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { ActionDialog } from "@/administration/ActionDialog";
import { ApiError } from "@/api/request";
import { ErrorNote, Note } from "@/layout/Note";
import { refreshProvisioning } from "./queries";
import { useExplain } from "./texts";
import type { Check } from "./useActions";

/** A dialog that changes a destination. It closes once the page shows the result. */
export function CommandDialog({
  app,
  onClose,
  onDone = onClose,
  refused,
  hasChanged = false,
  isReady = true,
  children,
  ...dialog
}: Omit<ComponentProps<typeof ActionDialog<unknown>>, "refused" | "explain" | "onDone"> & {
  app: string;
  /** Why the server could refuse it, if that isn't only because of the user's permissions. */
  refused?: string;
  /** What the user decides about is not what they saw, so they have to begin again. */
  hasChanged?: boolean;
  onDone?: () => Promise<void> | void;
}) {
  const { t } = useTranslation();
  const client = useQueryClient();
  const explain = useExplain(app);
  // The change itself can be what is different afterwards.
  const [isDone, setIsDone] = useState(false);
  const isStale = hasChanged && !isDone;
  return (
    <ActionDialog
      {...dialog}
      isReady={isStale ? "never" : isReady}
      refused={refused ?? t("provisioning.refused")}
      explain={explain}
      onDone={async () => {
        setIsDone(true);
        await refreshProvisioning(client);
        await onDone();
      }}
      onClose={onClose}
    >
      {(state) => (
        <>
          {isStale && <Note>{t("provisioning.changedMeanwhile")}</Note>}
          {children?.(state)}
        </>
      )}
    </ActionDialog>
  );
}

/** Shows the result of a check in such a dialog. Null is for a user who can't see all of it. */
export function CheckResult<Result>({
  app,
  check: { result, error, hasChanged },
  hidden,
  children,
}: {
  app: string;
  check: Check<Result | null>;
  hidden: string;
  children: (result: Result) => ReactNode;
}) {
  const { t } = useTranslation();
  const explain = useExplain(app);
  if (isHidden({ result, error })) {
    return <Note>{hidden}</Note>;
  }
  if (error) {
    const text = explain(error);
    return text === null ? <ErrorNote error={error} /> : <Note>{text}</Note>;
  }
  if (result === undefined || result === null) {
    return <output className="text-muted-foreground">{t("app.loading")}</output>;
  }
  return (
    <>
      {hasChanged && <Note>{t("provisioning.peopleChanged")}</Note>}
      {children(result)}
    </>
  );
}

const isHidden = ({ result, error }: Pick<Check<unknown>, "result" | "error">) =>
  error ? error instanceof ApiError && error.status === 403 : result === null;

/** Whether the change can be made: not without seeing what it does. */
export const readyAfter = (check: Check<unknown>): boolean | "never" =>
  isHidden(check) ? "never" : check.isReady;
