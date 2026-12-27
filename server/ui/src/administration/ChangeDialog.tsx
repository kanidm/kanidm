import type { ReactNode, SubmitEvent } from "react";
import { useTranslation } from "react-i18next";
import { PageDialog } from "@/components/PageDialog";
import { Button } from "@/components/ui/button";
import { DialogActions } from "@/components/ui/dialog";
import { LockedNote } from "@/entry/ChangeError";
import type { Change } from "@/entry/useChange";

interface Props {
  title: string;
  description: string;
  /** What the main button does. */
  action: string;
  isDestructive?: boolean;
  change: Pick<Change<never>, "isLocked" | "isPending">;
  /**
   * Whether the user can make the change: not until the dialog shows what it does, or not at all.
   * The default is that they can.
   */
  isReady?: boolean | "never";
  /** Why the change was not made. */
  note?: ReactNode;
  onSubmit: () => void;
  onClose: () => void;
  /** The fields. */
  children?: ReactNode;
  /**
   * Shown in place of all of this once the change was made, if the user needs it. No button has the
   * focus then, so that holding Enter doesn't close it.
   */
  result?: { title: string; description: string; content: ReactNode } | null | undefined;
}

/** A dialog that makes one change, and stays open if it fails. */
export function ChangeDialog({
  title,
  description,
  action,
  isDestructive = false,
  change: { isLocked, isPending },
  isReady = true,
  note,
  onSubmit,
  onClose,
  children,
  result,
}: Props) {
  const { t } = useTranslation();
  // The result is shown here.
  const close = () => !isPending && onClose();
  const submit = (event: SubmitEvent<HTMLFormElement>) => {
    event.preventDefault();
    onSubmit();
  };
  if (result) {
    return (
      <PageDialog
        step="result"
        title={result.title}
        description={result.description}
        onClose={onClose}
      >
        {result.content}
        <DialogActions>
          <Button onClick={onClose}>{t("actions.done")}</Button>
        </DialogActions>
      </PageDialog>
    );
  }
  return (
    <PageDialog title={title} description={description} onClose={close}>
      {isLocked && isReady !== "never" ? <LockedNote>{t("entries.locked")}</LockedNote> : note}
      <form noValidate onSubmit={submit} className="flex flex-col gap-4">
        {children}
        <DialogActions>
          <Button
            variant="outline"
            data-main-action={isDestructive || isReady === "never" || undefined}
            disabled={isPending}
            onClick={onClose}
          >
            {isReady === "never" ? t("actions.close") : t("actions.cancel")}
          </Button>
          {isReady !== "never" && (
            <Button
              type="submit"
              data-main-action={!isDestructive || undefined}
              variant={isDestructive ? "destructive" : "default"}
              focusableWhenDisabled
              disabled={isPending || !isReady}
            >
              {action}
            </Button>
          )}
        </DialogActions>
      </form>
    </PageDialog>
  );
}
