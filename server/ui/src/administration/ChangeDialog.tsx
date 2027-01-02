import type { ComponentProps, ReactNode, SubmitEvent } from "react";
import { useTranslation } from "react-i18next";
import { PageDialog } from "@/components/PageDialog";
import { Button } from "@/components/ui/button";
import { DialogActions } from "@/components/ui/dialog";
import { LockedNote } from "@/entry/ChangeError";
import type { Change } from "@/entry/useChange";

interface Props {
  title: string;
  description: string;
  /** Which of several steps this is. The focus moves whenever it changes. */
  step?: string | undefined;
  /** Whether the user can have to scroll to see what the dialog is about. No button has the focus then. */
  isLong?: boolean;
  /** What the main button does. */
  action: string;
  isDestructive?: boolean;
  /** Whether the focus begins on the button that closes the dialog. Always so if it is destructive. */
  isCautious?: boolean;
  change: Pick<Change<never>, "isLocked" | "isPending">;
  /**
   * Whether the user can make the change: not until the dialog shows what it does, or not at all.
   * The default is that they can.
   */
  isReady?: boolean | "never";
  /** Where the focus goes when the dialog closes, if not to what opened it. */
  returnFocus?: ComponentProps<typeof PageDialog>["returnFocus"];
  /** Why the change was not made. */
  note?: ReactNode;
  onSubmit: () => void;
  onClose: () => void;
  /**
   * Returns to the step before, in place of closing the dialog. The main button doesn't get the
   * focus then, so that holding Enter in that step can't confirm what this one shows.
   */
  onBack?: (() => void) | undefined;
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
  step,
  isLong,
  action,
  isDestructive = false,
  isCautious = isDestructive,
  change: { isLocked, isPending },
  isReady = true,
  returnFocus,
  note,
  onSubmit,
  onClose,
  onBack,
  children,
  result,
}: Props) {
  const { t } = useTranslation();
  // The result is shown here.
  const close = () => !isPending && onClose();
  const leave = isReady === "never" ? t("actions.close") : t("actions.cancel");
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
    <PageDialog
      title={title}
      description={description}
      step={step}
      isLong={isLong}
      onClose={close}
      returnFocus={returnFocus}
    >
      {isLocked && isReady !== "never" ? <LockedNote>{t("entries.locked")}</LockedNote> : note}
      <form noValidate onSubmit={submit} className="flex flex-col gap-4">
        {children}
        <DialogActions>
          <Button
            variant="outline"
            data-main-action={isCautious || isReady === "never" || undefined}
            // It can get the focus while the last request ends.
            focusableWhenDisabled
            disabled={isPending}
            onClick={onBack ?? onClose}
          >
            {onBack ? t("actions.back") : leave}
          </Button>
          {isReady !== "never" && (
            <Button
              type="submit"
              data-main-action={(!isCautious && !onBack) || undefined}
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
