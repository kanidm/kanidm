import { useTranslation } from "react-i18next";
import { ActionDialog } from "@/administration/ActionDialog";
import { ApiError } from "@/api/request";

/** Ends something that is signed in. People can always do this for their own account. */
export function EndDialog({
  title,
  description,
  change,
  refused,
  isOwn,
  onClose,
}: {
  title: string;
  description: string;
  change: () => Promise<void>;
  refused: string;
  isOwn: boolean;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  return (
    <ActionDialog
      title={title}
      description={description}
      action={t("actions.signOut")}
      isDestructive
      whileLocked={isOwn}
      change={change}
      done={t("sessions.ended")}
      refused={refused}
      explain={(error) =>
        error instanceof ApiError && error.status === 404 ? t("sessions.alreadyEnded") : null
      }
      unconfirmed={t("sessions.unconfirmed")}
      onClose={onClose}
    />
  );
}
