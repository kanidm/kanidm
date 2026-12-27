import { useTranslation } from "react-i18next";
import { applyReview, canonicalRule, preview, type Rule } from "@/api/scimOutbound";
import { useSession } from "@/session/SessionGate";
import { CheckResult, CommandDialog, readyAfter } from "./CommandDialog";
import { PeopleList } from "./PeopleList";
import { useCheck, type DestinationState } from "./useActions";

/** A change to a rule that can end accounts, which the user sees before they confirm it. */
export function LossDialog({
  state: { status, app },
  uuid,
  rule,
  title,
  action,
  noLoss,
  more,
  done,
  onClose,
}: {
  state: DestinationState;
  uuid: string;
  /** The rule as it becomes. */
  rule: Rule;
  title: string;
  action: string;
  /** Shown if nobody loses their account. */
  noLoss: string;
  /** Anything else to know. */
  more?: string;
  done: string;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const session = useSession();
  const check = useCheck(status, `${uuid} ${canonicalRule(rule)}`, () =>
    preview(status, session.uuid, { [uuid]: rule }),
  );
  const { result: review } = check;
  const count = review?.losses.length ?? 0;
  const loss =
    status.enabled && !status.paused
      ? t("provisioning.loss", { count, app })
      : t("provisioning.lossWhileOff", { count, app });
  return (
    <CommandDialog
      app={app}
      title={title}
      description={[review && (count > 0 ? loss : noLoss), more].filter(Boolean).join(" ")}
      action={action}
      isDestructive
      isReady={readyAfter(check)}
      change={async () => {
        if (review) {
          // Exactly what the user has seen. The server refuses it if that is not right any more.
          await check.submit(() => applyReview(status, review));
        }
      }}
      done={done}
      onClose={onClose}
    >
      {() => (
        <CheckResult app={app} check={check} hidden={t("provisioning.lossHidden")}>
          {({ losses }) => (
            <PeopleList
              title={t("provisioning.people", { count: losses.length })}
              accounts={losses}
            />
          )}
        </CheckResult>
      )}
    </CommandDialog>
  );
}
