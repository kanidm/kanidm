import { useRef, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { allowsNoDomain, change, operate, type Status } from "@/api/scimOutbound";
import type { Problems } from "@/administration/ActionDialog";
import { UuidDetail } from "@/administration/EntryPage";
import { Row, RowsCard, code } from "@/administration/RowsCard";
import { Field } from "@/components/Field";
import { useSay } from "@/components/Toast";
import { Button } from "@/components/ui/button";
import { ChangeError } from "@/entry/ChangeError";
import { Detail } from "@/entry/DetailsCard";
import { FormCard } from "@/entry/FormCard";
import { SaveForm } from "@/entry/SaveForm";
import { useChange } from "@/entry/useChange";
import { Note } from "@/layout/Note";
import { MAX_NAME, canOperate } from "./describe";
import { refreshProvisioning } from "./queries";
import { isAllowed, type DestinationActions } from "./rights";
import { formatSeconds, useExplain, usePolicyTexts } from "./texts";
import { useOperation, type DestinationState } from "./useActions";

/** What the destination is, and how to reach it. */
export function ConnectionTab({
  state,
  actions,
}: {
  state: DestinationState;
  actions: DestinationActions;
}) {
  return (
    <>
      <Details state={state} actions={actions} />
      <Connection state={state} actions={actions} />
    </>
  );
}

function Details({
  state: { status, app, isCurrent, isKnown },
  actions: { isOffered, open },
}: {
  state: DestinationState;
  actions: DestinationActions;
}) {
  const { t } = useTranslation();
  const texts = usePolicyTexts();
  const { name, policy, destination } = status;
  const domains = policy?.allowed_domains ?? [];
  return (
    <FormCard
      title={t("entries.details")}
      value={status}
      isCurrent={isCurrent}
      isKnown={isKnown}
      canEdit={isAllowed(status, "rename")}
      fixed={t("entries.fixed")}
    >
      {(edited, close) =>
        edited ? (
          <NameForm status={status} before={edited.name} app={app} onClose={close} />
        ) : (
          <dl>
            <Detail name={t("entries.name")}>{name ?? t("profile.none")}</Detail>
            {policy && (
              <Detail name={t("provisioning.usernames")}>
                {texts.username_format[policy.username_format]}
              </Detail>
            )}
            {policy?.username_format === "email" && (
              <>
                <Detail name={t("provisioning.allowedDomains")}>
                  <span className="flex flex-wrap items-center gap-x-1.5">
                    <span className="min-w-0">
                      {domains.join(", ") ||
                        (allowsNoDomain(policy) ? t("profile.none") : t("provisioning.allDomains"))}
                    </span>
                    {isOffered("setDomains") && (
                      <Button
                        variant="ghost"
                        className="-my-2"
                        aria-label={t("provisioning.changeDomains")}
                        onClick={() => open("setDomains")}
                      >
                        {t("actions.change")}
                      </Button>
                    )}
                  </span>
                </Detail>
                <Detail name={t("provisioning.extra")}>
                  {texts.email_mode[policy.email_mode]}
                </Detail>
                <Detail name={t("provisioning.limit")}>
                  {texts.one_per_person_per_domain[policy.one_per_person_per_domain ? "yes" : "no"]}
                </Detail>
              </>
            )}
            <UuidDetail uuid={destination} />
          </dl>
        )
      }
    </FormCard>
  );
}

function NameForm({
  status,
  before,
  app,
  onClose,
}: {
  status: Status;
  /** The name when the user began. */
  before: string | null;
  app: string;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const say = useSay();
  const client = useQueryClient();
  const explain = useExplain(app);
  const form = useRef<HTMLFormElement>(null);
  const [entered, setName] = useState(before ?? "");
  // The name that somebody else chose meanwhile, once the user knows about it.
  const [warnedOf, setWarnedOf] = useState(before);
  const [problems, setProblems] = useState<Problems>({});
  const name = entered.trim();
  const rename = useChange({
    change: () => change(status, { rename_destination: { revision: status.revision, name } }),
    onSuccess: async () => {
      await refreshProvisioning(client);
      onClose();
      say(t("profile.saved"));
    },
  });
  const { error, isLocked, isPending } = rename;
  const save = () => {
    if (!isLocked && !isPending) {
      const problem = name ? null : t("credentials.enterName");
      rename.reset();
      setProblems({ name: problem });
      if (problem) {
        return;
      }
      if (name === before || name === status.name) {
        onClose();
        return;
      }
      if (status.name !== warnedOf) {
        setWarnedOf(status.name);
        return;
      }
    }
    rename.submit(undefined);
  };
  return (
    <SaveForm
      form={form}
      change={rename}
      note={
        error ? (
          <ChangeError error={error} refused={t("entries.refused")} text={explain(error)} />
        ) : (
          warnedOf !== before && (
            <Note>{t("provisioning.nameChanged", { name: warnedOf ?? t("profile.none") })}</Note>
          )
        )
      }
      errors={problems}
      onSubmit={save}
      onCancel={onClose}
    >
      <Field
        label={t("entries.name")}
        hint={t("provisioning.nameHint")}
        error={problems["name"]}
        name="name"
        autoComplete="off"
        maxLength={MAX_NAME}
        readOnly={isPending}
        value={entered}
        onChange={({ target }) => setName(target.value)}
      />
    </SaveForm>
  );
}

function Connection({
  state,
  actions: { isOffered, open },
}: {
  state: DestinationState;
  actions: DestinationActions;
}) {
  const { t } = useTranslation();
  const { status, app, trouble, isKnown } = state;
  const { access, configured, enabled, endpoint, revision, last_credential_test: tested } = status;
  const { start, isPending } = useOperation(
    state,
    access.credential,
    () => operate(status, "test_credential", { revision }),
    () => t("provisioning.tokenWorks"),
  );
  const canTest = canOperate(status) && (!isKnown || access.credential);
  const isRefused = trouble === "refused";
  const isElsewhere = enabled && status.local_activation === "not_designated";
  const untested = isElsewhere ? t("provisioning.tokenElsewhere") : t("provisioning.tokenUntested");
  let token =
    tested === null
      ? untested
      : tested.verified
        ? t("provisioning.tokenTested", { date: formatSeconds(tested.at) })
        : t("provisioning.tokenFailed", { date: formatSeconds(tested.at) });
  if (!configured) {
    token = t("provisioning.tokenNone");
  } else if (isRefused) {
    token = t("provisioning.tokenRefused", { app });
  }
  return (
    <RowsCard
      title={t("provisioning.connection")}
      description={t("provisioning.connectionText", { app })}
      button={null}
      none={false}
    >
      <Row title={t("provisioning.address")} text={<span className={code}>{endpoint}</span>}>
        {isOffered("setAddress") && (
          <Button
            variant="ghost"
            aria-label={t("provisioning.changeAddress")}
            onClick={() => open("setAddress")}
          >
            {t("actions.change")}
          </Button>
        )}
      </Row>
      <Row
        title={t("provisioning.token")}
        text={token}
        badge={
          isRefused ? { tone: "destructive", children: t("provisioning.badgeRefused") } : undefined
        }
      >
        {canTest && (
          <Button
            variant="ghost"
            aria-label={t("provisioning.testToken")}
            focusableWhenDisabled
            disabled={isPending}
            onClick={() => start(undefined)}
          >
            {t("provisioning.test")}
          </Button>
        )}
        {isOffered("setToken") && (
          <Button
            variant="ghost"
            aria-label={configured ? t("provisioning.replaceToken") : t("provisioning.addToken")}
            onClick={() => open("setToken")}
          >
            {configured ? t("provisioning.replace") : t("actions.add")}
          </Button>
        )}
        {configured && isOffered("removeToken") && (
          <Button
            variant="remove"
            aria-label={t("provisioning.removeToken")}
            onClick={() => open("removeToken")}
          >
            {t("actions.remove")}
          </Button>
        )}
      </Row>
    </RowsCard>
  );
}
