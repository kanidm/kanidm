import { useQueryClient } from "@tanstack/react-query";
import { useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { ApiError } from "@/api/request";
import { canonicalRule, saveRule, type AddressPolicy, type Rule } from "@/api/scimOutbound";
import type { Problems } from "@/administration/ActionDialog";
import { Field, SelectField } from "@/components/Field";
import { useSay } from "@/components/Toast";
import { ChangeError } from "@/entry/ChangeError";
import { SaveForm } from "@/entry/SaveForm";
import { useChange } from "@/entry/useChange";
import { Note } from "@/layout/Note";
import { useSession } from "@/session/SessionGate";
import { PatternField, UsernameFields } from "./UsernameFields";
import { MAX_NAME, changeRule, draftOfRule } from "./describe";
import { refreshProvisioning, statusQuery } from "./queries";
import { useExplain, useOwnershipTexts, usePatternCheck, useUsernameCheck } from "./texts";
import type { DestinationState } from "./useActions";

const OWNERSHIP: Rule["display_ownership"][] = ["Authoritative", "InitialOnly", "ReportOnly"];

const isConflict = (error: Error) => error instanceof ApiError && error.status === 409;

/** Change the name of a rule and what the application gets about its people. */
export function RuleForm({
  state: { status, app },
  uuid,
  edited,
  rule,
  policy,
  onClose,
}: {
  state: DestinationState;
  uuid: string;
  /** The rule when the user began. */
  edited: Rule;
  /** The rule as it is now. */
  rule: Rule;
  policy: AddressPolicy;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const say = useSay();
  const client = useQueryClient();
  const session = useSession();
  const explain = useExplain(app);
  const checkUsername = useUsernameCheck(policy);
  const checkPattern = usePatternCheck(policy);
  const ownership = useOwnershipTexts();
  const form = useRef<HTMLFormElement>(null);
  const [draft, setDraft] = useState(() => draftOfRule(edited, policy));
  const [problems, setProblems] = useState<Problems>({});
  // What somebody else changed is not overwritten before the user knows about it. This is the rule
  // that they know, so another change after that counts again.
  const [known, setKnown] = useState(() => canonicalRule(edited));
  const now = canonicalRule(rule);
  const isWarned = known === now && known !== canonicalRule(edited);
  const learn = async () => {
    await refreshProvisioning(client);
    const { queryKey } = statusQuery(status.destination, session);
    const fresh = client.getQueryData(queryKey)?.rules?.[uuid];
    setKnown((before) => (fresh ? canonicalRule(fresh) : before));
  };
  const change = useChange({
    change: (next: Rule) => saveRule(status, session.uuid, uuid, next),
    onSuccess: async () => {
      await refreshProvisioning(client);
      onClose();
      say(t("profile.saved"));
    },
    onError: (error) => {
      if (isConflict(error)) {
        void learn();
      }
    },
  });
  const { error, isLocked, isPending } = change;
  const { access } = status;

  const save = () => {
    const next = changeRule(rule, edited, draft, policy);
    if (!isLocked && !isPending) {
      const found = {
        name: draft.name.trim() ? null : t("credentials.enterName"),
        ...checkUsername(draft.username),
        shown: draft.hasOwnDisplay ? checkPattern(draft.display, "displayName") : null,
      };
      change.reset();
      setProblems(found);
      if (Object.values(found).some(Boolean)) {
        return;
      }
      if (canonicalRule(next) === now) {
        onClose();
        return;
      }
      if (known !== now) {
        setKnown(now);
        return;
      }
    }
    change.submit(next);
  };

  let note = error && (
    <ChangeError error={error} refused={t("provisioning.refusedValue")} text={explain(error)} />
  );
  // Another refusal says more than the warning before it.
  if (isWarned && (!error || isConflict(error))) {
    note = <Note>{t("provisioning.ruleChanged")}</Note>;
  }
  return (
    <SaveForm
      form={form}
      change={change}
      note={note}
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
        value={draft.name}
        onChange={({ target }) => setDraft({ ...draft, name: target.value })}
      />
      {access.routing && (
        <UsernameFields
          app={app}
          policy={policy}
          draft={draft.username}
          hint={t("provisioning.usernameKept")}
          problems={problems}
          isPending={isPending}
          onChange={(username) => setDraft({ ...draft, username })}
        />
      )}
      {access.display && (
        <>
          <SelectField
            label={t("provisioning.displayName")}
            name="display"
            disabled={isPending}
            options={[
              { value: "same", label: t("provisioning.displaySame") },
              { value: "own", label: t("provisioning.formatPattern") },
            ]}
            value={draft.hasOwnDisplay ? "own" : "same"}
            onChange={({ target }) => setDraft({ ...draft, hasOwnDisplay: target.value === "own" })}
          />
          {draft.hasOwnDisplay && (
            <PatternField
              label={t("provisioning.displayPattern")}
              hint={t("provisioning.patternHintAny")}
              error={problems["shown"]}
              name="shown"
              isPending={isPending}
              value={draft.display}
              onChange={(display) => setDraft({ ...draft, display })}
            />
          )}
          <SelectField
            label={t("provisioning.displayChanged", { app })}
            name="ownership"
            disabled={isPending}
            options={OWNERSHIP.map((value) => ({ value, label: ownership[value] }))}
            value={draft.ownership}
            onChange={({ target }) =>
              setDraft({
                ...draft,
                ownership: OWNERSHIP.find((value) => value === target.value) ?? draft.ownership,
              })
            }
          />
        </>
      )}
    </SaveForm>
  );
}
