import { useMutation } from "@tanstack/react-query";
import { useState, type SubmitEvent } from "react";
import { useTranslation } from "react-i18next";
import { findEntry } from "@/api/administration";
import type { Entry } from "@/api/entry";
import { WriterError, explain, operate, type Explanation, type Source } from "@/api/scimOutbound";
import { NameField } from "@/administration/NameField";
import { PageDialog } from "@/components/PageDialog";
import { Button } from "@/components/ui/button";
import { DialogActions } from "@/components/ui/dialog";
import { titleOf as entryTitle } from "@/entry/describe";
import { ErrorNote, Note } from "@/layout/Note";
import { ListedRows, accountName } from "./PeopleList";
import { canOperate, titleOf, uuidOf, heldAccounts } from "./describe";
import { useEntries } from "./queries";
import { useAccountText } from "./texts";
import { useOperation, type DestinationState } from "./useActions";

interface Answer {
  person: Entry;
  /** Null if the user can't see enough. */
  accounts: Explanation[] | null;
}

/** Says which accounts somebody gets, and why. This changes nothing. */
export function CheckPersonDialog({
  state,
  onClose,
}: {
  state: DestinationState;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const { status, app } = state;
  const [name, setName] = useState("");
  const [problem, setProblem] = useState<string | null>(null);
  const { data, error, isPending, mutate } = useMutation({
    mutationFn: async (text: string): Promise<Answer | null> => {
      const person = await findEntry(["person"], text);
      return person && { person, accounts: await explain(status.destination, person.uuid) };
    },
    onSuccess: (answer) => setProblem(answer ? null : t("provisioning.nobodyFound")),
    gcTime: 0,
  });
  if (data) {
    return <Accounts state={state} answer={data} onClose={onClose} />;
  }
  const submit = (event: SubmitEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!name.trim()) {
      setProblem(t("credentials.enterName"));
    } else if (!isPending) {
      setProblem(null);
      mutate(name.trim());
    }
  };
  return (
    <PageDialog
      title={t("provisioning.checkPerson")}
      description={t("provisioning.checkPersonText", { app })}
      onClose={onClose}
    >
      {error && <ErrorNote error={error} />}
      <form noValidate onSubmit={submit} className="flex flex-col gap-4">
        <NameField
          type="person"
          label={t("provisioning.person")}
          error={problem}
          name="name"
          readOnly={isPending}
          value={name}
          onValueChange={setName}
        />
        <DialogActions>
          <Button variant="outline" onClick={onClose}>
            {t("actions.cancel")}
          </Button>
          <Button type="submit" focusableWhenDisabled disabled={isPending}>
            {t("provisioning.check")}
          </Button>
        </DialogActions>
      </form>
    </PageDialog>
  );
}

function Accounts({
  state,
  answer: { person, accounts },
  onClose,
}: {
  state: DestinationState;
  answer: Answer;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const { status, details, app, isKnown } = state;
  // The answer is about this one.
  const [revision] = useState(status.revision);
  const hasChanged = status.revision !== revision;
  const name = entryTitle(person);
  const accountText = useAccountText(app);
  const badges = {
    attention: { children: t("provisioning.attention"), tone: "destructive" },
    waiting: { children: t("provisioning.badgeWaiting"), tone: "neutral" },
    done: { children: t("provisioning.badgeUpToDate"), tone: "success" },
  } as const;
  const groups = useEntries(
    (accounts ?? []).flatMap(({ paths }) => paths.flatMap((path) => groupOf(path) ?? [])),
  );
  const waiting = heldAccounts(details);
  const found = (accounts ?? []).flatMap((account) => {
    const text = accountText(
      account,
      waiting.find(({ assignment }) => assignment === account.assignment),
    );
    return text ? [{ account, ...text }] : [];
  });
  const { start, isPending } = useOperation(
    state,
    status.access.retry,
    async (rules: string[]) => {
      let held: WriterError | null = null;
      for (const rule of rules) {
        // The writer does one thing at a time.
        try {
          await operate(status, "retry", {
            revision,
            person: person.uuid,
            rule,
          });
        } catch (error) {
          // This is only about one account, and the others can still be updated.
          if (!(error instanceof WriterError && error.reason === "held")) {
            throw error;
          }
          held = error;
        }
      }
      if (held) {
        throw held;
      }
    },
    () => t("provisioning.checked", { name }),
    onClose,
  );
  const reason = (paths: Source[]) => {
    if (paths.some((path) => "Person" in path)) {
      return t("provisioning.becauseDirect");
    }
    const [path] = paths;
    const group = path && groups.get(uuidOf(path));
    return (
      path && t("provisioning.becauseGroup", { group: group ? entryTitle(group) : uuidOf(path) })
    );
  };
  const describe =
    accounts === null
      ? t("provisioning.checkHidden")
      : found.length === 0
        ? t("provisioning.noAccount")
        : undefined;
  return (
    <PageDialog
      step="result"
      title={t("provisioning.checkedTitle", { name, app })}
      description={describe}
      onClose={onClose}
    >
      {hasChanged && <Note>{t("provisioning.changedMeanwhile")}</Note>}
      <ListedRows
        title={t("provisioning.accounts", { count: found.length })}
        rows={found.map(({ account, state: badge, text }) => {
          const rule = status.rules?.[account.rule];
          const { primary_difference: renamed } = account;
          return {
            key: account.assignment,
            // An account keeps the username that it got, and the answer only says whether that is
            // still the one of the rule for somebody who qualifies.
            title:
              (renamed === null && account.eligibility === "Assigned"
                ? accountName(rule, person)
                : undefined) ?? name,
            text: [
              t("provisioning.byRule", { rule: titleOf({ ...rule, uuid: account.rule }) }),
              reason(account.paths),
              text,
              renamed !== null && t("provisioning.keepsUsername", { username: renamed }),
            ]
              .filter(Boolean)
              .join(" "),
            badge: badges[badge],
          };
        })}
      />
      <DialogActions>
        {found.length > 0 &&
          !hasChanged &&
          canOperate(status) &&
          (!isKnown || status.access.retry) && (
            <Button
              variant="outline"
              focusableWhenDisabled
              disabled={isPending}
              onClick={() => start(found.map(({ account }) => account.rule))}
            >
              {t("provisioning.updateNow")}
            </Button>
          )}
        <Button data-main-action onClick={onClose}>
          {t("actions.close")}
        </Button>
      </DialogActions>
    </PageDialog>
  );
}

const groupOf = (source: Source) => ("Group" in source ? source.Group : undefined);
