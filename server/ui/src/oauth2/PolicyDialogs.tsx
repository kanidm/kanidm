import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type ComponentProps } from "react";
import { useTranslation } from "react-i18next";
import { ActionDialog } from "@/administration/ActionDialog";
import { NameField } from "@/administration/NameField";
import { useKind } from "@/administration/kinds";
import type { DialogState } from "@/administration/useDialog";
import {
  applyRegistrationPolicy,
  type DynamicProfile,
  type PolicyCommand,
  type RegistrationStatus,
} from "@/api/dynamicRegistration";
import { ApiError } from "@/api/request";
import { CheckList } from "@/components/CheckList";
import { titleOf } from "@/entry/describe";
import { listQuery } from "@/entry/queries";
import { Note } from "@/layout/Note";
import { ScopeFields, USUAL_SCOPES, useScopes } from "./ScopeFields";
import {
  SessionCheckError,
  isChanged,
  isUnconfirmed,
  useConfirmSession,
} from "./registrationChange";
import { EligibilityError, resolveEligible } from "./registrationEligibility";
import { forgetRegistration, refreshRegistration } from "./registrationQueries";

export type Policy = NonNullable<RegistrationStatus["policy"]>;

/** Each has the settings as they were when the user chose this. */
export type PolicyDialog =
  | { action: "turnOn" }
  | { action: "turnOff"; generations: string[] }
  | { action: "scopes"; policy: Policy }
  | { action: "allow"; policy: Policy }
  | { action: "remove"; policy: Policy; uuid: string };

interface Props<Dialog = object> {
  client: string;
  /** What to call the client. */
  name: string;
  dialog: Dialog;
  onClose: () => void;
}

/** The dialogs that change whether and how apps can connect themselves. */
export function PolicyDialogs({
  client,
  name,
  dialog,
  close,
}: Pick<Props, "client" | "name"> & Pick<DialogState<PolicyDialog>, "dialog" | "close">) {
  const props = { client, name, onClose: close };
  switch (dialog?.action) {
    case "turnOn":
      return <TurnOnDialog {...props} />;
    case "turnOff":
      return <TurnOffDialog {...props} dialog={dialog} />;
    case "scopes":
      return <ScopesDialog {...props} dialog={dialog} />;
    case "allow":
      return <AllowDialog {...props} dialog={dialog} />;
    case "remove":
      return <RemoveDialog {...props} dialog={dialog} />;
    case undefined:
      return null;
  }
}

type DialogOf<Action> = Extract<PolicyDialog, { action: Action }>;

/** Only some of several changes were confirmed. */
class PartlyDoneError extends Error {
  override name = "PartlyDoneError";
}

/** Returns a function that makes a change, unless somebody else has signed in meanwhile. */
function useApply(client: string) {
  const confirm = useConfirmSession();
  return async (command: PolicyCommand): Promise<void> => {
    await confirm();
    await applyRegistrationPolicy(client, command);
  };
}

/**
 * A dialog that makes one of these changes. If the server has other settings than the user saw, or
 * nobody knows whether the change was made, they have to look at the page again before another attempt.
 */
function CommandDialog({
  client,
  change,
  unconfirmed,
  onClose,
  children,
  ...dialog
}: Pick<Props, "client" | "onClose"> & {
  unconfirmed: string;
} & Omit<ComponentProps<typeof ActionDialog<void>>, "refused" | "explain" | "isReady" | "onDone">) {
  const { t } = useTranslation();
  const queries = useQueryClient();
  const [failure, setFailure] = useState<Error | null>(null);
  const isOver =
    failure !== null &&
    (failure instanceof PartlyDoneError || isUnconfirmed(failure) || isChanged(failure));
  return (
    <ActionDialog
      {...dialog}
      isReady={isOver ? "never" : true}
      refused={t("clients.refused")}
      unconfirmed={unconfirmed}
      explain={(error) => {
        if (error instanceof PartlyDoneError) {
          return t("connectedApps.partlyDone");
        }
        if (error instanceof SessionCheckError) {
          return t("connectedApps.notSent");
        }
        return isChanged(error) ? t("connectedApps.changed") : null;
      }}
      change={async () => {
        try {
          await change();
        } catch (error) {
          if (error instanceof Error) {
            setFailure(error);
          }
          const isUnknown =
            error instanceof PartlyDoneError || (error instanceof Error && isUnconfirmed(error));
          // Nobody should decide with settings that this can have changed.
          void (isUnknown ? forgetRegistration : refreshRegistration)(queries, client);
          throw error;
        }
      }}
      onDone={async () => {
        await refreshRegistration(queries, client);
        onClose();
      }}
      onClose={onClose}
    >
      {({ problems, isPending }) => (
        <>
          {/* `ActionDialog` says this itself if there was no answer. */}
          {failure instanceof ApiError && isUnconfirmed(failure) && <Note>{unconfirmed}</Note>}
          {children?.({ problems, isPending: isPending || isOver })}
        </>
      )}
    </ActionDialog>
  );
}

function TurnOnDialog({ client, name, onClose }: Omit<Props, "dialog">) {
  const { t } = useTranslation();
  const apply = useApply(client);
  const { scopes, check, fields } = useScopes(USUAL_SCOPES);
  const [profiles, setProfiles] = useState<DynamicProfile[]>(["interactive"]);
  return (
    <CommandDialog
      client={client}
      title={t("connectedApps.turnOnTitle")}
      description={t("connectedApps.turnOnText", { name })}
      action={t("connectedApps.turnOn")}
      change={() => apply({ enable: { scopes, allowed_profiles: profiles, eligible: [] } })}
      check={() => ({
        scopes: check(),
        profiles: profiles.length > 0 ? null : t("connectedApps.chooseDuration"),
      })}
      done={t("connectedApps.turnedOn")}
      unconfirmed={t("connectedApps.turnOnUnconfirmed")}
      onClose={onClose}
    >
      {({ problems, isPending }) => (
        <>
          <AppScopeFields
            name={name}
            fields={fields}
            error={problems["scopes"]}
            isPending={isPending}
          />
          <CheckList<DynamicProfile>
            legend={t("connectedApps.duration")}
            options={[
              { value: "interactive", label: t("connectedApps.chooseShort") },
              { value: "background_dpop", label: t("connectedApps.chooseLong") },
            ]}
            checked={profiles}
            onChange={setProfiles}
            hint={t("connectedApps.durationHint")}
            error={problems["profiles"]}
            disabled={isPending}
          />
        </>
      )}
    </CommandDialog>
  );
}

function AppScopeFields({
  name,
  ...props
}: { name: string } & Pick<ComponentProps<typeof ScopeFields>, "fields" | "error" | "isPending">) {
  const { t } = useTranslation();
  return (
    <ScopeFields
      legend={t("connectedApps.scopesLegend")}
      otherHint={t("connectedApps.otherScopesHint", { name })}
      {...props}
    />
  );
}

function ScopesDialog({ client, name, dialog: { policy }, onClose }: Props<DialogOf<"scopes">>) {
  const { t } = useTranslation();
  const apply = useApply(client);
  const { scopes, check, fields } = useScopes(policy.scopes);
  const { generation, revision } = policy;
  return (
    <CommandDialog
      client={client}
      title={t("connectedApps.scopes")}
      description={t("connectedApps.scopesText")}
      action={t("actions.save")}
      change={() => apply({ set_scopes: { generation, revision, scopes } })}
      check={() => ({ scopes: check() })}
      done={t("profile.saved")}
      unconfirmed={t("connectedApps.saveUnconfirmed")}
      onClose={onClose}
    >
      {({ problems, isPending }) => (
        <AppScopeFields
          name={name}
          fields={fields}
          error={problems["scopes"]}
          isPending={isPending}
        />
      )}
    </CommandDialog>
  );
}

function AllowDialog({ client, name, dialog: { policy }, onClose }: Props<DialogOf<"allow">>) {
  const { t } = useTranslation();
  const apply = useApply(client);
  const [text, setText] = useState("");
  const { generation, revision, eligible } = policy;
  const problems = {
    missing: t("connectedApps.whoMissing"),
    ambiguous: t("connectedApps.whoAmbiguous"),
    unavailable: t("connectedApps.whoUnavailable"),
    used: t("connectedApps.whoUsed"),
  };
  return (
    <CommandDialog
      client={client}
      title={t("connectedApps.allowTitle")}
      description={t("connectedApps.allowText", { name })}
      action={t("clients.allow")}
      change={async () => {
        const typed = text.trim();
        const uuid = await resolveEligible(typed, AbortSignal.timeout(15_000));
        if (eligible.includes(uuid)) {
          throw new EligibilityError("used", typed);
        }
        await apply({ update_eligible: { generation, revision, add: [uuid], remove: [] } });
      }}
      check={() => ({ who: text.trim() ? null : t("credentials.enterName") })}
      problemsOf={(error) => ({
        who: error instanceof EligibilityError ? problems[error.reason] : null,
      })}
      done={t("clients.allowed")}
      unconfirmed={t("connectedApps.saveUnconfirmed")}
      onClose={onClose}
    >
      {({ problems: { who }, isPending }) => (
        <NameField
          type="personOrGroup"
          name="who"
          label={t("entries.name")}
          hasDynamic
          exclude={eligible.map((uuid) => ({ uuid }))}
          value={text}
          onValueChange={setText}
          readOnly={isPending}
          error={who}
        />
      )}
    </CommandDialog>
  );
}

function RemoveDialog({
  client,
  name,
  dialog: { policy, uuid },
  onClose,
}: Props<DialogOf<"remove">>) {
  const { t } = useTranslation();
  const kindOf = useKind();
  // The list behind this asks for the same.
  const { data } = useQuery(listQuery("any", { filter: `uuid eq "${uuid}"` }));
  // The dialog keeps who it is about, also if the user can't see them any more by then.
  const [entry, setEntry] = useState(data?.entries[0]);
  if (!entry && data?.entries[0]) {
    setEntry(data.entries[0]);
  }
  const isGroup = Boolean(entry && kindOf(entry));
  const apply = useApply(client);
  const { generation, revision } = policy;
  return (
    <CommandDialog
      client={client}
      title={t("clients.removeTitle", { name: entry ? titleOf(entry) : uuid })}
      description={
        isGroup
          ? t("connectedApps.removeGroupText", { name })
          : t("connectedApps.removePersonText", { name })
      }
      action={t("actions.remove")}
      isDestructive
      change={() => apply({ update_eligible: { generation, revision, add: [], remove: [uuid] } })}
      done={t("entries.removed")}
      unconfirmed={t("connectedApps.saveUnconfirmed")}
      onClose={onClose}
    />
  );
}

function TurnOffDialog({
  client,
  name,
  dialog: { generations },
  onClose,
}: Props<DialogOf<"turnOff">>) {
  const { t } = useTranslation();
  const apply = useApply(client);
  const turnOff = async () => {
    // Usually this is only one. The server only turns off one at a time.
    for (const [index, generation] of generations.entries()) {
      try {
        await apply({ disable: { generation } });
      } catch (error) {
        throw index > 0 ? new PartlyDoneError("Not all were turned off", { cause: error }) : error;
      }
    }
  };
  return (
    <CommandDialog
      client={client}
      title={
        generations.length > 1
          ? t("connectedApps.turnOffAllTitle")
          : t("connectedApps.turnOffTitle")
      }
      description={t("connectedApps.turnOffText", { name })}
      action={t("connectedApps.turnOff")}
      isDestructive
      change={turnOff}
      done={t("connectedApps.turnedOff")}
      unconfirmed={t("connectedApps.turnOffUnconfirmed")}
      onClose={onClose}
    />
  );
}
