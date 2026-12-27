import { useState } from "react";
import { useTranslation } from "react-i18next";
import { findEntry } from "@/api/administration";
import { shortName } from "@/api/entry";
import { saveRule, type AddressPolicy, type Rule, type Source } from "@/api/scimOutbound";
import { UuidDetail } from "@/administration/EntryPage";
import { LinksCard } from "@/administration/LinksCard";
import { NameField } from "@/administration/NameField";
import { AddButton, Row, RowsCard, code } from "@/administration/RowsCard";
import { Button } from "@/components/ui/button";
import { Detail } from "@/entry/DetailsCard";
import { FormCard } from "@/entry/FormCard";
import { isGroup, titleOf as entryTitle } from "@/entry/describe";
import { useSession } from "@/session/SessionGate";
import { AddressDialog } from "./AddressDialog";
import { CommandDialog } from "./CommandDialog";
import { LossDialog } from "./LossDialog";
import { RuleForm } from "./RuleForm";
import { NameProblem, fill, isSame, patternOf, titleOf, uuidOf } from "./describe";
import { useEntries } from "./queries";
import { useOwnershipTexts } from "./texts";
import { useActions, type DestinationState } from "./useActions";

export interface RuleProps {
  state: DestinationState;
  uuid: string;
  rule: Rule;
}

const withoutSource = (rule: Rule, source: Source): Rule => ({
  ...rule,
  sources: rule.sources.filter((other) => !isSame(other, source)),
});

const withoutAddress = (rule: Rule, id: string): Rule => ({
  ...rule,
  aliases: Object.fromEntries(Object.entries(rule.aliases).filter(([other]) => other !== id)),
});

/** What the application gets about the people of a rule. */
export function AccountCard({
  state,
  uuid,
  rule,
  onEditing,
}: RuleProps & { onEditing: (isEditing: boolean) => void }) {
  const { t } = useTranslation();
  const name = shortName(useSession().spn);
  const ownership = useOwnershipTexts();
  const { status, app, isCurrent, isKnown } = state;
  const { access, policy } = status;
  const pattern = patternOf(rule.primary);
  const example = rule.retired ? null : fill(pattern, { name });
  return (
    <FormCard
      title={t("provisioning.account")}
      value={rule}
      isCurrent={isCurrent}
      isKnown={rule.retired || isKnown}
      canEdit={!rule.retired && policy !== null && access.rules}
      fixed={t("entries.fixed")}
      onEditing={onEditing}
    >
      {(edited, close) =>
        edited && policy ? (
          <RuleForm
            state={state}
            uuid={uuid}
            edited={edited}
            rule={rule}
            policy={policy}
            onClose={close}
          />
        ) : (
          <dl>
            <Detail name={t("entries.name")}>{rule.name ?? t("profile.none")}</Detail>
            <Detail name={t("provisioning.usernameIn", { app })}>
              {example !== null && example !== pattern
                ? t("provisioning.patternExample", { pattern, example })
                : pattern}
            </Detail>
            <Detail name={t("provisioning.displayName")}>
              {rule.display_mapping
                ? patternOf(rule.display_mapping)
                : t("provisioning.displaySame")}
            </Detail>
            <Detail name={t("provisioning.displayChanged", { app })}>
              {ownership[rule.display_ownership]}
            </Detail>
            <UuidDetail uuid={uuid} />
          </dl>
        )
      }
    </FormCard>
  );
}

type WhoAction = "add" | Source;

/** The people and groups of a rule. */
export function WhoCard({ state, uuid, rule }: RuleProps) {
  const { t } = useTranslation();
  const { status, app } = state;
  const { access } = status;
  const isAllowed = (action: WhoAction) =>
    action === "add"
      ? access.group || access.assign
      : "Group" in action
        ? access.group
        : access.assign;
  const { action, hasChanged, isOffered, open, close } = useActions(state, isAllowed);
  const entries = useEntries(rule.sources.map(uuidOf));
  const nameOf = (source: Source) => {
    const entry = entries.get(uuidOf(source));
    return entry ? entryTitle(entry) : uuidOf(source);
  };
  return (
    <>
      <LinksCard
        title={t("provisioning.whoGets")}
        description={t("provisioning.whoText")}
        addButton={
          isOffered("add") && <AddButton onClick={() => open("add")}>{t("actions.add")}</AddButton>
        }
        links={rule.sources.map((source) => ({
          reference: { uuid: uuidOf(source), value: uuidOf(source) },
          entry: entries.get(uuidOf(source)) ?? null,
          canRemove: isOffered(source),
        }))}
        subtitle={({ texts }) => (texts.displayname ? texts.name : undefined)}
        hasKinds
        searchLabel={t("provisioning.whoSearch")}
        noMatches={(text) => t("provisioning.whoNoMatches", { text })}
        none={t("provisioning.whoNone")}
        onRemove={({ reference }) => {
          const source = rule.sources.find((other) => uuidOf(other) === reference.uuid);
          if (source) {
            open(source);
          }
        }}
      />
      {action === "add" && (
        <AddWhoDialog
          state={state}
          uuid={uuid}
          rule={rule}
          hasChanged={hasChanged}
          onClose={close}
        />
      )}
      {action !== null && action !== "add" && (
        <LossDialog
          state={state}
          uuid={uuid}
          rule={withoutSource(rule, action)}
          title={t("provisioning.removeWhoTitle", {
            name: nameOf(action),
            rule: titleOf({ ...rule, uuid }),
          })}
          action={t("actions.remove")}
          noLoss={t("provisioning.noLoss", { app })}
          done={t("entries.removed")}
          onClose={close}
        />
      )}
    </>
  );
}

function AddWhoDialog({
  state: { status, app },
  uuid,
  rule,
  hasChanged,
  onClose,
}: RuleProps & { hasChanged: boolean; onClose: () => void }) {
  const { t } = useTranslation();
  const session = useSession();
  const [name, setName] = useState("");
  const { group: hasGroups, assign: hasPeople } = status.access;
  const add = async () => {
    const entry = await findEntry(
      [...(hasPeople ? (["person"] as const) : []), ...(hasGroups ? (["group"] as const) : [])],
      name.trim(),
    );
    if (!entry) {
      throw new NameProblem(t("provisioning.whoUnknown"));
    }
    const source = isGroup(entry) ? { Group: entry.uuid } : { Person: entry.uuid };
    if (rule.sources.some((other) => isSame(other, source))) {
      throw new NameProblem(t("provisioning.whoTaken"));
    }
    await saveRule(status, session.uuid, uuid, { ...rule, sources: [...rule.sources, source] });
  };
  return (
    <CommandDialog
      app={app}
      title={t("provisioning.addWho")}
      description={
        status.enabled
          ? t("provisioning.addWhoText", { app })
          : t("provisioning.addWhoTextOff", { app })
      }
      action={t("actions.add")}
      check={() => ({ name: name.trim() ? null : t("credentials.enterName") })}
      problemsOf={(error) => ({ name: error instanceof NameProblem ? error.text : null })}
      change={add}
      hasChanged={hasChanged}
      refused={t("provisioning.refusedValue")}
      done={t("entries.added")}
      onClose={onClose}
    >
      {({ problems, isPending }) => (
        <NameField
          type={hasGroups && hasPeople ? "personOrGroup" : hasGroups ? "group" : "person"}
          hasDynamic
          exclude={rule.sources.map((source) => ({ uuid: uuidOf(source) }))}
          label={t("entries.name")}
          error={problems["name"]}
          name="name"
          readOnly={isPending}
          value={name}
          onValueChange={setName}
        />
      )}
    </CommandDialog>
  );
}

type AddressAction = "add" | { id: string; isRemoval: boolean };

/** Other addresses of the accounts of a rule, for an application where they are managed here. */
export function AddressesCard({
  state,
  uuid,
  rule,
  policy,
}: RuleProps & { policy: AddressPolicy }) {
  const { t } = useTranslation();
  const { status, app } = state;
  const { access } = status;
  const isAllowed = (action: AddressAction) => {
    const sources = action === "add" ? null : rule.aliases[action.id]?.sources;
    return (
      access.rules &&
      access.routing &&
      (sources ?? []).every((source) => ("Group" in source ? access.group : access.assign))
    );
  };
  const { action, hasChanged, isOffered, open, close } = useActions(state, isAllowed);
  const addresses = Object.entries(rule.aliases).toSorted(([, a], [, b]) =>
    patternOf(a.value).localeCompare(patternOf(b.value)),
  );
  const entries = useEntries(addresses.flatMap(([, { sources }]) => (sources ?? []).map(uuidOf)));
  const whoGets = (sources: Source[] | null) => {
    if (!sources) {
      return t("provisioning.extraForEverybody");
    }
    const [source] = sources;
    const names = sources.map((other) => {
      const entry = entries.get(uuidOf(other));
      return entry ? entryTitle(entry) : uuidOf(other);
    });
    return source && "Group" in source && sources.length === 1
      ? t("provisioning.extraForMembers", { group: names[0] })
      : t("provisioning.extraForSome", { count: sources.length, names: names.join(", ") });
  };
  const chosen = action && action !== "add" ? rule.aliases[action.id] : undefined;
  return (
    <>
      <RowsCard
        title={t("provisioning.extra")}
        description={t("provisioning.extraText", { app })}
        button={
          isOffered("add") && (
            <AddButton onClick={() => open("add")}>{t("provisioning.extraAdd")}</AddButton>
          )
        }
        none={addresses.length === 0 && t("provisioning.extraNone")}
      >
        {addresses.map(([id, { value, required, sources }]) => {
          const pattern = patternOf(value);
          const change = { id, isRemoval: false };
          const texts = [
            whoGets(sources),
            required ? t("provisioning.extraIsRequired") : t("provisioning.extraIsOptional"),
          ];
          return (
            <Row key={id} title={<span className={code}>{pattern}</span>} text={texts.join(" ")}>
              {isOffered(change) && (
                <>
                  <Button
                    variant="ghost"
                    aria-label={t("provisioning.changeNamed", { name: pattern })}
                    onClick={() => open(change)}
                  >
                    {t("actions.change")}
                  </Button>
                  <Button
                    variant="remove"
                    aria-label={t("entries.removeNamed", { name: pattern })}
                    onClick={() => open({ id, isRemoval: true })}
                  >
                    {t("actions.remove")}
                  </Button>
                </>
              )}
            </Row>
          );
        })}
      </RowsCard>
      {(action === "add" || (action && !action.isRemoval && chosen)) && (
        <AddressDialog
          state={state}
          policy={policy}
          rule={rule}
          uuid={uuid}
          before={action !== "add" && chosen ? { id: action.id, alias: chosen } : null}
          whoGets={chosen ? whoGets(chosen.sources) : ""}
          onClose={close}
        />
      )}
      {action && action !== "add" && action.isRemoval && chosen && (
        <RemoveAddressDialog
          state={state}
          uuid={uuid}
          rule={withoutAddress(rule, action.id)}
          address={patternOf(chosen.value)}
          hasChanged={hasChanged}
          onClose={close}
        />
      )}
    </>
  );
}

function RemoveAddressDialog({
  state: { status, app },
  uuid,
  rule,
  address,
  hasChanged,
  onClose,
}: RuleProps & { address: string; hasChanged: boolean; onClose: () => void }) {
  const { t } = useTranslation();
  const session = useSession();
  return (
    <CommandDialog
      app={app}
      title={t("provisioning.removeExtra", { address })}
      description={t("provisioning.removeExtraText", { app })}
      action={t("actions.remove")}
      isDestructive
      change={() => saveRule(status, session.uuid, uuid, rule)}
      hasChanged={hasChanged}
      done={t("entries.removed")}
      onClose={onClose}
    />
  );
}
