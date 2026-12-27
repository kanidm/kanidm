import { useId, useState } from "react";
import { useTranslation } from "react-i18next";
import { findEntry } from "@/api/administration";
import { saveRule, type AddressPolicy, type Alias, type Rule } from "@/api/scimOutbound";
import { NameField } from "@/administration/NameField";
import { SelectField } from "@/components/Field";
import { titleOf as entryTitle } from "@/entry/describe";
import { InfoNote } from "@/layout/Note";
import { useSession } from "@/session/SessionGate";
import { CommandDialog } from "./CommandDialog";
import { PatternField } from "./UsernameFields";
import { NameProblem, hasUuid, mappingOf, patternOf, uuidAddressExample } from "./describe";
import { useEntries } from "./queries";
import { useMissingTexts, usePatternCheck } from "./texts";
import { useHasChanged, type DestinationState } from "./useActions";

/** A choice that was made somewhere else, and has more than one group or a person in it, is kept. */
const WHO = ["everybody", "members", "kept"] as const;

/** Adds an extra address to the accounts of a rule, or changes one. */
export function AddressDialog({
  state: { status, app },
  policy,
  rule,
  uuid,
  before,
  whoGets: whoGot,
  onClose,
}: {
  state: DestinationState;
  policy: AddressPolicy;
  rule: Rule;
  uuid: string;
  /** The address to change, if it is not a new one. */
  before: { id: string; alias: Alias } | null;
  /** Who gets the address to change, in words. */
  whoGets: string;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const session = useSession();
  const missing = useMissingTexts();
  const checkPattern = usePatternCheck(policy);
  const [id] = useState(() => before?.id ?? crypto.randomUUID());
  const sources = before?.alias.sources ?? null;
  const [source] = sources ?? [];
  const onlyGroup = sources?.length === 1 && source && "Group" in source ? source.Group : null;
  const [address, setAddress] = useState(before ? patternOf(before.alias.value) : "");
  const example = uuidAddressExample(address, policy);
  const aboutId = useId();
  const [who, setWho] = useState<(typeof WHO)[number]>(
    onlyGroup ? "members" : sources ? "kept" : "everybody",
  );
  const known = useEntries(onlyGroup ? [onlyGroup] : []).get(onlyGroup ?? "");
  // Null until the user changes it.
  const [enteredGroup, setGroup] = useState<string | null>(null);
  const group = enteredGroup ?? (known ? entryTitle(known) : (onlyGroup ?? ""));
  const [isRequired, setIsRequired] = useState(before?.alias.required ?? false);
  const whoGets = async () => {
    if (who === "everybody") {
      return null;
    }
    if (who === "kept" || (enteredGroup === null && onlyGroup)) {
      return sources;
    }
    const found = await findEntry(["group"], group.trim());
    if (!found) {
      throw new NameProblem(t("groups.unknown"));
    }
    return [{ Group: found.uuid }];
  };
  const save = async () => {
    const alias: Alias = {
      value: mappingOf(address, before?.alias.value),
      required: isRequired,
      sources: await whoGets(),
    };
    const next = { ...rule, aliases: { ...rule.aliases, [id]: alias } };
    return saveRule(status, session.uuid, uuid, next);
  };
  const hasChanged = useHasChanged(before && JSON.stringify(before.alias));
  // An answer was lost. Trying again would undo what somebody has changed about it since.
  const isThere = !before && rule.aliases[id] !== undefined;
  return (
    <CommandDialog
      app={app}
      title={before ? t("provisioning.changeExtra") : t("provisioning.addExtra")}
      description={before ? t("provisioning.changeExtraText") : ""}
      action={before ? t("actions.save") : t("actions.add")}
      check={() => ({
        address: checkPattern(address, "address"),
        group: who === "members" && !group.trim() ? t("credentials.enterName") : null,
      })}
      problemsOf={(error) => ({ group: error instanceof NameProblem ? error.text : null })}
      change={save}
      // The fields still have what was there before, such as who gets the address.
      hasChanged={hasChanged || isThere}
      refused={t("provisioning.refusedValue")}
      done={before ? t("profile.saved") : t("entries.added")}
      onClose={onClose}
    >
      {({ problems, isPending }) => (
        <>
          <div>
            <PatternField
              label={t("provisioning.address")}
              hint={t("provisioning.patternHintAddress")}
              error={problems["address"]}
              name="address"
              describedBy={aboutId}
              hasUuid
              isPending={isPending}
              value={address}
              onChange={setAddress}
            />
            <div id={aboutId}>
              {example !== null && (
                <p className="pt-3 text-sm wrap-anywhere text-muted-foreground">
                  {t("provisioning.patternUuidExample", { address: example })}
                </p>
              )}
              {/* It appears while the user types, or when they insert the value. */}
              <div aria-live="polite">
                {hasUuid(address) && (
                  <div className="pt-3">
                    <InfoNote>{t("provisioning.patternUuidNote", { app })}</InfoNote>
                  </div>
                )}
              </div>
            </div>
          </div>
          <SelectField
            label={t("provisioning.extraWho")}
            hint={who === "kept" ? whoGot : ""}
            name="who"
            disabled={isPending}
            options={[
              { value: "everybody", label: t("provisioning.extraEverybody") },
              { value: "members", label: t("provisioning.extraMembers") },
              ...(sources && !onlyGroup
                ? [{ value: "kept", label: t("provisioning.extraSome", { count: sources.length }) }]
                : []),
            ]}
            value={who}
            onChange={({ target }) =>
              setWho(WHO.find((value) => value === target.value) ?? "everybody")
            }
          />
          {who === "members" && (
            <NameField
              type="group"
              hasDynamic
              label={t("groups.kind")}
              error={problems["group"]}
              name="group"
              readOnly={isPending}
              value={group}
              onValueChange={setGroup}
            />
          )}
          <SelectField
            label={t("provisioning.extraMissing")}
            name="missing"
            disabled={isPending}
            options={[
              { value: "no", label: missing.optional },
              { value: "yes", label: missing.required },
            ]}
            value={isRequired ? "yes" : "no"}
            onChange={({ target }) => setIsRequired(target.value === "yes")}
          />
        </>
      )}
    </CommandDialog>
  );
}
