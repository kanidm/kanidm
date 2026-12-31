import { Fragment, useState } from "react";
import { useTranslation } from "react-i18next";
import { shortName } from "@/api/entry";
import {
  removeClaimValues,
  setClaimFormat,
  setClaimValues,
  type Claim,
  type ClaimFormat,
  type GroupValues,
} from "@/api/oauth2Clients";
import { ActionDialog } from "@/administration/ActionDialog";
import type { EntryState } from "@/administration/EntryPage";
import { ReferenceLink } from "@/administration/ReferenceLink";
import { AddButton, Row, RowsCard, code } from "@/administration/RowsCard";
import { isUnknown } from "@/administration/membership";
import { useDialog } from "@/administration/useDialog";
import { Field, SelectField } from "@/components/Field";
import { Button } from "@/components/ui/button";
import { canHaveAdfs } from "@/entry/describe";
import { GroupField, useGroupCheck } from "./GroupField";
import { isClaim, isOwnClaim, listOf, valuesIn } from "./values";

/** The server writes these itself in ADFS compatibility mode. */
const ADFS_CLAIMS = ["oid", "tid", "unique_name", "upn"];

/** What to change. Without a claim or group, the user adds one. */
type ClaimDialog =
  | { action: "set"; claim: Claim | null; group: GroupValues | null }
  | { action: "remove"; claim: Claim; group: GroupValues }
  | { action: "format"; claim: Claim };

/** What an application gets about the members of a group, in addition to the scopes. */
export function ClaimsCard({ state }: { state: EntryState }) {
  const { t } = useTranslation();
  const { uuid, client, canSee, canChange } = state.entry;
  const { claims } = client;
  const formats = useFormats();
  const { dialog, isOffered, open, close } = useDialog<ClaimDialog>(
    state,
    canChange("oauth2_rs_claim_map"),
    t("clients.denied"),
  );
  return (
    <>
      <RowsCard
        title={t("clients.claims")}
        description={t("clients.claimsText")}
        button={
          isOffered && (
            <AddButton onClick={() => open({ action: "set", claim: null, group: null })}>
              {t("clients.addClaim")}
            </AddButton>
          )
        }
        none={
          claims.length === 0 &&
          (canSee("oauth2_rs_claim_map") ? t("clients.noClaims") : t("entries.hidden"))
        }
      >
        {claims.map((claim) => (
          <Fragment key={claim.name}>
            <Row
              className="bg-secondary"
              title={<span className={code}>{claim.name}</span>}
              text={formats[claim.format]}
            >
              {isOffered && (
                <>
                  <Button
                    variant="ghost"
                    aria-label={t("clients.addGroupTo", { claim: claim.name })}
                    onClick={() => open({ action: "set", claim, group: null })}
                  >
                    {t("clients.addGroup")}
                  </Button>
                  <Button
                    variant="ghost"
                    aria-label={t("clients.formatOf", { claim: claim.name })}
                    onClick={() => open({ action: "format", claim })}
                  >
                    {t("clients.format")}
                  </Button>
                </>
              )}
            </Row>
            {claim.groups.map((group) => {
              const label = { group: shortName(group.group.value), claim: claim.name };
              return (
                <Row
                  key={group.group.uuid}
                  title={<ReferenceLink reference={group.group} />}
                  text={<span className={code}>{listOf(group.values)}</span>}
                >
                  {isOffered && (
                    <>
                      <Button
                        variant="ghost"
                        aria-label={t("clients.changeValues", label)}
                        onClick={() => open({ action: "set", claim, group })}
                      >
                        {t("actions.change")}
                      </Button>
                      <Button
                        variant="remove"
                        aria-label={t("clients.removeValues", label)}
                        onClick={() => open({ action: "remove", claim, group })}
                      >
                        {t("actions.remove")}
                      </Button>
                    </>
                  )}
                </Row>
              );
            })}
          </Fragment>
        ))}
      </RowsCard>
      {dialog?.action === "set" && (
        <SetValuesDialog
          uuid={uuid}
          claims={claims}
          claim={dialog.claim}
          group={dialog.group}
          isAdfs={canHaveAdfs(state.entry)}
          onClose={close}
        />
      )}
      {dialog?.action === "format" && (
        <FormatDialog uuid={uuid} claim={dialog.claim} onClose={close} />
      )}
      {dialog?.action === "remove" && (
        <ActionDialog
          title={t("clients.removeTitle", { name: shortName(dialog.group.group.value) })}
          description={[
            t("clients.removeValuesText", { claim: dialog.claim.name }),
            dialog.claim.groups.length === 1 && t("clients.removeClaimText"),
          ]
            .filter(Boolean)
            .join(" ")}
          action={t("actions.remove")}
          isDestructive
          change={() => removeClaimValues(uuid, dialog.claim.name, dialog.group.group.uuid)}
          done={t("entries.removed")}
          refused={t("clients.refused")}
          onClose={close}
        />
      )}
    </>
  );
}

function SetValuesDialog({
  uuid,
  claims,
  claim,
  group: current,
  isAdfs,
  onClose,
}: {
  uuid: string;
  claims: Claim[];
  claim: Claim | null;
  group: GroupValues | null;
  isAdfs: boolean;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const [newName, setNewName] = useState("");
  const [group, setGroup] = useState("");
  const [text, setText] = useState(() => listOf(current?.values ?? []));
  const [format, setFormat] = useState<ClaimFormat>("array");
  const used = claim?.groups.map((other) => other.group) ?? [];
  const checkGroup = useGroupCheck(used);
  const name = claim?.name ?? newName.trim();
  const values = valuesIn(text);

  const checkName = () => {
    if (!name) {
      return t("credentials.enterName");
    }
    if (!isClaim(name)) {
      return t("clients.invalidClaim");
    }
    if (isOwnClaim(name)) {
      return t("clients.ownClaim");
    }
    return claims.some((other) => other.name === name) ? t("clients.claimUsed") : null;
  };
  const checkValues = () => {
    if (values.length === 0) {
      return t("clients.enterValue");
    }
    return values.every(isClaim) ? null : t("clients.invalidValue");
  };
  const texts = () => {
    if (current) {
      return {
        title: t("clients.changeNamed", { name: shortName(current.group.value) }),
        text: t("clients.changeValuesText", { claim: name }),
      };
    }
    return claim
      ? { title: t("clients.addGroupTitle", { claim: name }), text: t("clients.addGroupToText") }
      : { title: t("clients.addClaimTitle"), text: t("clients.addClaimText") };
  };
  const { title, text: description } = texts();
  return (
    <ActionDialog
      title={title}
      description={description}
      action={current ? t("actions.save") : t("actions.add")}
      change={async () => {
        if (!claim) {
          // Without a group, no application or page shows the claim. This is first, so that an
          // application never gets it in another format.
          await setClaimFormat(uuid, name, format);
        }
        await setClaimValues(uuid, name, current?.group.uuid ?? group.trim(), values);
      }}
      done={current ? t("profile.saved") : t("entries.added")}
      refused={t("clients.refused")}
      check={() => ({
        name: claim ? null : checkName(),
        group: current ? null : checkGroup(group.trim()),
        values: checkValues(),
      })}
      problemsOf={(error) => ({
        group: !current && isUnknown(error) ? t("groups.unknown") : null,
      })}
      onClose={onClose}
    >
      {({ problems, isPending }) => {
        const input = {
          autoComplete: "off",
          autoCapitalize: "none",
          spellCheck: false,
          readOnly: isPending,
        };
        return (
          <>
            {!claim && (
              <Field
                {...input}
                label={t("clients.claim")}
                hint={t("clients.claimHint")}
                error={problems["name"]}
                name="claim"
                value={newName}
                onChange={(event) => setNewName(event.target.value)}
              />
            )}
            {!current && (
              <GroupField
                used={used}
                error={problems["group"]}
                readOnly={isPending}
                value={group}
                onValueChange={setGroup}
              />
            )}
            <Field
              {...input}
              label={t("clients.values")}
              hint={
                isAdfs && ADFS_CLAIMS.includes(name) ? t("adfs.upnHint") : t("clients.valuesHint")
              }
              error={problems["values"]}
              name="values"
              value={text}
              onChange={(event) => setText(event.target.value)}
            />
            {!claim && <FormatField value={format} disabled={isPending} onChange={setFormat} />}
          </>
        );
      }}
    </ActionDialog>
  );
}

function FormatDialog({
  uuid,
  claim,
  onClose,
}: {
  uuid: string;
  claim: Claim;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const [format, setFormat] = useState(claim.format);
  return (
    <ActionDialog
      title={t("clients.formatOf", { claim: claim.name })}
      description={t("clients.formatText")}
      action={t("actions.save")}
      change={() => setClaimFormat(uuid, claim.name, format)}
      done={t("profile.saved")}
      refused={t("clients.refused")}
      onClose={onClose}
    >
      {({ isPending }) => <FormatField value={format} disabled={isPending} onChange={setFormat} />}
    </ActionDialog>
  );
}

const FORMATS = ["array", "csv", "ssv"] as const satisfies ClaimFormat[];

function useFormats(): Record<ClaimFormat, string> {
  const { t } = useTranslation();
  return {
    array: t("clients.formatArray"),
    csv: t("clients.formatCommas"),
    ssv: t("clients.formatSpaces"),
  };
}

function FormatField({
  value,
  disabled,
  onChange,
}: {
  value: ClaimFormat;
  disabled: boolean;
  onChange: (format: ClaimFormat) => void;
}) {
  const { t } = useTranslation();
  const formats = useFormats();
  return (
    <SelectField
      label={t("clients.format")}
      hint={t("clients.formatHint")}
      name="format"
      disabled={disabled}
      options={FORMATS.map((format) => ({ value: format, label: formats[format] }))}
      value={value}
      onChange={({ target }) =>
        onChange(FORMATS.find((format) => format === target.value) ?? value)
      }
    />
  );
}
