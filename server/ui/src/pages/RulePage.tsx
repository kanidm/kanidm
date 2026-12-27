import { useQuery } from "@tanstack/react-query";
import { Link, useParams } from "@tanstack/react-router";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { change, saveRule, type Rule, type Source } from "@/api/scimOutbound";
import { parseUuid } from "@/api/uuid";
import { PageHeader } from "@/administration/PageHeader";
import { Badge } from "@/components/Badge";
import { Button } from "@/components/ui/button";
import { InfoNote } from "@/layout/Note";
import { CommandDialog } from "@/provisioning/CommandDialog";
import { DestinationGate, Missing } from "@/provisioning/DestinationGate";
import { LossDialog } from "@/provisioning/LossDialog";
import { AccountCard, AddressesCard, WhoCard, type RuleProps } from "@/provisioning/RuleCards";
import { titleOf } from "@/provisioning/describe";
import { statusQuery } from "@/provisioning/queries";
import { useActions } from "@/provisioning/useActions";
import { useSession } from "@/session/SessionGate";

const ROUTE = "/session/provisioning/$id/rules/$rule";

/** One rule about who gets an account in an application. */
export function RulePage() {
  const { t } = useTranslation();
  const { id, rule: ruleId } = useParams({ from: ROUTE });
  const uuid = parseUuid(ruleId)?.toLowerCase();
  return (
    <DestinationGate key={`${id} ${ruleId}`} id={id}>
      {(state) => {
        const rule = uuid && state.status.rules?.[uuid];
        return rule ? (
          <RuleDetails state={state} uuid={uuid} rule={rule} />
        ) : (
          <Missing title={t("provisioning.ruleMissing")} />
        );
      }}
    </DestinationGate>
  );
}

const sourcesOf = (rule: Rule): Source[] => [
  ...rule.sources,
  ...Object.values(rule.aliases).flatMap(({ sources }) => sources ?? []),
];

type RuleAction = "retire" | "approve" | "clear";

function RuleDetails({ state, uuid, rule }: RuleProps) {
  const { t } = useTranslation();
  const { status, app } = state;
  const { policy, access } = status;
  const title = titleOf({ ...rule, uuid });
  const sources = sourcesOf(rule);
  const canUseAll = sources.every((source) => ("Group" in source ? access.group : access.assign));
  const isAllowed = (action: RuleAction) =>
    access.rules &&
    {
      retire: true,
      approve: access.routing && access.display && canUseAll,
      clear: canUseAll && (sources.length === rule.sources.length || access.routing),
    }[action];
  const { action, hasChanged, isOffered, open, close } = useActions(state, isAllowed);
  const retired: Rule = { ...rule, retired: true };
  // The form doesn't show what the rule sends now.
  const [isEditing, setIsEditing] = useState(false);
  return (
    <>
      <PageHeader
        title={title}
        subtitle={t("provisioning.ruleFor", { app })}
        badge={rule.retired && <Badge>{t("provisioning.retired")}</Badge>}
      >
        {rule.retired && sources.length > 0 && isOffered("clear") && (
          <Button variant="outline" onClick={() => open("clear")}>
            {t("provisioning.clearRule")}
          </Button>
        )}
        {!rule.retired && !isEditing && isOffered("approve") && (
          <Button variant="outline" onClick={() => open("approve")}>
            {t("provisioning.approve")}
          </Button>
        )}
        {!rule.retired && isOffered("retire") && (
          <Button variant="outline" className="text-destructive" onClick={() => open("retire")}>
            {t("provisioning.retire")}
          </Button>
        )}
      </PageHeader>
      {rule.retired && <InfoNote>{t("provisioning.retiredNote")}</InfoNote>}
      <AccountCard state={state} uuid={uuid} rule={rule} onEditing={setIsEditing} />
      {!rule.retired && (
        <>
          <WhoCard state={state} uuid={uuid} rule={rule} />
          {policy?.email_mode === "managed_aliases" && (
            <AddressesCard state={state} uuid={uuid} rule={rule} policy={policy} />
          )}
        </>
      )}
      {action === "approve" && (
        <ApproveDialog
          state={state}
          uuid={uuid}
          title={title}
          hasChanged={hasChanged}
          onClose={close}
        />
      )}
      {action === "clear" && (
        <ClearDialog
          state={state}
          uuid={uuid}
          rule={rule}
          title={title}
          hasChanged={hasChanged}
          onClose={close}
        />
      )}
      {action === "retire" && (
        <LossDialog
          state={state}
          uuid={uuid}
          rule={retired}
          title={t("provisioning.retireTitle", { name: title })}
          action={t("provisioning.retire")}
          noLoss={t("provisioning.noLoss", { app })}
          more={t("provisioning.retireText")}
          done={t("provisioning.retired")}
          onClose={close}
        />
      )}
    </>
  );
}

type DialogProps = RuleProps & { title: string; hasChanged: boolean; onClose: () => void };

/** An approval only counts for as long as whoever gave it could give it again. */
function ApproveDialog({
  state: { status, app },
  uuid,
  title,
  hasChanged,
  onClose,
}: Omit<DialogProps, "rule">) {
  const { t } = useTranslation();
  const { revision } = status;
  return (
    <CommandDialog
      app={app}
      title={t("provisioning.approveTitle", { name: title })}
      description={t("provisioning.approveText", { app })}
      action={t("provisioning.approve")}
      change={() => change(status, { reapprove: { revision, rule: uuid } })}
      hasChanged={hasChanged}
      refused={t("provisioning.refusedValue")}
      done={t("provisioning.approved")}
      onClose={onClose}
    />
  );
}

/** A retired rule doesn't need anybody any more, and one that was deleted gets in the way. */
function ClearDialog({
  state: { status, app },
  uuid,
  rule,
  title,
  hasChanged,
  onClose,
}: DialogProps) {
  const { t } = useTranslation();
  const session = useSession();
  const cleared: Rule = {
    ...rule,
    sources: [],
    aliases: Object.fromEntries(
      Object.entries(rule.aliases).map(([id, alias]) => [
        id,
        // Null is for everybody, and the server keeps that.
        { ...alias, sources: alias.sources && [] },
      ]),
    ),
  };
  return (
    <CommandDialog
      app={app}
      title={t("provisioning.clearRuleTitle", { name: title })}
      description={t("provisioning.clearRuleText", { app })}
      action={t("actions.remove")}
      isDestructive
      change={() => saveRule(status, session.uuid, uuid, cleared)}
      hasChanged={hasChanged}
      done={t("entries.removed")}
      onClose={onClose}
    />
  );
}

/** Goes back to the rules of the destination that a rule belongs to. */
export function RuleParentLink() {
  const { t } = useTranslation();
  const session = useSession();
  const params = useParams({ strict: false });
  const id = parseUuid(params.id)?.toLowerCase();
  const { data } = useQuery({ ...statusQuery(id ?? "", session), enabled: id !== undefined });
  const style = "font-medium text-link hover:underline";
  if (!id || !data) {
    return (
      <Link to="/provisioning" className={style}>
        {t("provisioning.title")}
      </Link>
    );
  }
  return (
    <Link
      to="/provisioning/$id"
      params={{ id }}
      state={{ view: { account: session.uuid, tab: "rules" } }}
      className={style}
    >
      {titleOf({ name: data.name, uuid: id })}
    </Link>
  );
}
