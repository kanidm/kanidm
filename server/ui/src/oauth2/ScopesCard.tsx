import { useState } from "react";
import { useTranslation } from "react-i18next";
import { shortName, type Entry, type Reference } from "@/api/entry";
import { removeScopes, setScopes, type GroupScopes, type ScopeMapName } from "@/api/oauth2Clients";
import { ActionDialog } from "@/administration/ActionDialog";
import { ReferenceLink } from "@/administration/ReferenceLink";
import { AddButton, Row, RowsCard, code } from "@/administration/RowsCard";
import { isUnknown } from "@/administration/membership";
import type { DialogState } from "@/administration/useDialog";
import { Button } from "@/components/ui/button";
import { canHaveAdfs, titleOf } from "@/entry/describe";
import { GroupField, useGroupCheck } from "./GroupField";
import { ScopeFields, USUAL_SCOPES, useScopes } from "./ScopeFields";
import { listOf } from "./values";

export type ScopesDialog = { action: "add" } | { action: "change" | "remove"; scopes: GroupScopes };

interface Props {
  client: Entry;
  map: ScopeMapName;
  dialogs: DialogState<ScopesDialog>;
}

/** The groups that have scopes: those that let people sign in, or extra ones. */
export function ScopesCard({ client, map, dialogs: { dialog, isOffered, open, close } }: Props) {
  const { t } = useTranslation();
  const name = titleOf(client);
  const isSignIn = map === "_scopemap";
  const entries = isSignIn ? client.client.scopes : client.client.extraScopes;
  const none = isSignIn ? t("clients.noScopes") : t("clients.noExtraScopes");
  const canSee = client.canSee(isSignIn ? "oauth2_rs_scope_map" : "oauth2_rs_sup_scope_map");
  const refused = t("clients.refused");
  return (
    <>
      <RowsCard
        title={isSignIn ? t("clients.whoCanSignIn") : t("clients.extraScopes")}
        description={isSignIn ? t("clients.whoCanSignInText") : t("clients.extraScopesText")}
        button={
          isOffered && (
            <AddButton onClick={() => open({ action: "add" })}>
              {isSignIn ? t("clients.allowGroup") : t("clients.addGroup")}
            </AddButton>
          )
        }
        none={entries.length === 0 && (canSee ? none : t("entries.hidden"))}
      >
        {entries.map((scopes) => {
          const { group } = scopes;
          const label = { name: shortName(group.value) };
          return (
            <Row
              key={group.uuid}
              title={<ReferenceLink reference={group} />}
              text={<span className={code}>{listOf(scopes.scopes)}</span>}
            >
              {isOffered && (
                <>
                  <Button
                    variant="ghost"
                    aria-label={t("clients.changeNamed", label)}
                    onClick={() => open({ action: "change", scopes })}
                  >
                    {t("actions.change")}
                  </Button>
                  <Button
                    variant="remove"
                    aria-label={t("entries.removeNamed", label)}
                    onClick={() => open({ action: "remove", scopes })}
                  >
                    {t("actions.remove")}
                  </Button>
                </>
              )}
            </Row>
          );
        })}
      </RowsCard>
      {dialog && dialog.action !== "remove" && (
        <SetScopesDialog
          client={client}
          map={map}
          used={entries.map(({ group }) => group)}
          current={dialog.action === "change" ? dialog.scopes : null}
          onClose={close}
        />
      )}
      {dialog?.action === "remove" && (
        <ActionDialog
          title={t("clients.removeTitle", { name: shortName(dialog.scopes.group.value) })}
          description={
            isSignIn ? t("clients.disallowText", { name }) : t("clients.removeExtraText", { name })
          }
          action={t("actions.remove")}
          isDestructive
          change={() => removeScopes(client.uuid, map, dialog.scopes.group.uuid)}
          done={t("entries.removed")}
          refused={refused}
          onClose={close}
        />
      )}
    </>
  );
}

function SetScopesDialog({
  client,
  map,
  used,
  current,
  onClose,
}: Pick<Props, "client" | "map"> & {
  used: Reference[];
  /** Null to add a group. */
  current: GroupScopes | null;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const isSignIn = map === "_scopemap";
  const [group, setGroup] = useState("");
  const checkGroup = useGroupCheck(used);
  const { scopes, check, fields } = useScopes(
    current?.scopes ?? (isSignIn ? USUAL_SCOPES : []),
    isSignIn,
  );
  const name = titleOf(client);
  const texts = isSignIn
    ? {
        title: t("clients.allowTitle"),
        text: t("clients.allowText", { name }),
        action: t("clients.allow"),
        changeText: t("clients.changeScopesText"),
      }
    : {
        title: t("clients.addExtraTitle"),
        text: t("clients.addExtraText"),
        action: t("actions.add"),
        changeText: t("clients.changeExtraText"),
      };
  return (
    <ActionDialog
      title={
        current ? t("clients.changeNamed", { name: shortName(current.group.value) }) : texts.title
      }
      description={[
        current ? texts.changeText : texts.text,
        isSignIn && canHaveAdfs(client) && t("adfs.scopesText"),
      ]
        .filter(Boolean)
        .join(" ")}
      action={current ? t("actions.save") : texts.action}
      change={() => setScopes(client.uuid, map, current?.group.uuid ?? group.trim(), scopes)}
      done={current ? t("profile.saved") : t("entries.added")}
      refused={t("clients.refused")}
      check={() => ({ group: current ? null : checkGroup(group.trim()), scopes: check() })}
      problemsOf={(error) => ({
        group: !current && isUnknown(error) ? t("groups.unknown") : null,
      })}
      onClose={onClose}
    >
      {({ problems, isPending }) => (
        <>
          {!current && (
            <GroupField
              used={used}
              error={problems["group"]}
              readOnly={isPending}
              value={group}
              onValueChange={setGroup}
            />
          )}
          <ScopeFields
            fields={fields}
            legend={t("clients.standardScopes")}
            hint={t("clients.standardScopesHint")}
            otherHint={isSignIn ? t("clients.otherScopesHint") : t("clients.scopesHint")}
            error={problems["scopes"]}
            isPending={isPending}
          />
        </>
      )}
    </ActionDialog>
  );
}
