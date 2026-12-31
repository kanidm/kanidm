import { useState } from "react";
import { useTranslation } from "react-i18next";
import { conflictsOf, saveEntry } from "@/api/entry";
import { addFixedId, removeFixedId } from "@/api/oauth2Clients";
import { parseUuid } from "@/api/uuid";
import { ActionDialog } from "@/administration/ActionDialog";
import type { EntryState } from "@/administration/EntryPage";
import { AddButton, Row, RowsCard, code } from "@/administration/RowsCard";
import { useDialog } from "@/administration/useDialog";
import { useCopy } from "@/components/CopyButton";
import { Field } from "@/components/Field";
import { useSay } from "@/components/Toast";
import { Button } from "@/components/ui/button";
import { Detail } from "@/entry/DetailsCard";
import { fromSeconds, plain } from "@/entry/dates";
import { canHaveAdfs, hasAdfs, isPublicClient, titleOf } from "@/entry/describe";

/**
 * Whether the server also serves a client on its ADFS endpoints, which have weaker checks, and the
 * client IDs that only those accept. Confidential clients can't have either.
 */
export function AdfsCards({ state }: { state: EntryState }) {
  const { entry } = state;
  if (!isPublicClient(entry)) {
    return null;
  }
  return (
    <>
      <ModeCard state={state} />
      <FixedIdsCard state={state} />
    </>
  );
}

/** The ref of a card that can disappear. The focus then moves to the title of the card above it. */
const keepFocusAbove = (card: HTMLDivElement) => {
  const above = card.previousElementSibling;
  return () => {
    if (card.contains(document.activeElement)) {
      (above?.querySelector<HTMLElement>("h2[tabindex]") ?? document.querySelector("h1"))?.focus();
    }
  };
};

function ModeCard({ state }: { state: EntryState }) {
  const { t } = useTranslation();
  const { entry } = state;
  const { dialog, isOffered, open, close } = useDialog<"turnOn" | "turnOff">(
    state,
    entry.canChange("oauth2_rs_adfs_compat"),
    t("clients.denied"),
  );
  const isOn = hasAdfs(entry);
  const reuse = entry.texts.oauth2_refresh_token_reuse;
  const reuseHours = Number(fromSeconds("oauth2_refresh_token_reuse", reuse ?? "0"));
  const name = titleOf(entry);
  // Servers at an older patch level don't have this, and it looks the same as no permission. An open
  // dialog stays if this changes meanwhile.
  const isShown = entry.canSee("oauth2_rs_adfs_compat");
  return (
    <>
      {isShown && (
        <RowsCard
          title={t("adfs.title")}
          description={t("adfs.text")}
          button={
            isOffered && (
              <Button variant="outline" onClick={() => open(isOn ? "turnOff" : "turnOn")}>
                {isOn ? t("adfs.turnOff") : t("adfs.turnOn")}
              </Button>
            )
          }
          none={!isOn && t("adfs.off")}
        >
          <DiscoveryRow />
        </RowsCard>
      )}
      {dialog === "turnOn" && (
        <ActionDialog
          title={t("adfs.turnOnTitle")}
          description={t("adfs.turnOnText", { name })}
          action={t("adfs.turnOn")}
          change={() => saveEntry(entry.uuid, { oauth2_rs_adfs_compat: "true" })}
          done={t("adfs.turnedOn")}
          refused={t("clients.refused")}
          onClose={close}
        >
          {() => (
            <dl>
              <Detail name={t("clients.pkce")}>{t("adfs.riskPkce")}</Detail>
              <Detail name={t("adfs.riskIdsName")}>{t("adfs.riskIds")}</Detail>
              <Detail name={t("adfs.riskRefreshName")}>
                {reuse
                  ? t("adfs.riskReuse", {
                      value: t("clients.hours", { count: reuseHours, hours: plain(reuseHours) }),
                    })
                  : t("adfs.riskRefresh")}
              </Detail>
              <Detail name={t("adfs.riskAccessName")}>{t("adfs.riskAccess")}</Detail>
            </dl>
          )}
        </ActionDialog>
      )}
      {dialog === "turnOff" && (
        <ActionDialog
          title={t("adfs.turnOffTitle")}
          description={t("adfs.turnOffText", { name })}
          action={t("adfs.turnOff")}
          isDestructive
          change={() => saveEntry(entry.uuid, { oauth2_rs_adfs_compat: "false" })}
          done={t("adfs.turnedOff")}
          refused={t("clients.refused")}
          onClose={close}
        />
      )}
    </>
  );
}

/** All clients that have this share the address. */
function DiscoveryRow() {
  const { t } = useTranslation();
  const say = useSay();
  const address = `${window.location.origin}/adfs/.well-known/openid-configuration`;
  const { copy } = useCopy(address, () => say(t("actions.copied")));
  const name = t("clients.discovery");
  return (
    <Row title={name} text={<span className={code}>{address}</span>}>
      <Button variant="ghost" aria-label={t("clients.copyNamed", { name })} onClick={copy}>
        {t("actions.copy")}
      </Button>
    </Row>
  );
}

type FixedIdDialog = { action: "add" } | { action: "remove"; id: string };

function FixedIdsCard({ state }: { state: EntryState }) {
  const { t } = useTranslation();
  const { entry } = state;
  const { uuid, client, canSee, canChange } = entry;
  const { dialog, isOffered, open, close } = useDialog<FixedIdDialog>(
    state,
    canChange("oauth2_rs_adfs_client_id"),
    t("clients.denied"),
  );
  // An ID that is not in use still can't belong to another client, so it has to stay visible.
  const isShown =
    canSee("oauth2_rs_adfs_client_id") && (canHaveAdfs(entry) || client.fixedIds.length > 0);
  return (
    <>
      {isShown && (
        <div ref={keepFocusAbove}>
          <RowsCard
            title={t("adfs.ids")}
            description={t("adfs.idsText")}
            button={
              isOffered && (
                <AddButton onClick={() => open({ action: "add" })}>{t("adfs.addId")}</AddButton>
              )
            }
            none={
              client.fixedIds.length === 0 &&
              t("adfs.noIds", { name: entry.texts.name ?? entry.uuid })
            }
          >
            {client.fixedIds.map((id) => (
              <Row key={id} title={<span className={code}>{id}</span>}>
                {isOffered && (
                  <Button
                    variant="remove"
                    aria-label={t("adfs.removeIdNamed", { id })}
                    onClick={() => open({ action: "remove", id })}
                  >
                    {t("actions.remove")}
                  </Button>
                )}
              </Row>
            ))}
          </RowsCard>
        </div>
      )}
      {dialog?.action === "add" && (
        <AddIdDialog uuid={uuid} existing={client.fixedIds} onClose={close} />
      )}
      {dialog?.action === "remove" && (
        <ActionDialog
          title={t("adfs.removeIdTitle")}
          description={t("adfs.removeIdText", { id: dialog.id, name: titleOf(entry) })}
          action={t("actions.remove")}
          isDestructive
          change={() => removeFixedId(uuid, dialog.id)}
          done={t("entries.removed")}
          refused={t("clients.refused")}
          onClose={close}
        />
      )}
    </>
  );
}

function AddIdDialog({
  uuid,
  existing,
  onClose,
}: {
  uuid: string;
  existing: string[];
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const [text, setText] = useState("");
  // The server ignores the case, and answers in lowercase.
  const id = parseUuid(text.trim())?.toLowerCase() ?? null;
  const check = () => {
    if (id === null) {
      return t("adfs.enterId");
    }
    if (id === uuid) {
      return t("adfs.ownId");
    }
    return existing.includes(id) ? t("adfs.idUsed") : null;
  };
  return (
    <ActionDialog
      title={t("adfs.addIdTitle")}
      description={t("adfs.addIdText")}
      action={t("actions.add")}
      change={() => addFixedId(uuid, id ?? "")}
      done={t("entries.added")}
      refused={t("clients.refused")}
      check={() => ({ id: check() })}
      problemsOf={(error) => ({
        id: conflictsOf(error).includes("oauth2_rs_adfs_client_id") ? t("adfs.idTaken") : null,
      })}
      onClose={onClose}
    >
      {({ problems, isPending }) => (
        <Field
          label={t("clients.id")}
          hint={t("adfs.idHint")}
          error={problems["id"]}
          name="client-id"
          autoComplete="off"
          autoCapitalize="none"
          spellCheck={false}
          readOnly={isPending}
          value={text}
          onChange={(event) => setText(event.target.value)}
        />
      )}
    </ActionDialog>
  );
}
