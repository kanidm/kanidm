import { useState } from "react";
import { useTranslation } from "react-i18next";
import { addResource, removeResource } from "@/api/oauth2Clients";
import { ActionDialog } from "@/administration/ActionDialog";
import type { EntryState } from "@/administration/EntryPage";
import { AddButton, Row, RowsCard, code } from "@/administration/RowsCard";
import { useDialog } from "@/administration/useDialog";
import { Field } from "@/components/Field";
import { Button } from "@/components/ui/button";
import { resourceProblem } from "./values";

type ResourceDialog = { action: "add" } | { action: "remove"; address: string };

/** The other services that an application can ask for access to (RFC 8707). */
export function ResourcesCard({ state }: { state: EntryState }) {
  const { t } = useTranslation();
  const { uuid, client, canSee, canChange } = state.entry;
  const { dialog, isOffered, open, close } = useDialog<ResourceDialog>(
    state,
    canChange("oauth2_rs_resource_indicators"),
    t("clients.denied"),
  );
  // Servers at an older domain level don't have this, and it looks the same as no permission.
  const isShown = canSee("oauth2_rs_resource_indicators");
  return (
    <>
      {isShown && (
        <RowsCard
          title={t("clients.resources")}
          description={t("clients.resourcesText")}
          button={
            isOffered && (
              <AddButton onClick={() => open({ action: "add" })}>
                {t("clients.addResource")}
              </AddButton>
            )
          }
          none={client.resources.length === 0 && t("clients.noResources")}
        >
          {client.resources.map((address) => (
            <Row
              key={address}
              title={
                <bdi dir="ltr" className={code}>
                  {address}
                </bdi>
              }
            >
              {isOffered && (
                <Button
                  variant="remove"
                  aria-label={t("entries.removeNamed", { name: address })}
                  onClick={() => open({ action: "remove", address })}
                >
                  {t("actions.remove")}
                </Button>
              )}
            </Row>
          ))}
        </RowsCard>
      )}
      {dialog?.action === "add" && (
        <AddResourceDialog uuid={uuid} existing={client.resources} onClose={close} />
      )}
      {dialog?.action === "remove" && (
        <ActionDialog
          title={t("clients.removeResourceTitle")}
          description={t("clients.removeResourceText", { address: dialog.address })}
          action={t("actions.remove")}
          isDestructive
          change={() => removeResource(uuid, dialog.address)}
          done={t("entries.removed")}
          refused={t("clients.refused")}
          onClose={close}
        />
      )}
    </>
  );
}

function AddResourceDialog({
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
  const address = text.trim();
  const check = () => {
    switch (resourceProblem(address, existing)) {
      case "invalid":
        return t("clients.enterResource");
      case "fragment":
        return t("clients.resourceFragment");
      case "exists":
        return t("clients.addressUsed");
      case null:
        return null;
    }
  };
  return (
    <ActionDialog
      title={t("clients.addResourceTitle")}
      description={t("clients.addResourceText")}
      action={t("actions.add")}
      change={() => addResource(uuid, address)}
      done={t("entries.added")}
      refused={t("clients.refused")}
      check={() => ({ address: check() })}
      onClose={onClose}
    >
      {({ problems, isPending }) => (
        <Field
          label={t("clients.address")}
          hint={t("clients.resourceHint")}
          error={problems["address"]}
          name="address"
          inputMode="url"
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
