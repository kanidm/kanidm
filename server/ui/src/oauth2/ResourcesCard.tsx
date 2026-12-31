import { useState } from "react";
import { useTranslation } from "react-i18next";
import { addResource, removeResource } from "@/api/oauth2Clients";
import { parseUuid } from "@/api/uuid";
import { ActionDialog } from "@/administration/ActionDialog";
import type { EntryState } from "@/administration/EntryPage";
import { AddButton, Row, RowsCard, code } from "@/administration/RowsCard";
import { useDialog } from "@/administration/useDialog";
import { Field } from "@/components/Field";
import { Button } from "@/components/ui/button";
import type { Entry } from "@/api/entry";
import { canHaveAdfs, hasAdfs, isPublicClient } from "@/entry/describe";
import {
  hasOtherForm,
  homeResourceOf,
  isHomeResource,
  otherFormOf,
  resourceProblem,
} from "./values";

type ResourceDialog = { action: "add" } | { action: "remove"; address: string };

const removeTexts = {
  yes: "adfs.removeResourceText",
  no: "clients.removeResourceText",
  unknown: "adfs.maybeRemoveResourceText",
  otherForm: "adfs.removeOneFormText",
} as const;

/**
 * Whether applications can still get access to a resource after its removal, because it is the
 * address of the home page, or because its other form is still there. The user may not see what
 * decides this.
 */
function staysAvailable(entry: Entry, address: string): keyof typeof removeTexts {
  // Only these can be the address of a home page.
  if (!isPublicClient(entry) || !hasOtherForm(address)) {
    return "no";
  }
  const isVisible = entry.canSee("oauth2_rs_adfs_compat");
  if (isVisible && !hasAdfs(entry)) {
    return "no";
  }
  if (entry.client.resources.includes(otherFormOf(address))) {
    return "otherForm";
  }
  if (!isVisible) {
    return "unknown";
  }
  if (!entry.canSee("oauth2_rs_origin_landing")) {
    return "unknown";
  }
  return isHomeResource(address, entry.texts.oauth2_rs_origin_landing) ? "yes" : "no";
}

/** The other services that an application can ask for access to (RFC 8707). */
export function ResourcesCard({ state }: { state: EntryState }) {
  const { t } = useTranslation();
  const { uuid, client, canSee, canChange } = state.entry;
  const { dialog, isOffered, open, close } = useDialog<ResourceDialog>(
    state,
    canChange("oauth2_rs_resource_indicators"),
    t("clients.denied"),
  );
  const homeResource = hasAdfs(state.entry)
    ? homeResourceOf(state.entry.texts.oauth2_rs_origin_landing)
    : null;
  // Servers at an older domain level don't have this, and it looks the same as no permission.
  const isShown = canSee("oauth2_rs_resource_indicators");
  return (
    <>
      {isShown && (
        <RowsCard
          title={t("clients.resources")}
          description={[
            t("clients.resourcesText"),
            homeResource && t("adfs.homeResource", { address: homeResource }),
          ]
            .filter(Boolean)
            .join(" ")}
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
              text={parseUuid(address) !== null && t("adfs.onlyAdfs")}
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
        <AddResourceDialog
          uuid={uuid}
          existing={client.resources}
          canBeId={canHaveAdfs(state.entry)}
          onClose={close}
        />
      )}
      {dialog?.action === "remove" && (
        <ActionDialog
          title={t("clients.removeResourceTitle")}
          description={t(removeTexts[staysAvailable(state.entry, dialog.address)], {
            address: dialog.address,
            other: otherFormOf(dialog.address),
          })}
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
  canBeId,
  onClose,
}: {
  uuid: string;
  existing: string[];
  /** Whether applications can use a UUID in place of an address. */
  canBeId: boolean;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const [text, setText] = useState("");
  const address = text.trim();
  const check = () => {
    switch (resourceProblem(address, existing, canBeId)) {
      case "invalid":
        return t("clients.enterResource");
      case "uppercase":
        return t("adfs.resourceUppercase");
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
          hint={canBeId ? t("adfs.resourceHint") : t("clients.resourceHint")}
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
