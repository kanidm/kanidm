import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { EntryHeader, EntryPage, UuidDetail, type EntryState } from "@/administration/EntryPage";
import { useDialog } from "@/administration/useDialog";
import { Badge } from "@/components/Badge";
import { Button } from "@/components/ui/button";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { DetailsCard } from "@/entry/DetailsCard";
import { isPublicClient, titleOf } from "@/entry/describe";
import { useDisplayNameField, useNameField } from "@/entry/fields";
import { administrationQuery } from "@/entry/queries";
import { usePageView } from "@/layout/usePageView";
import { AdfsCards } from "@/oauth2/AdfsCards";
import { AddressesCard } from "@/oauth2/AddressesCard";
import { ClaimsCard } from "@/oauth2/ClaimsCard";
import { ConnectedApps } from "@/oauth2/ConnectedApps";
import { ConnectionCard } from "@/oauth2/ConnectionCard";
import { ImageCard } from "@/oauth2/ImageCard";
import { KeysCard } from "@/oauth2/KeysCard";
import { NobodyNote } from "@/oauth2/NobodyNote";
import { ResourcesCard } from "@/oauth2/ResourcesCard";
import { ScopesCard, type ScopesDialog } from "@/oauth2/ScopesCard";
import { SettingsCard } from "@/oauth2/SettingsCard";
import { useHomePageField } from "@/oauth2/fields";
import { useSession } from "@/session/SessionGate";

export function OAuth2ClientPage({ id }: { id: string }) {
  const { t } = useTranslation();
  return (
    <EntryPage
      type="oauth2_client"
      id={id}
      missing={{
        title: t("clients.missing"),
        text: t("clients.missingText"),
        back: t("clients.goToList"),
      }}
    >
      {(state) => <Client state={state} />}
    </EntryPage>
  );
}

function Client({ state }: { state: EntryState }) {
  const { t } = useTranslation();
  const [{ tab = "details" }, setView] = usePageView();
  const administration = useQuery(administrationQuery);
  const { uuid: account } = useSession();
  // Most servers can't do this at all.
  const hasApps = administration.data?.dynamic_registration_available === true;
  const selected = tab === "apps" && !hasApps ? "details" : tab;
  const [isEditing, setIsEditing] = useState(false);
  const [isEditingSettings, setIsEditingSettings] = useState(false);
  const { entry: client } = state;
  const { canSee, canChange } = client;
  const hasForm = isEditing || isEditingSettings;
  const denied = t("clients.denied");
  const scopes = useDialog<ScopesDialog>(state, canChange("oauth2_rs_scope_map"), denied);
  const extraScopes = useDialog<ScopesDialog>(state, canChange("oauth2_rs_sup_scope_map"), denied);
  const hasNobody = canSee("oauth2_rs_scope_map") && client.client.scopes.length === 0;
  return (
    <>
      <EntryHeader
        type="oauth2_client"
        state={state}
        title={titleOf(client)}
        subtitle={client.texts.displayname ? client.texts.name : undefined}
        badge={
          canSee("class") && (
            <Badge>
              {isPublicClient(client) ? t("clients.publicBadge") : t("clients.confidentialBadge")}
            </Badge>
          )
        }
        canDelete={!hasForm}
        texts={{ deleteText: t("clients.deleteText"), deleteDenied: t("clients.deleteDenied") }}
      />
      {hasNobody && !hasForm && (
        <NobodyNote
          title={t("clients.nobody")}
          button={
            scopes.isOffered && (
              <Button
                variant="outline"
                onClick={() => {
                  setView({ tab: "access" });
                  scopes.open({ action: "add" });
                }}
              >
                {t("clients.allowFirst")}
              </Button>
            )
          }
        >
          {t("clients.nobodyText")}
        </NobodyNote>
      )}
      <Tabs value={selected} onValueChange={(next: string) => setView({ tab: next })}>
        <TabsList>
          <TabsTrigger value="details">{t("entries.details")}</TabsTrigger>
          <TabsTrigger value="connection">{t("clients.connection")}</TabsTrigger>
          <TabsTrigger value="access">{t("clients.access")}</TabsTrigger>
          {hasApps && <TabsTrigger value="apps">{t("connectedApps.title")}</TabsTrigger>}
          <TabsTrigger value="advanced">{t("clients.advanced")}</TabsTrigger>
        </TabsList>
        {/* Changes that are not saved stay in the forms. */}
        <TabsContent value="details" keepMounted className="data-hidden:hidden">
          <Details state={state} onEditing={setIsEditing} />
          <ImageCard state={state} />
        </TabsContent>
        <TabsContent value="connection">
          <ConnectionCard state={state} />
          <AddressesCard state={state} />
        </TabsContent>
        <TabsContent value="access">
          <ScopesCard client={client} map="_scopemap" dialogs={scopes} />
          <ScopesCard client={client} map="_sup_scopemap" dialogs={extraScopes} />
          <ClaimsCard state={state} />
        </TabsContent>
        {hasApps && (
          <TabsContent value="apps">
            <ConnectedApps key={`${account}/${client.uuid}`} state={state} />
          </TabsContent>
        )}
        <TabsContent value="advanced" keepMounted className="data-hidden:hidden">
          <SettingsCard state={state} onEditing={setIsEditingSettings} />
          <ResourcesCard state={state} />
          <AdfsCards state={state} />
          <KeysCard state={state} />
        </TabsContent>
      </Tabs>
    </>
  );
}

function Details({
  state: { entry: client, isCurrent },
  onEditing,
}: {
  state: EntryState;
  onEditing: (isEditing: boolean) => void;
}) {
  const { t } = useTranslation();
  const fields = [
    useDisplayNameField(),
    useNameField({ label: t("entries.name"), hint: t("clients.nameHint") }),
    useHomePageField(t("clients.homePageHint")),
  ];
  return (
    <DetailsCard
      entry={client}
      isCurrent={isCurrent}
      title={t("entries.details")}
      fields={fields}
      fixed={t("entries.fixed")}
      refused={t("entries.refused")}
      onEditing={onEditing}
    >
      <UuidDetail uuid={client.uuid} />
    </DetailsCard>
  );
}
