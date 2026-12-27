import { useParams } from "@tanstack/react-router";
import { useTranslation } from "react-i18next";
import { PageHeader } from "@/administration/PageHeader";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { usePageView } from "@/layout/usePageView";
import { AdvancedTab } from "@/provisioning/AdvancedTab";
import { ConnectionTab } from "@/provisioning/ConnectionTab";
import { DestinationDialogs } from "@/provisioning/DestinationDialogs";
import { DestinationGate } from "@/provisioning/DestinationGate";
import { OverviewTab, type Tab } from "@/provisioning/OverviewTab";
import { RulesTab } from "@/provisioning/RulesTab";
import { StateBadge } from "@/provisioning/StateBadge";
import { useDestinationActions } from "@/provisioning/rights";
import type { DestinationState } from "@/provisioning/useActions";

/** One application that the server sends accounts to. */
export function DestinationPage() {
  const { id } = useParams({ from: "/session/provisioning/$id" });
  return (
    <DestinationGate key={id} id={id}>
      {(state) => <Destination state={state} />}
    </DestinationGate>
  );
}

function Destination({ state }: { state: DestinationState }) {
  const { t } = useTranslation();
  const [{ tab = "overview" }, setView] = usePageView();
  const actions = useDestinationActions(state);
  const { status, app, trouble } = state;
  const show = (next: Tab) => setView({ tab: next });
  return (
    <>
      <PageHeader
        title={app}
        subtitle={status.endpoint ?? undefined}
        badge={<StateBadge destination={status} trouble={trouble} />}
      />
      <Tabs value={tab} onValueChange={show}>
        <TabsList>
          <TabsTrigger value="overview">{t("provisioning.overview")}</TabsTrigger>
          <TabsTrigger value="rules">{t("provisioning.rules")}</TabsTrigger>
          <TabsTrigger value="connection">{t("provisioning.connection")}</TabsTrigger>
          <TabsTrigger value="advanced">{t("provisioning.advanced")}</TabsTrigger>
        </TabsList>
        <TabsContent value="overview">
          <OverviewTab state={state} actions={actions} onShow={show} />
        </TabsContent>
        <TabsContent value="rules">
          <RulesTab state={state} actions={actions} />
        </TabsContent>
        {/* A name that is not saved stays in the form. */}
        <TabsContent value="connection" keepMounted className="data-hidden:hidden">
          <ConnectionTab state={state} actions={actions} />
        </TabsContent>
        <TabsContent value="advanced">
          <AdvancedTab state={state} actions={actions} />
        </TabsContent>
      </Tabs>
      <DestinationDialogs
        action={actions.action}
        hasChanged={actions.hasChanged}
        seen={actions.seen}
        state={state}
        onClose={actions.close}
      />
    </>
  );
}
