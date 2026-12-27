import { useInfiniteQuery, useQueries, useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import type { EntryState } from "@/administration/EntryPage";
import { CopyDetail } from "@/administration/EntryPage";
import { ReferenceLink } from "@/administration/ReferenceLink";
import { AddButton, MoreRows, Row, RowsCard, code, useMore } from "@/administration/RowsCard";
import { useKind } from "@/administration/kinds";
import { useDialog, type DialogState } from "@/administration/useDialog";
import type { RegistrationStatus } from "@/api/dynamicRegistration";
import { TechnicalDetails } from "@/components/TechnicalDetails";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { titleOf } from "@/entry/describe";
import { listQuery } from "@/entry/queries";
import { InfoNote } from "@/layout/Note";
import { LoadError, LoadingCard } from "@/layout/PageStatus";
import { useSession } from "@/session/SessionGate";
import { ConnectedAppsCard } from "./ConnectedAppsCard";
import { NobodyNote } from "./NobodyNote";
import { PolicyDialogs, type Policy, type PolicyDialog } from "./PolicyDialogs";
import { grantsQuery, isHidden, registrationStatusQuery } from "./registrationQueries";
import { listOf } from "./values";

/** All apps that ever connected themselves, as far as the server still knows them. */
const HISTORY = { registration: null, person: null, include_inactive: true };

/**
 * The tab of a client about dynamic client registration: whether apps can connect themselves, who can
 * let them, and which ones have. This has to be another component for another account or client.
 */
export function ConnectedApps({ state }: { state: EntryState }) {
  const { t } = useTranslation();
  const session = useSession();
  const { entry: client } = state;
  const name = titleOf(client);
  const query = useQuery(registrationStatusQuery(session, client.uuid));
  const { data: status, error } = query;
  // The server needs the same right for each of these.
  const canChange = client.canChange("oauth2_rs_scope_map");
  const dialogs = useDialog<PolicyDialog>(
    { isKnown: state.isKnown, isCurrent: state.isCurrent && !query.isPlaceholderData },
    canChange,
    t("connectedApps.denied"),
  );
  // Without settings, apps can only have been connected earlier.
  const isOff = status !== undefined && !status.policy;
  const history = useInfiniteQuery({
    ...grantsQuery(session, client.uuid, HISTORY),
    enabled: isOff,
  });
  const hasApps = !isOff || history.isError || history.data?.pages[0]?.grants.length !== 0;
  const isDenied = isHidden(error);
  const hiddenText =
    isDenied && error.status === 404
      ? t("connectedApps.unavailable", { name })
      : t("connectedApps.hidden", { name });
  return (
    <>
      {isDenied && <InfoNote>{hiddenText}</InfoNote>}
      {error && !isDenied && <LoadError error={error} onRetry={() => void query.refetch()} />}
      {status && !isDenied && (
        <>
          {state.isKnown && !canChange && <InfoNote>{t("connectedApps.denied")}</InfoNote>}
          <Settings name={name} status={status} dialogs={dialogs} />
          {(!isOff || (history.data ?? history.error)) && hasApps && (
            <ConnectedAppsCard client={client.uuid} />
          )}
        </>
      )}
      {!status && !error && <LoadingCard />}
      <PolicyDialogs
        client={client.uuid}
        name={name}
        hidden={isDenied ? hiddenText : null}
        eligible={status?.policy?.eligible ?? (status && [])}
        {...dialogs}
      />
    </>
  );
}

function Settings({
  name,
  status: { policy, conflicting_generations: conflicts },
  dialogs: { isOffered, open },
}: {
  name: string;
  status: RegistrationStatus;
  dialogs: DialogState<PolicyDialog>;
}) {
  const { t } = useTranslation();
  const turnOff = (generations: string[]) =>
    isOffered && (
      <Button variant="outline" onClick={() => open({ action: "turnOff", generations })}>
        {t("connectedApps.turnOff")}
      </Button>
    );
  const card = {
    title: t("connectedApps.cardTitle"),
    description: t("connectedApps.cardText", { name }),
  };
  if (conflicts.length > 0) {
    return (
      <>
        <Alert className="flex flex-wrap items-center gap-3">
          <div className="flex-[1_1_16.25rem]">
            <AlertTitle>{t("connectedApps.twice")}</AlertTitle>
            <AlertDescription>{t("connectedApps.twiceText")}</AlertDescription>
          </div>
          {turnOff(conflicts)}
        </Alert>
        <RowsCard {...card} button={null} none={t("connectedApps.twiceNone")}>
          {null}
        </RowsCard>
      </>
    );
  }
  if (!policy) {
    return (
      <RowsCard
        {...card}
        button={
          isOffered && (
            <Button variant="outline" onClick={() => open({ action: "turnOn" })}>
              {t("connectedApps.turnOn")}
            </Button>
          )
        }
        none={t("connectedApps.off")}
      >
        {null}
      </RowsCard>
    );
  }
  const allow = () => open({ action: "allow", policy });
  return (
    <>
      {policy.eligible.length === 0 && !policy.eligible_hidden && (
        <NobodyNote
          title={t("connectedApps.nobody")}
          button={
            isOffered && (
              <Button variant="outline" onClick={allow}>
                {t("clients.allow")}
              </Button>
            )
          }
        >
          {t("connectedApps.nobodyText")}
        </NobodyNote>
      )}
      <RowsCard
        {...card}
        button={turnOff([policy.generation])}
        none={false}
        more={
          <TechnicalDetails className="border-t px-5 py-3 max-md:px-4">
            <dl>
              <CopyDetail
                name={t("connectedApps.settingsId")}
                label={t("connectedApps.copySettingsId")}
                value={policy.generation}
              />
            </dl>
            <p className="text-sm text-muted-foreground">{t("connectedApps.settingsIdText")}</p>
          </TechnicalDetails>
        }
      >
        <Row
          title={t("connectedApps.scopes")}
          text={<span className={code}>{listOf(policy.scopes)}</span>}
        >
          {isOffered && (
            <Button
              variant="ghost"
              aria-label={t("connectedApps.changeScopes")}
              onClick={() => open({ action: "scopes", policy })}
            >
              {t("actions.change")}
            </Button>
          )}
        </Row>
        <Row title={t("connectedApps.duration")} text={<Duration policy={policy} />} />
      </RowsCard>
      <WhoCard policy={policy} isOffered={isOffered} onAllow={allow} open={open} />
    </>
  );
}

function Duration({ policy: { allowed_profiles: profiles } }: { policy: Policy }) {
  const { t } = useTranslation();
  if (!profiles) {
    return t("connectedApps.durationUnknown");
  }
  if (!profiles.includes("background_dpop")) {
    return t("connectedApps.durationShort");
  }
  return profiles.includes("interactive")
    ? t("connectedApps.durationBoth")
    : t("connectedApps.durationLong");
}

function WhoCard({
  policy,
  isOffered,
  onAllow,
  open,
}: {
  policy: Policy;
  isOffered: boolean;
  onAllow: () => void;
  open: DialogState<PolicyDialog>["open"];
}) {
  const { t } = useTranslation();
  const kindOf = useKind();
  const { list, limit, showMore } = useMore();
  const { eligible, eligible_hidden: hasHidden } = policy;
  const entries = useQueries({
    // `ReferenceLink` asks for the same.
    queries: eligible.map((uuid) => listQuery("any", { filter: `uuid eq "${uuid}"` })),
    combine: (results) => results.map(({ data }) => data?.entries[0]),
  });
  const rows = eligible
    .map((uuid, index) => {
      const entry = entries[index];
      return { uuid, entry, title: entry ? titleOf(entry) : uuid };
    })
    .toSorted((a, b) => a.title.localeCompare(b.title));
  return (
    <RowsCard
      title={t("connectedApps.who")}
      description={t("connectedApps.whoText")}
      button={isOffered && <AddButton onClick={onAllow}>{t("clients.allow")}</AddButton>}
      none={rows.length === 0 && !hasHidden && t("connectedApps.whoNone")}
      list={list}
      more={
        <>
          <MoreRows total={rows.length} limit={limit} showMore={showMore} />
          {hasHidden && rows.length > 0 && (
            <ul>
              <HiddenRow />
            </ul>
          )}
        </>
      }
    >
      {rows.slice(0, limit).map(({ uuid, entry, title }) => {
        const kind = entry && kindOf(entry);
        return (
          <Row
            key={uuid}
            title={<ReferenceLink reference={{ uuid, value: uuid }} />}
            text={entry?.texts.displayname ? entry.texts.name : undefined}
            badge={kind ? { children: kind } : undefined}
          >
            {isOffered && (
              <Button
                variant="remove"
                aria-label={t("entries.removeNamed", { name: title })}
                onClick={() => open({ action: "remove", policy, uuid })}
              >
                {t("actions.remove")}
              </Button>
            )}
          </Row>
        );
      })}
      {hasHidden && rows.length === 0 && <HiddenRow />}
    </RowsCard>
  );
}

function HiddenRow() {
  const { t } = useTranslation();
  return <Row title={t("connectedApps.whoHidden")} text={t("connectedApps.whoHiddenText")} />;
}
