import { useQuery } from "@tanstack/react-query";
import { Link, useParams, type LinkProps } from "@tanstack/react-router";
import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { CopyDetail, EntryPage, type EntryState } from "@/administration/EntryPage";
import { PageHeader } from "@/administration/PageHeader";
import { MoreRows, Row, RowsCard, code, useMore } from "@/administration/RowsCard";
import { useDialog } from "@/administration/useDialog";
import type { Grant } from "@/api/dynamicRegistration";
import type { Entry } from "@/api/entry";
import { isRefused } from "@/api/request";
import type { AuthenticatedSession } from "@/api/session";
import { parseUuid } from "@/api/uuid";
import { Badge } from "@/components/Badge";
import { Card } from "@/components/Card";
import { TechnicalDetails } from "@/components/TechnicalDetails";
import { Button, buttonVariants } from "@/components/ui/button";
import { Detail } from "@/entry/DetailsCard";
import { formatDateTime } from "@/entry/dates";
import { titleOf } from "@/entry/describe";
import { entryQuery } from "@/entry/queries";
import { Message } from "@/layout/Message";
import { InfoNote, Note } from "@/layout/Note";
import { LoadError, LoadingCard } from "@/layout/PageStatus";
import { DisconnectDialog } from "@/oauth2/DisconnectDialog";
import { nameOf, personName } from "@/oauth2/registeredApps";
import { appQuery } from "@/oauth2/registrationQueries";
import { RegistrationReviewChanged, type RegistrationReview } from "@/oauth2/registrationReview";
import { useStateBadge } from "@/oauth2/useStateBadge";
import { listOf } from "@/oauth2/values";
import { useSession } from "@/session/SessionGate";

/** The tab with all apps of a client. */
const listLink = (id: string, { uuid }: AuthenticatedSession) =>
  ({
    to: "/oauth2-clients/$id",
    params: { id },
    state: { view: { account: uuid, tab: "apps" } },
  }) as const satisfies LinkProps;

/** One app that connected itself to a client. Both can be anything in the address. */
export function ConnectedAppPage({ id, app }: { id: string; app: string }) {
  const { t } = useTranslation();
  const { uuid } = useSession();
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
      {/* Another account must not see what this one did. */}
      {(state) => <AppGate key={uuid} state={state} id={app} />}
    </EntryPage>
  );
}

function AppGate({ state, id }: { state: EntryState; id: string }) {
  const { t } = useTranslation();
  const session = useSession();
  const { entry: client } = state;
  const app = parseUuid(id)?.toLowerCase();
  const query = useQuery({
    ...appQuery(session, client.uuid, app ?? ""),
    enabled: app !== undefined,
  });
  const { data, error, isPlaceholderData } = query;
  const isMissing = !app || isRefused(error) || data?.grants.length === 0;
  const hasChanged = error instanceof RegistrationReviewChanged;
  const review = isMissing || hasChanged ? undefined : data;
  const isKnown = state.isKnown && state.isCurrent && !isPlaceholderData;
  // The server only says so once editing is unlocked. It depends on everybody who approved the app.
  const canDisconnect = review?.canRevoke === true && client.canChange("oauth2_rs_scope_map");
  // This is above what it is about. Its result must stay if the app is gone or fails to load.
  const { dialog, isOffered, open, close } = useDialog<{ name: string | null }>(
    { isCurrent: state.isCurrent && !isPlaceholderData && review !== undefined, isKnown },
    canDisconnect,
    t("connectedApps.disconnectDenied"),
  );
  const page = () => {
    if (isMissing) {
      return (
        <Message
          title={t("connectedApps.missing")}
          description={<p>{t("connectedApps.missingText")}</p>}
        >
          <Link {...listLink(client.uuid, session)} className={buttonVariants()}>
            {t("connectedApps.goToList")}
          </Link>
        </Message>
      );
    }
    if (hasChanged) {
      return (
        <>
          <Note>{t("connectedApps.changedWhileLoading")}</Note>
          <Button className="self-start" onClick={() => void query.refetch()}>
            {t("actions.retry")}
          </Button>
        </>
      );
    }
    if (!review) {
      return error ? (
        <LoadError error={error} onRetry={() => void query.refetch()} />
      ) : (
        <LoadingCard />
      );
    }
    const name = nameOf(review.grants);
    return (
      <App
        client={client}
        id={app}
        name={name}
        review={review}
        isDenied={isKnown && !canDisconnect}
        onDisconnect={isOffered ? () => open({ name }) : undefined}
      />
    );
  };
  return (
    <>
      {page()}
      {dialog && app && (
        <DisconnectDialog
          client={client.uuid}
          clientName={titleOf(client)}
          app={app}
          appName={dialog.name}
          onClose={close}
        />
      )}
    </>
  );
}

function App({
  client,
  id,
  name,
  review,
  isDenied,
  onDisconnect,
}: {
  client: Entry;
  id: string;
  name: string | null;
  review: RegistrationReview;
  isDenied: boolean;
  /** Left out if the user can't do that. */
  onDisconnect: (() => void) | undefined;
}) {
  const { t } = useTranslation();
  const session = useSession();
  const clientName = titleOf(client);
  const isEnded = review.open.length === 0;
  const notes = [
    name ? t("connectedApps.nameUnchecked") : t("connectedApps.nameMissing"),
    review.partial && t("connectedApps.partialPeople"),
    isDenied && !isEnded && t("connectedApps.disconnectDenied"),
  ];
  return (
    <>
      <PageHeader
        title={name ?? t("connectedApps.unnamed")}
        subtitle={t("connectedApps.connectedTo", { name: clientName })}
        // Somebody that the user can't see could still use it.
        badge={isEnded && !review.partial && <Badge>{t("connectedApps.ended")}</Badge>}
      >
        {!isEnded && onDisconnect && (
          <Button variant="outline" className="text-destructive" onClick={onDisconnect}>
            {t("connectedApps.disconnect")}
          </Button>
        )}
      </PageHeader>
      <Card className="flex flex-col gap-2">
        <h2 className="flex min-h-10 items-center text-lg font-semibold">{t("entries.details")}</h2>
        <InfoNote>{notes.filter(Boolean).join(" ")}</InfoNote>
        <dl>
          <Detail name={t("connectedApps.connectedToLabel")}>
            <Link
              {...listLink(client.uuid, session)}
              className="font-medium text-link hover:underline"
            >
              {clientName}
            </Link>
          </Detail>
          <Detail name={t("connectedApps.asOfLabel")}>
            {formatDateTime(new Date(review.observedAt * 1000))}
          </Detail>
          <CopyDetail name={t("connectedApps.id")} label={t("connectedApps.copyId")} value={id} />
        </dl>
        <TechnicalDetails>
          <dl>
            <Detail name={t("connectedApps.replica")}>
              <span className="font-mono text-sm">{review.replica}</span>
            </Detail>
          </dl>
        </TechnicalDetails>
      </Card>
      <PeopleCard client={client} grants={review.grants} />
    </>
  );
}

function PeopleCard({ client, grants }: { client: Entry; grants: Grant[] }) {
  const { t } = useTranslation();
  const badgeOf = useStateBadge();
  const describe = useDescribe(client);
  const { list, limit, showMore } = useMore();
  const rows = grants
    .map((grant) => ({ grant, name: personName(grant) }))
    .toSorted(
      (a, b) => a.name.localeCompare(b.name) || b.grant.authorised_at - a.grant.authorised_at,
    );
  return (
    <RowsCard
      title={t("people.title")}
      description={t("connectedApps.peopleText")}
      button={null}
      none={false}
      list={list}
      more={<MoreRows total={rows.length} limit={limit} showMore={showMore} />}
    >
      {rows.slice(0, limit).map(({ grant, name }) => (
        <Row
          key={grant.grant}
          title={
            // Without a name, the user can't see the person.
            grant.person_name ? (
              <Link
                to="/people/$id"
                params={{ id: grant.person }}
                className="font-medium text-link hover:underline"
              >
                {name}
              </Link>
            ) : (
              name
            )
          }
          text={
            <>
              <p>{describe(grant)}</p>
              <p className={code}>{listOf(grant.scopes)}</p>
              {grant.resources.length > 0 && (
                <p>
                  {t("connectedApps.onlyFor", { count: grant.resources.length })}{" "}
                  <bdi dir="ltr" className={code}>
                    {listOf(grant.resources)}
                  </bdi>
                </p>
              )}
            </>
          }
          badge={badgeOf(grant.state)}
        />
      ))}
    </RowsCard>
  );
}

/** Returns when somebody approved an app, and what has happened since. */
function useDescribe(client: Entry): (grant: Grant) => ReactNode {
  const { t } = useTranslation();
  const format = (seconds: number) => formatDateTime(new Date(seconds * 1000));
  // Several things can block a grant. This is one that the client shows.
  const isRemoved = (resource: string) =>
    client.canSee("oauth2_rs_resource_indicators") && !client.client.resources.includes(resource);
  return ({
    state,
    authorised_at,
    issued_at,
    expires_at: ends,
    revoked_at: revoked,
    resources,
  }) => {
    const approved = format(authorised_at);
    const issued = format(issued_at);
    const lastAccess = issued !== approved && t("connectedApps.lastAccess", { date: issued });
    const texts = {
      pending: [t("connectedApps.isPending")],
      active: [lastAccess, ends != null && t("connectedApps.endsOn", { date: format(ends) })],
      blocked: [
        lastAccess,
        t("connectedApps.isBlocked"),
        // An app keeps its access to the ones that are left.
        resources.length > 0 &&
          resources.every(isRemoved) &&
          t("connectedApps.resourceRemoved", { count: resources.length, name: titleOf(client) }),
      ],
      expired: [lastAccess, ends != null && t("connectedApps.endedOn", { date: format(ends) })],
      revoked: [
        lastAccess,
        revoked != null && t("connectedApps.disconnectedOn", { date: format(revoked) }),
      ],
    };
    return [`${t("connectedApps.approvedOn", { date: approved })}.`, ...texts[state]]
      .filter(Boolean)
      .join(" ");
  };
}

/** The client that the app belongs to, for the top bar. */
export function ConnectedAppParentLink() {
  const { t } = useTranslation();
  const session = useSession();
  const id = parseUuid(useParams({ strict: false }).id);
  const { data: client } = useQuery({
    ...entryQuery("oauth2_client", id ?? "", session),
    enabled: id !== null,
  });
  const style = "font-medium text-link hover:underline";
  return client ? (
    <Link {...listLink(client.uuid, session)} className={style}>
      {titleOf(client)}
    </Link>
  ) : (
    <Link to="/oauth2-clients" className={style}>
      {t("clients.title")}
    </Link>
  );
}
