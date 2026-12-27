import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { useEffect, useRef, useState } from "react";
import { flushSync } from "react-dom";
import { useTranslation } from "react-i18next";
import { NameField } from "@/administration/NameField";
import { CardHeader, MoreRows, STEP, rowStyle } from "@/administration/RowsCard";
import { parseUuid } from "@/api/uuid";
import { Badge } from "@/components/Badge";
import { Card } from "@/components/Card";
import { Button } from "@/components/ui/button";
import { useDebounced } from "@/components/useDebounced";
import { formatDateTime, formatLongDay } from "@/entry/dates";
import { titleOf } from "@/entry/describe";
import { entryQuery } from "@/entry/queries";
import { ErrorNote, Note } from "@/layout/Note";
import { usePageView } from "@/layout/usePageView";
import { useSession } from "@/session/SessionGate";
import { appsIn, isConsistent, type ConnectedApp } from "./registeredApps";
import { isEntryName } from "./registrationEligibility";
import { grantsQuery, isHidden } from "./registrationQueries";
import { useStateBadge } from "./useStateBadge";

/** What the text in the field stands for. */
type Chosen =
  | { type: "all" }
  | { type: "app"; id: string }
  /** Without a name if only the ID is known. */
  | { type: "person"; id: string; name: string | null }
  /** Nothing yet, or nothing that the user can see. */
  | { type: "unknown"; isLoading: boolean; error: Error | null };

function useChosen(text: string): Chosen {
  const settled = useDebounced(text);
  const app = parseUuid(text)?.toLowerCase();
  const isName = text !== "" && !app;
  const session = useSession();
  const { data, error, isPlaceholderData } = useQuery({
    // The server knows what a name means. Its filters can't compare an SPN.
    ...entryQuery("person", settled, session),
    enabled: isName && isEntryName(text) && settled === text,
  });
  if (app) {
    return { type: "app", id: app };
  }
  if (!isName) {
    return { type: "all" };
  }
  const isCurrent = settled === text && !isPlaceholderData;
  const person = isCurrent && !error ? data : undefined;
  const failure = isCurrent && !isHidden(error) ? error : null;
  return person
    ? { type: "person", id: person.uuid, name: titleOf(person) }
    : {
        type: "unknown",
        isLoading: isEntryName(text) && (!isCurrent || (!data && !error)),
        error: failure,
      };
}

/** The apps that people connected to a client. */
export function ConnectedAppsCard({ client }: { client: string }) {
  const { t } = useTranslation();
  // What the user chose returns with the page.
  const [{ search = "", hasEnded = false }, setView] = usePageView();
  const [text, setText] = useState(search);
  const chosen = useChosen(text.trim());
  const [announced, setAnnounced] = useState("");
  return (
    <Card className="p-0">
      <CardHeader title={t("connectedApps.title")} description={t("connectedApps.text")} />
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2 px-5 pb-4 max-md:px-4">
        <div className="max-w-85 flex-[1_1_16.25rem]">
          <NameField
            type="person"
            name="app"
            label={t("connectedApps.search")}
            placeholder={t("connectedApps.search")}
            readOnly={false}
            value={text}
            onValueChange={(value) => {
              setText(value);
              setView({ search: value });
            }}
          />
        </div>
        <label className="inline-flex min-h-10 cursor-pointer items-center gap-2 max-md:min-h-11">
          <input
            type="checkbox"
            className="size-4.5 accent-primary"
            checked={hasEnded}
            onChange={({ target }) => setView({ hasEnded: target.checked })}
          />
          {t("connectedApps.showEnded")}
        </label>
      </div>
      {chosen.type === "unknown" ? (
        <div className="border-t px-5 py-4 max-md:px-4">
          {chosen.error ? (
            <ErrorNote error={chosen.error} />
          ) : (
            <output className="text-muted-foreground">
              {chosen.isLoading ? t("app.loading") : t("connectedApps.searchUnknown")}
            </output>
          )}
        </div>
      ) : (
        <Apps
          // The first ones of another list are shown again.
          key={JSON.stringify([chosen, hasEnded])}
          client={client}
          chosen={chosen}
          hasEnded={hasEnded}
          announce={setAnnounced}
        />
      )}
      <output className="sr-only">{chosen.type !== "unknown" && announced}</output>
    </Card>
  );
}

function Apps({
  client,
  chosen,
  hasEnded,
  announce,
}: {
  client: string;
  chosen: Exclude<Chosen, { type: "unknown" }>;
  hasEnded: boolean;
  /** Says what is shown to people who can't see it. */
  announce: (text: string) => void;
}) {
  const { t } = useTranslation();
  const session = useSession();
  const list = useRef<HTMLUListElement>(null);
  const [limit, setLimit] = useState(STEP);
  const query = useInfiniteQuery(
    grantsQuery(session, client, {
      registration: chosen.type === "app" ? chosen.id : null,
      person: chosen.type === "person" ? chosen.id : null,
      include_inactive: hasEnded,
    }),
  );
  const { data, error, isFetching, hasNextPage, fetchNextPage } = query;
  const pages = data?.pages ?? [];
  // What an earlier answer showed is not for the user any more.
  const last = isHidden(error) ? undefined : pages.at(-1);
  const hasChanged = !isConsistent(pages);
  const apps = last && !hasChanged ? appsIn(pages) : [];
  const shown = apps.slice(0, limit);
  const total = last?.registrations.length ?? 0;
  const none = {
    all: hasEnded ? t("connectedApps.none") : t("connectedApps.noneNow"),
    app: null,
    person:
      chosen.type === "person" && chosen.name !== null
        ? t("connectedApps.noneOfPerson", { name: chosen.name })
        : t("connectedApps.noneWithId"),
  }[chosen.type];

  // An app can have more approvals than fit on a page. Its row needs all of them.
  const isIncomplete = shown.some(({ summary }) => !summary) && hasNextPage;
  useEffect(() => {
    if (isIncomplete && !isFetching && !error) {
      void fetchNextPage();
    }
  }, [isIncomplete, isFetching, error, fetchNextPage]);

  const result = shown.length > 0 ? t("entries.shown", { shown: shown.length, total }) : none;
  const settled = last && !hasChanged ? result : "";
  useEffect(() => {
    // Without this text, another list is loading, which says so.
    if (settled !== null) {
      announce(settled);
    }
  }, [settled, announce]);

  if (!last) {
    return (
      <div className="flex flex-col items-start gap-3 border-t px-5 py-4 max-md:px-4">
        {error ? (
          <>
            <ErrorNote error={error} />
            <Button variant="outline" onClick={() => void query.refetch()}>
              {t("actions.retry")}
            </Button>
          </>
        ) : (
          <output className="text-muted-foreground">{t("app.loading")}</output>
        )}
      </div>
    );
  }

  if (hasChanged) {
    return (
      <div className="flex flex-col items-start gap-3 border-t px-5 py-4 max-md:px-4">
        <Note>{t("connectedApps.changedWhileLoading")}</Note>
        <Button variant="outline" disabled={isFetching} onClick={() => void query.refetch()}>
          {t("actions.retry")}
        </Button>
      </div>
    );
  }
  if (chosen.type === "app" && apps.length === 0) {
    // The ID can be that of a person, which is all that some users can see of them.
    return (
      <Apps
        client={client}
        chosen={{ type: "person", id: chosen.id, name: null }}
        hasEnded={hasEnded}
        announce={announce}
      />
    );
  }
  const showMore = async () => {
    if (isFetching) {
      return;
    }
    if (hasNextPage && apps.length < shown.length + STEP) {
      const { isFetchNextPageError } = await fetchNextPage();
      if (isFetchNextPageError) {
        return;
      }
    }
    flushSync(() => setLimit(shown.length + STEP));
    // The button moves down, or is gone.
    const next = list.current?.children[shown.length];
    if (next instanceof HTMLElement) {
      next.focus();
    }
  };
  const time = formatDateTime(new Date(Math.min(...pages.map((page) => page.observed_at)) * 1000));
  return (
    <>
      <ul ref={list}>
        {shown.map((app) => (
          <AppRow key={app.id} client={client} app={app} />
        ))}
      </ul>
      {apps.length === 0 && (
        <p className="border-t px-5 py-4 text-muted-foreground max-md:px-4">{none}</p>
      )}
      <MoreRows total={total} limit={shown.length} showMore={() => void showMore()} />
      <div className="flex flex-col gap-3 border-t px-5 py-3 text-sm text-muted-foreground max-md:px-4">
        {error && (
          <div className="flex flex-col items-start gap-3">
            <ErrorNote error={error} />
            <Button variant="outline" disabled={isFetching} onClick={() => void query.refetch()}>
              {t("actions.retry")}
            </Button>
          </div>
        )}
        <p>
          {t("connectedApps.asOf", { time })}{" "}
          {pages.some(({ partial }) => partial) && t("connectedApps.partial")}
        </p>
      </div>
    </>
  );
}

/** How many of the people are named, if there are more than fit. */
const NAMED = 2;

function AppRow({ client, app }: { client: string; app: ConnectedApp }) {
  const { t } = useTranslation();
  const badgeOf = useStateBadge();
  const { people, peopleCount: count, summary } = app;
  const isShort = count > NAMED + 1 || people.length < count;
  const named = isShort ? people.slice(0, NAMED) : people;
  const rest = count - named.length;
  const names = new Intl.ListFormat(undefined, { type: "conjunction" }).format(
    rest > 0 ? [...named, t("connectedApps.others", { count: rest })] : named,
  );
  return (
    <li tabIndex={-1} className={rowStyle}>
      <div className="min-w-0 flex-[1_1_15rem] wrap-anywhere">
        <Link
          to="/oauth2-clients/$id/apps/$app"
          params={{ id: client, app: app.id }}
          className="font-medium text-link hover:underline"
        >
          <bdi>{app.name ?? t("connectedApps.unnamed")}</bdi>
        </Link>
        <p className="text-muted-foreground">{names}</p>
      </div>
      {summary && summary.state !== "active" && <Badge {...badgeOf(summary.state)} />}
      {summary && (
        <p className="ml-auto text-muted-foreground">
          {t("connectedApps.approvedOn", {
            date: formatLongDay(new Date(summary.approvedAt * 1000)),
          })}
        </p>
      )}
    </li>
  );
}
