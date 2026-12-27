import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import type { Summary } from "@/api/scimOutbound";
import { PageHeader } from "@/administration/PageHeader";
import {
  ListTable,
  NewButton,
  NoMatches,
  Notice,
  Problem,
  SearchBar,
  useSearch,
} from "@/administration/listParts";
import { Card } from "@/components/Card";
import { administrationQuery, isOffered } from "@/entry/queries";
import { useWhenUnlocked } from "@/entry/useWhenUnlocked";
import { InfoNote } from "@/layout/Note";
import { NewDestinationDialog } from "@/provisioning/NewDestinationDialog";
import { StateBadge } from "@/provisioning/StateBadge";
import { titleOf, troubleOf, type Trouble } from "@/provisioning/describe";
import { destinationsQuery } from "@/provisioning/queries";
import { useSession } from "@/session/SessionGate";

/** The applications that the server sends accounts to. */
export function ProvisioningPage() {
  const { t } = useTranslation();
  const administration = useQuery(administrationQuery);
  const access = administration.data?.scim_outbound;
  const canView = isOffered(access);
  const list = useQuery({ ...destinationsQuery(useSession()), enabled: canView });
  const [isAdding, setIsAdding] = useState(false);
  const add = useWhenUnlocked(true, () => setIsAdding(true));
  const { error, refetch } = canView ? list : administration;
  return (
    <>
      <PageHeader title={t("provisioning.title")} subtitle={t("provisioning.description")}>
        {access?.create && <NewButton onClick={() => add(null)}>{t("provisioning.new")}</NewButton>}
      </PageHeader>
      {canView && list.data && list.error && <InfoNote>{t("errors.stale")}</InfoNote>}
      <Card className="overflow-hidden p-0">
        {canView && list.data ? (
          <Destinations
            destinations={list.data}
            readAt={list.dataUpdatedAt}
            isOld={list.isPlaceholderData}
          />
        ) : (
          <Problem
            texts={{ failed: t("provisioning.failed"), denied: t("provisioning.listDenied") }}
            isDenied={administration.data !== undefined && !canView}
            error={error}
            onRetry={() => void refetch()}
          />
        )}
      </Card>
      {isAdding && <NewDestinationDialog onClose={() => setIsAdding(false)} />}
    </>
  );
}

interface Listed {
  destination: Summary;
  title: string;
  trouble: Trouble | null;
}

const stateOf = ({ destination, trouble }: Listed) => (
  <StateBadge destination={destination} trouble={trouble} />
);

function Destinations({
  destinations,
  readAt,
  isOld,
}: {
  destinations: Summary[];
  readAt: number;
  isOld: boolean;
}) {
  const { t } = useTranslation();
  const search = useSearch();
  const { searched } = search;
  const matches = destinations
    .map((destination): Listed => ({
      destination,
      title: titleOf({ name: destination.name, uuid: destination.destination }),
      trouble: troubleOf(destination, readAt),
    }))
    .filter(({ title, destination: { endpoint } }) =>
      [title, endpoint].some((text) => text?.toLowerCase().includes(searched.toLowerCase())),
    )
    .toSorted((a, b) => a.title.localeCompare(b.title));
  const total = matches.length;
  return (
    <>
      <SearchBar label={t("provisioning.search")} search={search} />
      {total > 0 && (
        <ListTable
          rows={matches}
          keyOf={({ destination }) => destination.destination}
          renderName={({ destination, title }) => (
            <Link
              to="/provisioning/$id"
              params={{ id: destination.destination }}
              className="font-medium text-link hover:underline"
            >
              {title}
            </Link>
          )}
          columns={[
            {
              key: "address",
              title: t("provisioning.address"),
              cell: ({ destination }) => destination.endpoint,
            },
            {
              key: "status",
              title: t("provisioning.status"),
              cell: stateOf,
            },
          ]}
          isOld={isOld}
        />
      )}
      {total === 0 && destinations.length > 0 && <NoMatches search={search} />}
      {destinations.length === 0 && (
        <Notice title={t("provisioning.none")} text={t("entries.noneText")} />
      )}
      <output className="sr-only">
        {total > 0 && t("entries.range", { first: 1, last: total, total })}
      </output>
    </>
  );
}
