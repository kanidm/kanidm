import { queryOptions, useQuery } from "@tanstack/react-query";
import { SearchIcon } from "lucide-react";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { getApplications } from "@/api/applications";
import { WelcomeCard } from "@/branding/WelcomeCard";
import { useSite } from "@/branding/site";
import { ApplicationTile } from "@/components/ApplicationTile";
import { Card } from "@/components/Card";
import { inputStyle } from "@/components/Field";
import { LoadError, LoadingCard } from "@/layout/PageStatus";
import { PageTitle } from "@/layout/PageTitle";
import { useSession } from "@/session/SessionGate";
import { cn } from "cn";

const applicationsQuery = queryOptions({
  queryKey: ["applications"],
  queryFn: ({ signal }) => getApplications(signal),
});

/** The first page after signing in. */
export function ApplicationsPage() {
  const { t } = useTranslation();
  const { display_name } = useSession();
  const { welcome } = useSite().look;
  const { data: applications, error, refetch } = useQuery(applicationsQuery);
  const [search, setSearch] = useState("");
  const text = search.trim();
  const found = applications?.filter(({ displayName }) =>
    displayName.toLowerCase().includes(text.toLowerCase()),
  );
  return (
    <>
      <div
        className={cn(
          "flex flex-wrap items-center justify-between gap-3",
          // The search is below the card, in place of beside the heading.
          welcome && "gap-y-5",
        )}
      >
        <PageTitle>{t("applications.title")}</PageTitle>
        {welcome && <WelcomeCard heading={welcome.heading} name={display_name} />}
        {applications && applications.length > 0 && (
          <div className="relative flex-[0_1_18.75rem] max-md:flex-[1_1_100%]">
            <SearchIcon
              className="absolute top-1/2 left-3 size-4.5 -translate-y-1/2"
              strokeWidth={1.8}
              aria-hidden
            />
            <input
              type="search"
              aria-label={t("applications.search")}
              placeholder={t("applications.search")}
              className={cn(inputStyle, "pl-10")}
              value={search}
              onChange={(event) => setSearch(event.target.value)}
            />
          </div>
        )}
      </div>
      {!applications &&
        (error ? <LoadError error={error} onRetry={() => void refetch()} /> : <LoadingCard />)}
      {applications?.length === 0 && (
        <Card className="flex flex-col items-center gap-2 py-11 text-center">
          <h2 className="text-lg font-semibold">{t("applications.emptyTitle")}</h2>
          <p className="text-muted-foreground">{t("applications.empty")}</p>
        </Card>
      )}
      {found && found.length > 0 && (
        <ul className="grid grid-cols-[repeat(auto-fill,minmax(min(14.375rem,100%),1fr))] gap-3.5">
          {found.map((application) => (
            <li key={application.name}>
              <ApplicationTile {...application} />
            </li>
          ))}
        </ul>
      )}
      <output className="wrap-anywhere text-muted-foreground empty:hidden">
        {text && found?.length === 0 && t("applications.noMatch", { search: text })}
      </output>
    </>
  );
}
