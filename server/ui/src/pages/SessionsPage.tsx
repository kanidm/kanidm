import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import type { Application, Login } from "@/api/sessions";
import { LoadError, LoadingCard } from "@/layout/PageStatus";
import { PageTitle } from "@/layout/PageTitle";
import { useSession } from "@/session/SessionGate";
import { ApplicationsCard, EndApplicationDialog } from "@/sessions/ApplicationsCard";
import { EndLoginDialog, LoginsCard } from "@/sessions/LoginsCard";
import { ownSessionsQuery } from "@/sessions/queries";

/** What is signed in to the user's own account, for example on a device that they lost. */
export function SessionsPage() {
  const { t } = useTranslation();
  const session = useSession();
  const { data, error, refetch } = useQuery(ownSessionsQuery(session));
  const [application, setApplication] = useState<Application | null>(null);
  const [login, setLogin] = useState<Login | null>(null);
  return (
    <>
      <div className="flex flex-col gap-1">
        <PageTitle>{t("sessions.title")}</PageTitle>
        <p className="max-w-[70ch] text-muted-foreground">{t("sessions.intro")}</p>
      </div>
      {!data && !error && <LoadingCard />}
      {/* Not with an earlier list, which can have what ended since, or lack what is new. */}
      {error && <LoadError error={error} onRetry={() => void refetch()} />}
      {data && !error && (
        <>
          <ApplicationsCard applications={data.applications} onEnd={setApplication} />
          <LoginsCard logins={data.logins} onEnd={setLogin} />
        </>
      )}
      {application && (
        <EndApplicationDialog
          account={session.uuid}
          application={application}
          onClose={() => setApplication(null)}
        />
      )}
      {login && (
        <EndLoginDialog
          login={login}
          applications={data?.applications ?? []}
          onClose={() => setLogin(null)}
        />
      )}
    </>
  );
}
