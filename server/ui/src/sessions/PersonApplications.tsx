import { useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import type { Application } from "@/api/sessions";
import type { EntryState } from "@/administration/EntryPage";
import { useDialog } from "@/administration/useDialog";
import { InfoNote } from "@/layout/Note";
import { LoadError, LoadingCard } from "@/layout/PageStatus";
import { ApplicationsCard, EndApplicationDialog } from "./ApplicationsCard";
import { applicationsQuery } from "./queries";

/** The applications that a person signed in to. */
export function PersonApplications({ state, title }: { state: EntryState; title: string }) {
  const { t } = useTranslation();
  const { uuid, canSee, canRemove } = state.entry;
  const isVisible = canSee("oauth2_session");
  const { data, error, refetch } = useQuery({ ...applicationsQuery(uuid), enabled: isVisible });
  const denied = t("sessions.deniedOf", { name: title });
  const { dialog, isOffered, open, close } = useDialog<Application>(
    state,
    canRemove("oauth2_session"),
    denied,
  );
  const retry = error && <LoadError error={error} onRetry={() => void refetch()} />;
  if (!isVisible) {
    return <InfoNote>{t("entries.hidden")}</InfoNote>;
  }
  if (!data) {
    return error ? retry : <LoadingCard />;
  }
  const person = { name: title };
  return (
    <>
      {!isOffered && <InfoNote>{denied}</InfoNote>}
      {/* An earlier list can have what ended since. */}
      {retry ?? (
        <ApplicationsCard
          applications={data}
          person={person}
          onEnd={isOffered ? open : undefined}
        />
      )}
      {dialog && (
        <EndApplicationDialog account={uuid} application={dialog} person={person} onClose={close} />
      )}
    </>
  );
}
