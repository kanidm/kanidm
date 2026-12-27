import { onlineManager, useIsMutating, useMutation, useQuery } from "@tanstack/react-query";
import { Link, useNavigate, useParams } from "@tanstack/react-router";
import { useLayoutEffect, useRef, useState, useSyncExternalStore } from "react";
import { useTranslation } from "react-i18next";
import { commit, getStatus, uuidPattern, type Status } from "@/api/scimOutbound";
import { Card } from "@/components/Card";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { PageTitle } from "@/layout/PageTitle";
import { useSession } from "@/session/SessionGate";
import { Explain } from "./provisioning/Explain";
import { Recovery } from "./provisioning/Recovery";
import { Health } from "./provisioning/Health";
import { Rules } from "./provisioning/Rules";
import { Settings } from "./provisioning/Settings";
import { Writer, canDispatch, writerResult } from "./provisioning/Writer";
import { textField, Failure, uuidInput } from "./provisioning/shared";

export function ProvisioningPage() {
  const { t } = useTranslation();
  const navigate = useNavigate();
  return (
    <>
      <PageTitle>{t("scim.title")}</PageTitle>
      <Card>
        <form
          className="grid justify-items-start gap-4"
          onSubmit={(event) => {
            event.preventDefault();
            const destination = textField(
              new FormData(event.currentTarget),
              "destination",
            ).toLowerCase();
            void navigate({ to: "/scim-outbound/$destination", params: { destination } });
          }}
        >
          <label className="w-full">
            {t("scim.destination")}
            <input {...uuidInput} name="destination" />
          </label>
          <Button type="submit">{t("scim.open")}</Button>
        </form>
      </Card>
    </>
  );
}

export function DestinationPage() {
  const { destination } = useParams({ from: "/session/scim-outbound/$destination" });
  const { t } = useTranslation();
  return (
    <>
      <PageTitle>{t("scim.title")}</PageTitle>
      <Link to="/scim-outbound" className="w-fit text-link underline">
        {t("scim.lookup")}
      </Link>
      {new RegExp(`^${uuidPattern}$`).test(destination) ? (
        <Destination key={destination} id={destination.toLowerCase()} />
      ) : (
        <Alert>{t("scim.invalidId")}</Alert>
      )}
    </>
  );
}

function Destination({ id }: { id: string }) {
  const { t } = useTranslation();
  const session = useSession();
  const [generation, setGeneration] = useState(0);
  const writing = useIsMutating({ mutationKey: ["scim-outbound", id] }) > 0;
  const status = useQuery({
    queryKey: ["scim-outbound", session.uuid, id, session.privilege.state, generation],
    queryFn: ({ signal }) => getStatus(id, signal),
    refetchInterval: (query) => (!writing && query.state.data?.health ? 60_000 : false),
    gcTime: 0,
  });
  const [saved, setSaved] = useState<Feedback>();
  const [failure, setFailure] = useState<Error>();
  const feedback = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    if ((saved || failure) && !writing) feedback.current?.focus();
  }, [saved, failure, writing]);
  const refresh = () => setGeneration((n) => n + 1);
  return (
    <div className="grid min-w-0 grid-cols-1 gap-5 wrap-anywhere">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p>
          {t("scim.destination")} <code>{id}</code>
        </p>
        <Button
          variant="ghost"
          disabled={status.isFetching || writing}
          onClick={() => {
            setSaved(undefined);
            setFailure(undefined);
            refresh();
          }}
        >
          {t("scim.refresh")}
        </Button>
      </div>
      <div ref={feedback} tabIndex={-1} className="empty:hidden">
        {!writing && failure && (
          <>
            <Failure error={failure} write />
            <p>{t("scim.reload")}</p>
          </>
        )}
        {!writing &&
          saved &&
          (saved.blocked ? <Alert>{saved.text}</Alert> : <output>{saved.text}</output>)}
      </div>
      {status.isPending ? (
        <output>{t("app.loading")}</output>
      ) : status.error ? (
        <Failure error={status.error} />
      ) : (
        <>
          <Summary status={status.data} checkedAt={status.dataUpdatedAt} />
          <Operator
            key={JSON.stringify([
              status.data.revision,
              status.data.access,
              status.data.policy,
              status.data.designation,
              status.data.local_activation,
              session.privilege.state,
            ])}
            status={status.data}
            reviewEpoch={generation}
            refreshing={status.isFetching}
            busy={writing}
            failed={!!failure}
            onError={setFailure}
            onStart={() => {
              setSaved(undefined);
              setFailure(undefined);
            }}
            onSave={(result) => {
              setSaved(result);
              refresh();
            }}
          />
        </>
      )}
    </div>
  );
}

type Feedback = { text: string; blocked: boolean };

function Operator({
  status,
  reviewEpoch,
  refreshing,
  busy,
  onSave,
  onStart,
  onError,
  failed,
}: {
  status: Status;
  reviewEpoch: number;
  refreshing: boolean;
  busy: boolean;
  onSave: (result: Feedback) => void;
  onStart: () => void;
  onError: (error: Error) => void;
  failed: boolean;
}) {
  const { t } = useTranslation();
  const { privilege } = useSession();
  const online = useSyncExternalStore(
    (notify) => onlineManager.subscribe(notify),
    () => onlineManager.isOnline(),
  );
  const active = privilege.state === "active";
  // The credential is read once from the input and never held in React Query variables.
  const credential = useRef<HTMLInputElement>(null);
  const save = useMutation({
    mutationKey: ["scim-outbound", status.destination],
    onMutate: onStart,
    // The parent survives status-key changes, including while this request is in flight.
    onError,
    mutationFn: (command: Save) => {
      if (command !== "set") return commit(status, command);
      const input = credential.current;
      if (!input?.value) throw new Error();
      const token = input.value;
      input.value = "";
      return commit(status, { set_credential: { revision: status.revision, token } });
    },
    gcTime: 0,
    onSuccess: (reply) => {
      if (typeof reply === "object" && "applied" in reply)
        onSave({ blocked: false, text: t("scim.saved", { revision: reply.applied.revision }) });
      else onSave(writerResult(t, reply));
    },
  });
  const idle = save.isIdle && !failed;
  return (
    <>
      {active && idle && !busy && <Writer status={status} save={save.mutate} />}
      {active && idle && online && (
        <Recovery
          // Ignore observation timestamps: an identical background poll preserves the review.
          key={JSON.stringify([
            reviewEpoch,
            status.destination,
            status.revision,
            status.designation,
            status.local_activation,
            status.enabled,
            status.paused,
            status.configured,
            status.pending_suspensions,
            status.outstanding,
            status.health?.recovery_required,
            status.health?.unresolved,
            status.health?.held,
            status.health?.drained,
            status.health?.suspension_due_since,
            status.health?.failure,
          ])}
          status={status}
          busy={busy || refreshing}
          save={save.mutate}
          onStart={onStart}
        />
      )}
      {/* Saved rules and policy can be visible while the server withholds an explanation. */}
      {status.policy !== null && (
        <Explain status={status} active={active && idle && !busy} save={save.mutate} />
      )}
      {privilege.state === "reauth_required" && <p>{t("scim.changesReauthRequired")}</p>}
      {save.isPending && <output>{t("scim.saving")}</output>}
      <fieldset className="grid min-w-0 grid-cols-1 gap-5" disabled={!idle || busy}>
        <Rules
          key={save.status}
          status={status}
          active={active && idle && !busy}
          save={save.mutate}
        />
        {active && !failed && !save.isError && (
          <Settings status={status} save={save.mutate} credential={credential} />
        )}
      </fieldset>
    </>
  );
}

export type Save = Exclude<Parameters<typeof commit>[1], { set_credential: unknown }> | "set";

function Summary({ status: s, checkedAt }: { status: Status; checkedAt: number }) {
  const { t } = useTranslation();
  return (
    <Card className="grid gap-4">
      <h2 className="text-lg font-semibold">{t("scim.status")}</h2>
      <dl className="grid gap-3 md:grid-cols-2">
        {[
          [
            t("scim.provisioning"),
            !s.enabled ? t("scim.disabled") : s.paused ? t("writer.pauseState") : t("scim.enabled"),
          ],
          [
            t("writer.local"),
            {
              active: t("writer.active"),
              inactive: t("writer.inactiveState"),
              not_designated: t("writer.other"),
              unavailable: t("writer.unavailableState"),
            }[s.local_activation],
          ],
          ...(s.access.credential
            ? [
                [
                  t("writer.lastTest"),
                  s.last_credential_test === null
                    ? t("writer.noTest")
                    : new Date(s.last_credential_test * 1000).toISOString(),
                ],
              ]
            : []),
          [t("scim.credential"), s.configured ? t("scim.configured") : t("scim.missing")],
          [t("scim.outstanding"), s.outstanding],
          [t("scim.suspensions"), s.pending_suspensions],
          [t("scim.replica"), s.designation?.replica ?? t("scim.none")],
          [t("scim.generation"), s.designation?.generation ?? t("scim.none")],
          [t("scim.threshold"), s.loss_threshold],
          [t("scim.revision"), s.revision],
          ...(s.endpoint ? [[t("scim.endpoint"), s.endpoint]] : []),
          ...(s.policy
            ? [
                [
                  t("scim.policy"),
                  t("scim.policySummary", {
                    username:
                      s.policy.username_format === "email"
                        ? t("scim.emailUsernames")
                        : t("scim.unrestrictedUsernames"),
                    email:
                      s.policy.email_mode === "managed_aliases"
                        ? t("scim.managedAliases")
                        : t("scim.contactAddresses"),
                  }),
                ],
                [
                  t("scim.allowedDomains"),
                  s.policy.allowed_domains.join(", ") ||
                    (s.policy.email_mode === "managed_aliases"
                      ? t("scim.noDomainsAllowed")
                      : t("scim.noDomainRestriction")),
                ],
                [
                  t("scim.primaryDomainCap"),
                  s.policy.one_per_person_per_domain ? t("scim.oneAccount") : t("scim.none"),
                ],
              ]
            : []),
        ].map(([label, value]) => (
          <div key={label}>
            <dt className="text-muted-foreground">{label}</dt>
            <dd>{value}</dd>
          </div>
        ))}
      </dl>
      {!canDispatch(s) && <p>{t("writer.noDispatch")}</p>}
      <Health status={s} checkedAt={checkedAt} />
    </Card>
  );
}
