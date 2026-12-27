import { useTranslation } from "react-i18next";
import type { Status } from "@/api/scimOutbound";
import { Alert } from "@/components/ui/alert";

// Allow the five-minute reporting interval beyond the hourly full scan.
// This threshold is only a display warning and never controls the writer.
const STALE_SECONDS = 65 * 60;
// Browser and server clocks may differ slightly when a fresh report arrives.
const CLOCK_TOLERANCE_SECONDS = 60;

function Timestamp({ seconds }: { seconds: number | null }) {
  const { t } = useTranslation();
  if (seconds === null) return t("health.notReported");
  const iso = new Date(seconds * 1000).toISOString();
  return <time dateTime={iso}>{iso}</time>;
}

export function Health({ status, checkedAt }: { status: Status; checkedAt: number }) {
  const { t } = useTranslation();
  const { health } = status;
  return (
    <section className="grid gap-3 border-t pt-3" aria-labelledby="writer-health">
      <h3 id="writer-health" className="font-semibold">
        {t("health.title")}
      </h3>
      {health ? (
        <Report status={status} health={health} now={Math.floor(checkedAt / 1000)} />
      ) : (
        <p>{t("scim.healthUnavailable")}</p>
      )}
    </section>
  );
}

function Report({
  status,
  health,
  now,
}: {
  status: Status;
  now: number;
  health: NonNullable<Status["health"]>;
}) {
  const { t } = useTranslation();
  const {
    seen_at,
    completed_at,
    held,
    unresolved,
    failure,
    recovery_required,
    drained,
    suspension_due_since,
  } = health;
  const stale = seen_at !== null && now - seen_at > STALE_SECONDS;
  const future = seen_at !== null && seen_at - now > CLOCK_TOLERANCE_SECONDS;
  const empty =
    status.outstanding === 0 &&
    status.pending_suspensions === 0 &&
    !held &&
    !unresolved &&
    suspension_due_since === null;
  const check = failure?.quarantined_until ?? null;

  return (
    <>
      {seen_at === null && <p>{t("health.noObservation")}</p>}
      {empty && seen_at !== null && !future && !stale && !drained && <p>{t("health.idle")}</p>}
      {(stale || future || failure || recovery_required || suspension_due_since !== null) && (
        <Alert className="gap-2">
          {stale && <p>{t("health.stale")}</p>}
          {future && <p>{t("health.clock")}</p>}
          {suspension_due_since !== null && (
            <p>
              {t("health.suspension", {
                time: new Date(suspension_due_since * 1000).toISOString(),
              })}
            </p>
          )}
          {failure && (
            <p>
              {
                {
                  credential_rejected: t("health.rejected"),
                  unreachable: t("health.unreachable"),
                  unavailable: t("health.unavailable"),
                  incomplete_addresses: t("health.incompleteAddresses"),
                }[failure.reason]
              }
            </p>
          )}
          {check !== null && <p>{check > now ? t("health.quarantined") : t("health.waiting")}</p>}
          {recovery_required && <p>{t("health.recovery")}</p>}
        </Alert>
      )}
      <dl className="grid gap-3 md:grid-cols-2">
        <div>
          <dt className="text-muted-foreground">{t("health.seen")}</dt>
          <dd>
            <Timestamp seconds={seen_at} />
          </dd>
        </div>
        <div>
          <dt className="text-muted-foreground">{t("health.completed")}</dt>
          <dd>
            <Timestamp seconds={completed_at} />
          </dd>
        </div>
        <div>
          <dt className="text-muted-foreground">{t("health.held")}</dt>
          <dd>{held}</dd>
        </div>
        <div>
          <dt className="text-muted-foreground">{t("health.unresolved")}</dt>
          <dd>{unresolved}</dd>
        </div>
        {failure && (
          <div>
            <dt className="text-muted-foreground">{t("health.failure")}</dt>
            <dd>
              <Timestamp seconds={failure.since} />
            </dd>
          </div>
        )}
        {check !== null && (
          <div>
            <dt className="text-muted-foreground">{t("health.check")}</dt>
            <dd>
              <Timestamp seconds={check} />
            </dd>
          </div>
        )}
      </dl>
      <p>{drained ? t("health.drained") : t("health.notDrained")}</p>
      {(drained || recovery_required || stale || unresolved > 0) && <p>{t("health.authority")}</p>}
    </>
  );
}
