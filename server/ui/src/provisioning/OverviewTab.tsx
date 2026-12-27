import { useNavigate } from "@tanstack/react-router";
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { CheckIcon } from "lucide-react";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { explain, operate, type Details } from "@/api/scimOutbound";
import { CardHeader, MoreRows, Row, RowsCard, rowStyle, useMore } from "@/administration/RowsCard";
import { Badge } from "@/components/Badge";
import { Card } from "@/components/Card";
import { Button } from "@/components/ui/button";
import { Detail } from "@/entry/DetailsCard";
import { titleOf as entryTitle } from "@/entry/describe";
import { ENTRIES_KEY } from "@/entry/queries";
import { CheckPersonDialog } from "./CheckPersonDialog";
import { EntryLink } from "./EntryLink";
import {
  canHaveAccounts,
  canOperate,
  isActive,
  isStuck,
  sortedRules,
  titleOf,
  type Trouble,
} from "./describe";
import { useEntries } from "./queries";
import type { DestinationActions } from "./rights";
import { formatSeconds, useAccountText } from "./texts";
import { useOperation, type DestinationState } from "./useActions";

export type Tab = "overview" | "rules" | "connection" | "advanced";

interface Props {
  state: DestinationState;
  actions: DestinationActions;
  onShow: (tab: Tab) => void;
}

/** Whether everything works, and otherwise what to do. */
export function OverviewTab(props: Props) {
  const { state } = props;
  const { enabled, paused, health, outstanding } = state.status;
  if (!enabled) {
    return <Steps {...props} />;
  }
  const isUpToDate = !state.trouble && outstanding === 0 && health?.completed_at !== null;
  return (
    <>
      <TroubleAlert {...props} />
      <StatusCard {...props} />
      {!isStuck(state.trouble) && !paused && health && (health.held > 0 || isUpToDate) && (
        <HeldCard state={state} count={health.held} />
      )}
    </>
  );
}

/** What is left to do before the destination can be turned on. */
function Steps({ state: { status, app }, actions: { isOffered, open } }: Props) {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const rules = sortedRules(status.rules ?? {}).filter(([, { retired }]) => !retired);
  const [first] = rules;
  const isHere = isActive(status);
  const steps = [
    {
      title: t("provisioning.stepToken"),
      text: t("provisioning.stepTokenText", { app }),
      isDone: status.configured,
      isOptional: false,
      action: isOffered("setToken") && t("provisioning.stepTokenAction"),
      start: () => open("setToken"),
    },
    {
      title: t("provisioning.stepRule"),
      text:
        status.rules || !status.access.enable
          ? t("provisioning.stepRuleText")
          : t("provisioning.rulesHidden"),
      isDone: rules.some(([, { sources }]) => sources.length > 0),
      // Even if no rule gives an account now, those from before can have to be suspended.
      isOptional: canHaveAccounts(status),
      action: first
        ? t("provisioning.stepRuleOpen")
        : isOffered("addRule") && t("provisioning.stepRuleAction"),
      start: () =>
        first
          ? void navigate({
              to: "/provisioning/$id/rules/$rule",
              params: { id: status.destination, rule: first[0] },
            })
          : open("addRule"),
    },
    {
      title: t("provisioning.stepServer"),
      text:
        status.designation && status.local_activation === "not_designated"
          ? t("provisioning.stepServerElsewhere")
          : t("provisioning.stepServerText"),
      isDone: isHere,
      isOptional: false,
      action: isOffered("use") && t("provisioning.use"),
      start: () => open("use"),
    },
  ];
  const isReady = steps.every(({ isDone, isOptional }) => isDone || isOptional);
  return (
    <Card className="overflow-hidden p-0">
      <CardHeader
        title={t("provisioning.setUp")}
        description={t("provisioning.setUpText", { app })}
      />
      <ol>
        {[
          ...steps,
          {
            title: t("provisioning.stepOn"),
            text: t("provisioning.stepOnText"),
            isDone: false,
            action: isReady && isOffered("turnOn") && t("provisioning.turnOn"),
            start: () => open("turnOn"),
          },
        ].map(({ title, text, isDone, action, start }, index) => (
          <li key={title} className={rowStyle}>
            <span
              aria-hidden
              className={
                isDone
                  ? "grid size-7 shrink-0 place-items-center rounded-full bg-success-soft text-success"
                  : "grid size-7 shrink-0 place-items-center rounded-full border border-input text-sm font-medium"
              }
            >
              {isDone ? <CheckIcon className="size-4" /> : index + 1}
            </span>
            <div className="min-w-0 flex-[1_1_13.75rem] wrap-anywhere">
              <p className="font-medium">{title}</p>
              <p className="text-muted-foreground">{text}</p>
            </div>
            {isDone && <Badge tone="success">{t("actions.done")}</Badge>}
            {!isDone && action && (
              <Button variant="outline" onClick={start}>
                {action}
              </Button>
            )}
          </li>
        ))}
      </ol>
    </Card>
  );
}

/** Why not everything is sent, and what helps. */
function TroubleAlert({
  state: { status, details, app, trouble },
  actions: { isOffered, open },
  onShow,
}: Props) {
  const { t } = useTranslation();
  const overdue = usePending(details);
  const { pending_suspensions: pending, health } = status;
  if (!trouble || trouble === "held") {
    return null;
  }
  const {
    failure = null,
    seen_at: seenAt = null,
    suspension_due_since: dueSince = null,
  } = health ?? {};
  // People who should have lost their access matter most, whatever else is wrong.
  const stillHas =
    pending > 0 &&
    (pending === 1 && overdue
      ? t("provisioning.stillHasOne", { name: overdue })
      : t("provisioning.stillHas", { count: pending }));
  const nothingSent = [
    failure && t("provisioning.nothingSince", { date: formatSeconds(failure.since) }),
    stillHas,
  ];
  const connection = {
    label: t("provisioning.seeConnection"),
    start: () => onShow("connection"),
  };
  const server = { label: t("provisioning.seeServer"), start: () => onShow("advanced") };
  const nextTry = failure?.quarantined_until;
  const retry = [
    ...nothingSent,
    nextTry && t("provisioning.nextTry", { date: formatSeconds(nextTry) }),
    t("provisioning.checkRunning", { app }),
  ];
  const texts: Record<
    Exclude<Trouble, "held">,
    {
      title: string;
      text: (string | false | null | undefined | 0)[];
      action?: { label: string; start: () => void } | false;
    }
  > = {
    noServer: {
      title: t("provisioning.noServerTitle", { app }),
      text: [t("provisioning.noServerText"), stillHas],
      action: isOffered("use") && { label: t("provisioning.use"), start: () => open("use") },
    },
    stopped: {
      title: t("provisioning.stoppedTitle", { app }),
      text: [t("provisioning.stoppedText"), stillHas],
      action: server,
    },
    silent: {
      title: t("provisioning.silentTitle"),
      text: [
        seenAt !== null && t("provisioning.silentText", { date: formatSeconds(seenAt) }),
        stillHas,
      ],
      action: server,
    },
    refused: {
      title: t("provisioning.refusedTitle", { app }),
      text: nothingSent,
      action: isOffered("setToken") && {
        label: t("provisioning.replaceTokenShort"),
        start: () => open("setToken"),
      },
    },
    unreachable: {
      title: t("provisioning.unreachableTitle", { app }),
      text: retry,
      action: connection,
    },
    unavailable: {
      title: t("provisioning.unavailableTitle", { app }),
      text: retry,
      action: connection,
    },
    recovery: {
      title: t("provisioning.recoveryTitle", { app }),
      text: [t("provisioning.recoveryText"), stillHas],
      action: isOffered("recover") && {
        label: t("provisioning.checkNow"),
        start: () => open("recover"),
      },
    },
    addresses: {
      title: t("provisioning.addressesTitle", { app }),
      text: [t("provisioning.addressesText", { app }), stillHas],
      action: connection,
    },
    overdue: {
      title:
        pending === 1 && overdue
          ? t("provisioning.overdueTitleOne", { name: overdue, app })
          : t("provisioning.overdueTitle", { count: pending, app }),
      text: [
        dueSince !== null &&
          t("provisioning.overdueText", { count: pending, date: formatSeconds(dueSince) }),
        t("provisioning.overdueAdvice", { count: pending, app }),
      ],
    },
  };
  const { title, text, action } = texts[trouble];
  return (
    <div
      role="alert"
      className="flex flex-wrap items-center gap-3 rounded-xl border border-destructive bg-destructive-soft px-5 py-3.5"
    >
      <div className="flex-[1_1_18.75rem] wrap-anywhere">
        <h2 className="text-lg font-semibold">{title}</h2>
        <p>{text.filter(Boolean).join(" ")}</p>
      </div>
      {action && (
        <Button variant="outline" onClick={action.start}>
          {action.label}
        </Button>
      )}
    </div>
  );
}

/** The name of somebody whose account should be suspended. */
function usePending(details: Details | null): string | null {
  const [first] = details?.pending_suspensions ?? [];
  const person = useEntries(first ? [first.person] : [])
    .values()
    .next().value;
  return person ? entryTitle(person) : null;
}

function StatusCard({ state, actions: { isOffered, open } }: Props) {
  const { t } = useTranslation();
  const [isChecking, setIsChecking] = useState(false);
  const { status, app, trouble } = state;
  const { paused, health, outstanding } = status;
  const isPartial = trouble === "addresses" || trouble === "recovery";
  const sending = paused
    ? t("provisioning.paused")
    : isStuck(trouble)
      ? t("provisioning.notWorking")
      : isPartial
        ? t("provisioning.onlySome")
        : t("clients.yes");
  return (
    <Card className="flex flex-col gap-2">
      <div className="flex min-h-10 flex-wrap items-center justify-between gap-3">
        <h2 className="text-lg font-semibold">{t("provisioning.status")}</h2>
        <div className="flex flex-wrap gap-2">
          {status.rules && (
            <Button variant="outline" onClick={() => setIsChecking(true)}>
              {t("provisioning.checkPerson")}
            </Button>
          )}
          {paused
            ? isOffered("resume") && (
                <Button variant="outline" onClick={() => open("resume")}>
                  {t("provisioning.resume")}
                </Button>
              )
            : isOffered("pause") && (
                <Button variant="outline" onClick={() => open("pause")}>
                  {t("provisioning.pause")}
                </Button>
              )}
        </div>
      </div>
      <dl>
        <Detail name={t("provisioning.sending")}>{sending}</Detail>
        <Detail name={t("provisioning.lastCheck")}>
          {health && health.completed_at !== null
            ? formatSeconds(health.completed_at)
            : t("provisioning.notYet")}
        </Detail>
        <Detail name={t("provisioning.waiting")}>
          {outstanding > 0
            ? t("provisioning.changes", { count: outstanding })
            : health?.completed_at == null
              ? // New accounts only count once it has read the application.
                t("provisioning.notKnown")
              : t("provisioning.nothing")}
        </Detail>
        <Detail name={t("provisioning.people")}>{status.active_people}</Detail>
        {health !== null && health.unresolved > 0 && (
          <Detail name={t("provisioning.unlinkedAccounts", { app })}>{health.unresolved}</Detail>
        )}
      </dl>
      {isChecking && <CheckPersonDialog state={state} onClose={() => setIsChecking(false)} />}
    </Card>
  );
}

/** The accounts that wait until somebody does something. */
function HeldCard({ state, count }: { state: DestinationState; count: number }) {
  const { t } = useTranslation();
  const { details, status, app } = state;
  const held = details?.held;
  // Each of them is a question to the server.
  const { list, limit, showMore } = useMore();
  const [name, setName] = useState("");
  const { start, isPending } = useOperation(
    state,
    status.access.retry,
    (what: { person: string; rule: string; revision: string }) => operate(status, "retry", what),
    () => t("provisioning.checked", { name }),
  );
  const canRetry = canOperate(status) && (!state.isKnown || status.access.retry);
  return (
    <RowsCard
      title={t("provisioning.attention")}
      description={t("provisioning.attentionText")}
      button={null}
      none={
        count === 0
          ? t("provisioning.attentionNone")
          : !held?.length && t("provisioning.attentionHidden", { count })
      }
      list={list}
      more={<MoreRows total={held?.length ?? 0} limit={limit} showMore={showMore} />}
    >
      {held?.slice(0, limit).map(({ assignment, person, rule }) =>
        person ? (
          <HeldRow
            key={assignment}
            destination={status.destination}
            // The reason can change with each report of the server that sends the changes.
            report={`${status.revision} ${status.health?.seen_at}`}
            app={app}
            person={person}
            rule={rule}
            ruleTitle={rule && titleOf({ ...status.rules?.[rule], uuid: rule })}
            isPending={isPending}
            onRetry={
              canRetry && rule
                ? (title) => {
                    setName(title);
                    // Not for what somebody changes while the user unlocks editing.
                    start({ person, rule, revision: status.revision });
                  }
                : null
            }
          />
        ) : (
          <Row
            key={assignment}
            title={t("provisioning.unknownPerson")}
            text={t("provisioning.unknownPersonText", { app })}
          />
        ),
      )}
    </RowsCard>
  );
}

function HeldRow({
  destination,
  report,
  app,
  person,
  rule,
  ruleTitle,
  isPending,
  onRetry,
}: {
  destination: string;
  report: string;
  app: string;
  person: string;
  rule: string | null;
  /** A person can have an account from each rule. */
  ruleTitle: string | null;
  isPending: boolean;
  onRetry: ((name: string) => void) | null;
}) {
  const { t } = useTranslation();
  const accountText = useAccountText(app);
  const entry = useEntries([person]).get(person);
  const name = entry ? entryTitle(entry) : person;
  const { data, isPending: isLoading } = useQuery({
    queryKey: [...ENTRIES_KEY, "provisioningReason", destination, report, person],
    queryFn: () => explain(destination, person),
    placeholderData: keepPreviousData,
    retry: false,
  });
  const found = data?.find((other) => other.rule === rule);
  const text =
    (found && accountText(found, true)?.text) ?? t("provisioning.unknownReason", { app });
  return (
    <Row
      title={<EntryLink uuid={person} entry={entry} />}
      text={[
        ruleTitle !== null && t("provisioning.byRule", { rule: ruleTitle }),
        !isLoading && text,
      ]
        .filter(Boolean)
        .join(" ")}
    >
      {onRetry && (
        <Button
          variant="ghost"
          aria-label={t("provisioning.updateNowFor", { name, rule: ruleTitle ?? "" })}
          disabled={isPending}
          focusableWhenDisabled
          onClick={() => onRetry(name)}
        >
          {t("provisioning.updateNow")}
        </Button>
      )}
    </Row>
  );
}
