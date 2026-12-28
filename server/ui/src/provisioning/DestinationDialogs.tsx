import { useNavigate } from "@tanstack/react-router";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { encodeBase64Url } from "@/api/base64url";
import {
  WriterError,
  change,
  isChosen,
  operate,
  previewEnable,
  reviewRecovery,
  saveRule,
  takeOver,
  type AddressPolicy,
  type Status,
} from "@/api/scimOutbound";
import { CopyText } from "@/components/CopyButton";
import { CheckField, Field, SelectField } from "@/components/Field";
import { titleOf as entryTitle } from "@/entry/describe";
import { useSession } from "@/session/SessionGate";
import { AllowedDomainsDialog } from "./AllowedDomainsDialog";
import { CheckResult, CommandDialog, readyAfter } from "./CommandDialog";
import { ListedRows, PeopleList } from "./PeopleList";
import { UsernameFields } from "./UsernameFields";
import {
  MAX_NAME,
  canHaveAccounts,
  draftOfUsername,
  hadServer,
  mappingOfUsername,
  serviceAddress,
} from "./describe";
import { useEntries } from "./queries";
import type { DestinationAction } from "./rights";
import { formatSeconds, useIssueText, useUsernameCheck } from "./texts";
import { useCheck, useHasChanged, type DestinationState } from "./useActions";

interface Props {
  state: DestinationState;
  /** What the user decided about is not what they saw. Dialogs that show it again don't need this. */
  hasChanged: boolean;
  /** The destination when the user chose the action. */
  seen: Status | null;
  onClose: () => void;
}

/** The dialog that is open, if there is one. Editing the name has a form in the page. */
export function DestinationDialogs({
  action,
  ...props
}: Props & { action: DestinationAction | null }) {
  // Somebody whom the user can't see can hide it meanwhile. The dialog then has to say so.
  const policy = props.state.status.policy ?? props.seen?.policy;
  switch (action) {
    case "setDomains":
      return policy && <AllowedDomainsDialog {...props} policy={policy} />;
    case "setAddress":
      return <AddressDialog {...props} />;
    case "setToken":
      return <TokenDialog {...props} />;
    case "removeToken":
      return <RemoveTokenDialog {...props} />;
    case "use":
      return <UseDialog {...props} />;
    case "start":
      return <StartDialog {...props} />;
    case "stop":
      return <StopDialog {...props} />;
    case "move":
      return <MoveDialog {...props} />;
    case "turnOn":
      return <TurnOnDialog {...props} />;
    case "recover":
      return <RecoverDialog {...props} />;
    case "pause":
      return <PauseDialog {...props} />;
    case "resume":
      return <ResumeDialog {...props} />;
    case "addRule":
      return policy && <NewRuleDialog {...props} policy={policy} />;
    default:
      return null;
  }
}

/** The server that sends the changes, for an operation that is only about this one. */
function writerOf({ revision, designation }: Status) {
  if (!designation) {
    throw new WriterError("changed");
  }
  return { revision, generation: designation.generation };
}

function AddressDialog({ state: { status, app }, hasChanged, onClose }: Props) {
  const { t } = useTranslation();
  const [text, setText] = useState("");
  const endpoint = serviceAddress(text);
  const { revision } = status;
  const isTheSame = endpoint !== null && status.endpoint.replace(/\/$/, "") === endpoint;
  return (
    <CommandDialog
      app={app}
      title={t("provisioning.addressTitle")}
      description={t("provisioning.addressText", { app })}
      action={t("actions.change")}
      isDestructive
      check={() => ({
        address:
          endpoint === null
            ? t("provisioning.badAddress")
            : isTheSame
              ? t("provisioning.sameAddress")
              : null,
      })}
      change={() => change(status, { endpoint: { revision, endpoint: endpoint ?? "" } })}
      hasChanged={hasChanged}
      done={t("profile.saved")}
      onClose={onClose}
    >
      {({ problems, isPending }) => (
        <Field
          label={t("provisioning.newAddress")}
          error={problems["address"]}
          name="address"
          inputMode="url"
          autoComplete="off"
          autoCapitalize="none"
          spellCheck={false}
          readOnly={isPending}
          value={text}
          onChange={({ target }) => setText(target.value)}
        />
      )}
    </CommandDialog>
  );
}

/** A token that can't be guessed, from the random numbers that browsers have for secrets. */
const newToken = () => encodeBase64Url(crypto.getRandomValues(new Uint8Array(32)).buffer);

function TokenDialog({ state: { status, app }, hasChanged, onClose }: Props) {
  const { t } = useTranslation();
  // These must not be kept anywhere else.
  const [entered, setEntered] = useState("");
  const [generated] = useState(newToken);
  const [isGenerated, setIsGenerated] = useState(false);
  const token = isGenerated ? generated : entered.trim();
  const { revision, configured, endpoint } = status;
  const hint = [
    t("provisioning.tokenFor", { address: endpoint }),
    t("provisioning.tokenOnce"),
    configured && t("provisioning.tokenRevoke", { app }),
  ];
  return (
    <CommandDialog
      app={app}
      title={configured ? t("provisioning.replaceToken") : t("provisioning.addToken")}
      description={t("provisioning.tokenText")}
      action={t("actions.save")}
      check={() => ({
        token: !token
          ? t("provisioning.enterToken")
          : /^[\x21-\x7e]+$/.test(token)
            ? null
            : t("provisioning.badToken"),
      })}
      change={() => change(status, { set_credential: { revision, token } })}
      // The token must not go to another address.
      hasChanged={hasChanged}
      done={t("profile.saved")}
      onClose={onClose}
    >
      {({ problems, isPending }) => (
        <>
          <SelectField
            label={t("provisioning.tokenFrom")}
            name="from"
            disabled={isPending}
            options={[
              { value: "app", label: t("provisioning.tokenFromApp", { app }) },
              { value: "here", label: t("provisioning.tokenFromHere") },
            ]}
            value={isGenerated ? "here" : "app"}
            onChange={({ target }) => setIsGenerated(target.value === "here")}
          />
          {isGenerated ? (
            <div className="flex flex-col gap-1.5">
              <p className="font-medium">{t("provisioning.newToken")}</p>
              <CopyText label={t("provisioning.copyToken")}>{generated}</CopyText>
              <p className="text-sm text-muted-foreground">
                {[t("provisioning.newTokenText", { app }), ...hint].filter(Boolean).join(" ")}
              </p>
            </div>
          ) : (
            <Field
              label={t("provisioning.token")}
              hint={hint.filter(Boolean).join(" ")}
              error={problems["token"]}
              name="token"
              type="password"
              autoComplete="off"
              readOnly={isPending}
              value={entered}
              onChange={({ target }) => setEntered(target.value)}
            />
          )}
        </>
      )}
    </CommandDialog>
  );
}

function RemoveTokenDialog({ state: { status, app }, hasChanged, onClose }: Props) {
  const { t } = useTranslation();
  const { revision } = status;
  return (
    <CommandDialog
      app={app}
      title={t("provisioning.removeTokenTitle")}
      description={t("provisioning.removeTokenText", { app })}
      action={t("actions.remove")}
      isDestructive
      change={() => change(status, { clear_credential: { revision } })}
      hasChanged={hasChanged}
      done={t("entries.removed")}
      onClose={onClose}
    />
  );
}

function PauseDialog({ state: { status, app }, onClose }: Props) {
  const { t } = useTranslation();
  const { revision } = status;
  return (
    <CommandDialog
      app={app}
      title={t("provisioning.pauseTitle", { app })}
      description={t("provisioning.pauseText", { app })}
      action={t("provisioning.pause")}
      change={() => change(status, { pause: { revision } })}
      done={t("provisioning.paused")}
      onClose={onClose}
    />
  );
}

function ResumeDialog({ state: { status, details, app }, hasChanged, onClose }: Props) {
  const { t } = useTranslation();
  const { revision, outstanding, pending_suspensions: suspensions } = status;
  const [first] = details?.pending_suspensions ?? [];
  const person = useEntries(first ? [first.person] : [])
    .values()
    .next().value;
  const texts = [
    outstanding > 0
      ? t("provisioning.resumeWaiting", { count: outstanding })
      : t("provisioning.resumeText"),
    suspensions > 0 &&
      (suspensions === 1 && person
        ? t("provisioning.resumeSuspendsOne", { name: entryTitle(person) })
        : t("provisioning.resumeSuspends", { count: suspensions })),
    // The server only finds these once it goes on.
    suspensions === 0 && canHaveAccounts(status) && t("provisioning.turnOnSuspends"),
  ];
  return (
    <CommandDialog
      app={app}
      title={t("provisioning.resumeTitle", { app })}
      description={texts.filter(Boolean).join(" ")}
      action={t("provisioning.resume")}
      change={() => change(status, { resume: { revision } })}
      hasChanged={hasChanged}
      done={t("provisioning.resumed")}
      onClose={onClose}
    />
  );
}

/** Two servers at the same time could create accounts twice, so the user has to rule that out. */
function UseDialog({ state: { status, app }, seen, onClose }: Props) {
  const { t } = useTranslation();
  const [needsConfirmation] = useState(() => hadServer(status));
  // Choosing this server is what the dialog does, also if it then doesn't start.
  const { designation, local_replica: replica } = status;
  const other = designation && designation.replica !== replica ? designation.generation : null;
  const isAnother = useHasChanged(other) && other !== null;
  const isUsed = !needsConfirmation && !designation && hadServer(status);
  // With several servers behind one address, another one can answer. It is unknown while locked.
  const [asked] = useState(seen?.local_replica ?? replica);
  const isElsewhere = Boolean(asked && replica && asked !== replica);
  const [hasStopped, setHasStopped] = useState(false);
  return (
    <CommandDialog
      app={app}
      title={t("provisioning.useTitle")}
      description={t("provisioning.useText", { app })}
      action={t("provisioning.use")}
      check={() => ({
        stopped: hasStopped || !needsConfirmation ? null : t("provisioning.confirmFirst"),
      })}
      change={() => takeOver(status)}
      hasChanged={isAnother || isUsed || isElsewhere}
      done={t("provisioning.used")}
      onClose={onClose}
    >
      {({ problems, isPending }) =>
        needsConfirmation && (
          <CheckField
            label={t("provisioning.otherStopped", { app })}
            error={problems["stopped"]}
            name="stopped"
            disabled={isPending}
            checked={hasStopped}
            onChange={({ target }) => setHasStopped(target.checked)}
          />
        )
      }
    </CommandDialog>
  );
}

function StartDialog({ state: { status, app }, hasChanged, onClose }: Props) {
  const { t } = useTranslation();
  const [isOnly, setIsOnly] = useState(false);
  return (
    <CommandDialog
      app={app}
      title={t("provisioning.startTitle")}
      description={t("provisioning.startText", { app })}
      action={t("provisioning.start")}
      check={() => ({ only: isOnly ? null : t("provisioning.confirmFirst") })}
      change={() => takeOver(status)}
      // With several servers behind one address, another one can answer.
      hasChanged={hasChanged || !isChosen(status)}
      done={t("provisioning.started")}
      onClose={onClose}
    >
      {({ problems, isPending }) => (
        <CheckField
          label={t("provisioning.noOther", { app })}
          error={problems["only"]}
          name="only"
          disabled={isPending}
          checked={isOnly}
          onChange={({ target }) => setIsOnly(target.checked)}
        />
      )}
    </CommandDialog>
  );
}

function StopDialog({ state: { status, app }, hasChanged, onClose }: Props) {
  const { t } = useTranslation();
  return (
    <CommandDialog
      app={app}
      title={t("provisioning.stopTitle")}
      description={t("provisioning.stopText", { app })}
      action={t("provisioning.stop")}
      isDestructive
      change={() => operate(status, "deactivate", writerOf(status))}
      hasChanged={hasChanged}
      done={t("provisioning.stopped")}
      onClose={onClose}
    />
  );
}

function MoveDialog({ state: { status, app }, hasChanged, onClose }: Props) {
  const { t } = useTranslation();
  return (
    <CommandDialog
      app={app}
      title={t("provisioning.moveTitle")}
      description={t("provisioning.moveText", { app })}
      action={t("provisioning.moveAction")}
      isDestructive
      change={() => operate(status, "drain", writerOf(status))}
      hasChanged={hasChanged}
      done={t("provisioning.moved")}
      onClose={onClose}
    />
  );
}

function TurnOnDialog({ state: { status, app }, seen, onClose }: Props) {
  const { t } = useTranslation();
  const issueText = useIssueText(app);
  const check = useCheck(status, "enable", (signal) => previewEnable(status, signal));
  const { result } = check;
  const texts = [
    result?.accounts.length === 0
      ? t("provisioning.turnOnNobody", { app })
      : t("provisioning.turnOnText", { app }),
    canHaveAccounts(status) && t("provisioning.turnOnSuspends"),
  ];
  return (
    <CommandDialog
      app={app}
      title={t("provisioning.turnOnTitle", { app })}
      description={texts.filter(Boolean).join(" ")}
      action={t("provisioning.turnOn")}
      // The people are shown again. Another address or server is not, and either changes this.
      hasChanged={seen?.designation?.generation !== status.designation?.generation}
      isReady={readyAfter(check)}
      change={async () => {
        if (result) {
          const { generation } = writerOf(status);
          const { revision } = result;
          // For what the user has seen, and not for what somebody has changed since.
          await check.submit(() => change(status, { enable: { revision, generation } }));
        }
      }}
      done={t("provisioning.turnedOn")}
      onClose={onClose}
    >
      {() => (
        <CheckResult app={app} check={check} hidden={t("provisioning.turnOnHidden")}>
          {({ accounts }) => (
            <PeopleList
              title={t("provisioning.peopleGet", { count: accounts.length })}
              accounts={accounts.map(({ issues, ...account }) => ({
                ...account,
                note: issues.map(issueText).join(" "),
              }))}
              rules={status.rules ?? {}}
            />
          )}
        </CheckResult>
      )}
    </CommandDialog>
  );
}

function RecoverDialog({ state: { status, details, app }, onClose }: Props) {
  const { t } = useTranslation();
  const check = useCheck(status, "recovery", async () => ({
    review: await reviewRecovery(status),
  }));
  const review = check.result?.review;
  const [hasStopped, setHasStopped] = useState(false);
  const [hasArrived, setHasArrived] = useState(false);
  const [evidence, setEvidence] = useState(review?.evidence);
  if (review && review.evidence !== evidence) {
    // What the user confirmed was about something else.
    setEvidence(review.evidence);
    setHasStopped(false);
    setHasArrived(false);
  }
  const count = review?.unresolved ?? 0;
  const unlinked = details?.unresolved ?? [];
  const seenAt = status.health?.seen_at ?? null;
  const confirmFirst = t("provisioning.confirmFirst");
  return (
    <CommandDialog
      app={app}
      title={count > 0 ? t("provisioning.recoverTitle") : t("provisioning.recoverTitleNone")}
      description={
        review === null
          ? t("provisioning.recovered")
          : count > 0
            ? t("provisioning.recoverText", { app })
            : t("provisioning.recoverTextNone", { app })
      }
      action={t("provisioning.accept")}
      isReady={review === null ? "never" : readyAfter(check)}
      check={() => ({
        stopped: hasStopped ? null : confirmFirst,
        arrived: hasArrived ? null : confirmFirst,
      })}
      change={async () => {
        if (review) {
          await check.submit(() =>
            operate(status, "finish_recovery", {
              review,
              previous_writer_isolated: true,
              inflight_work_accounted_for: true,
            }),
          );
        }
      }}
      done={t("provisioning.accepted")}
      onClose={onClose}
    >
      {({ problems, isPending }) => (
        <CheckResult app={app} check={check} hidden={t("provisioning.refused")}>
          {() =>
            review && (
              <>
                {count > 0 && unlinked.length === count && seenAt !== null ? (
                  <div className="flex flex-col gap-1.5">
                    <ListedRows
                      title={t("provisioning.accounts", { count })}
                      rows={unlinked.map(({ provider_id: id, active }) => ({
                        key: id,
                        title: id,
                        text:
                          active === false
                            ? t("provisioning.unlinkedSuspended")
                            : t("provisioning.unlinked"),
                      }))}
                    />
                    {/* The review only has their number. */}
                    <p className="text-sm text-muted-foreground">
                      {t("provisioning.recoverSeen", { date: formatSeconds(seenAt) })}
                    </p>
                  </div>
                ) : (
                  <p className="font-semibold">{t("provisioning.accounts", { count })}</p>
                )}
                <CheckField
                  label={t("provisioning.previousStopped", { app })}
                  error={problems["stopped"]}
                  name="stopped"
                  disabled={isPending}
                  checked={hasStopped}
                  onChange={({ target }) => setHasStopped(target.checked)}
                />
                <CheckField
                  label={t("provisioning.nothingArrives")}
                  error={problems["arrived"]}
                  name="arrived"
                  disabled={isPending}
                  checked={hasArrived}
                  onChange={({ target }) => setHasArrived(target.checked)}
                />
              </>
            )
          }
        </CheckResult>
      )}
    </CommandDialog>
  );
}

/** Creates a rule that covers nobody yet, and goes to its page. */
function NewRuleDialog({
  state: { status, app },
  policy,
  onClose,
}: Props & { policy: AddressPolicy }) {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const session = useSession();
  const [uuid] = useState(() => crypto.randomUUID());
  const checkUsername = useUsernameCheck(policy);
  const [entered, setName] = useState("");
  const [username, setUsername] = useState(() => draftOfUsername(null, policy));
  const name = entered.trim();
  return (
    <CommandDialog
      app={app}
      title={t("provisioning.newRule")}
      description={t("provisioning.newRuleText", { app })}
      action={t("entries.create")}
      unconfirmed={t("entries.maybeCreated", { name })}
      check={() => ({
        name: name ? null : t("credentials.enterName"),
        ...checkUsername(username),
      })}
      change={async () => {
        const rule = {
          name,
          sources: [],
          primary: mappingOfUsername(username),
          aliases: {},
          display_mapping: null,
          display_ownership: "Authoritative" as const,
          display_name: true,
          retired: false,
        };
        await saveRule(status, session.uuid, uuid, rule);
      }}
      // An answer was lost. Trying again would undo what somebody has changed about it since.
      hasChanged={status.rules?.[uuid] !== undefined}
      done={t("entries.created")}
      onDone={() =>
        navigate({
          to: "/provisioning/$id/rules/$rule",
          params: { id: status.destination, rule: uuid },
          ignoreBlocker: true,
        })
      }
      onClose={onClose}
    >
      {({ problems, isPending }) => (
        <>
          <Field
            label={t("entries.name")}
            hint={t("provisioning.ruleNameHint")}
            error={problems["name"]}
            name="name"
            autoComplete="off"
            maxLength={MAX_NAME}
            readOnly={isPending}
            value={entered}
            onChange={({ target }) => setName(target.value)}
          />
          <UsernameFields
            app={app}
            policy={policy}
            draft={username}
            problems={problems}
            isPending={isPending}
            onChange={setUsername}
          />
        </>
      )}
    </CommandDialog>
  );
}
