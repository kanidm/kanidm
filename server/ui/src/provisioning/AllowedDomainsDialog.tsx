import { useState } from "react";
import { useTranslation } from "react-i18next";
import { ApiError } from "@/api/request";
import {
  AllowedDomainsError,
  applyAllowedDomains,
  previewAllowedDomains,
  type AddressPolicy,
  type AllowedDomainsBlock,
  type AllowedDomainsReview,
  type Rule,
  type Status,
} from "@/api/scimOutbound";
import { Field } from "@/components/Field";
import { Detail } from "@/entry/DetailsCard";
import { InfoNote, Note } from "@/layout/Note";
import { useSession } from "@/session/SessionGate";
import { CheckResult, CommandDialog, readyAfter } from "./CommandDialog";
import { ListedRows, PeopleList } from "./PeopleList";
import { domainsIn, isDomain, titleOf } from "./describe";
import { useDomainEffect } from "./texts";
import { useCheck, useHasChanged, type DestinationState } from "./useActions";

/** The domains in a form in which two lists are the same if they allow the same. */
const keyOf = (domains: string[]) => domainsIn(domains.join(" ")).toSorted().join(" ");

/** Asks for the allowed domains, and then shows what they change before the user confirms it. */
export function AllowedDomainsDialog({
  state: { status, app, isKnown },
  policy,
  onClose,
}: {
  state: DestinationState;
  policy: AddressPolicy;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const session = useSession();
  const [entered, setEntered] = useState(policy.allowed_domains.join(", "));
  const [isReview, setIsReview] = useState(false);
  const [isSaved, setIsSaved] = useState(false);
  const domains = domainsIn(entered);
  const now = keyOf(policy.allowed_domains);
  const isManaged = policy.email_mode === "managed_aliases";
  const hasMoved = useHasChanged(now) && !isSaved;
  // The answer to an earlier try was lost, or somebody else did the same.
  const isThere = hasMoved && keyOf(domains) === now;
  const isOld = hasMoved && !isThere;
  const isDenied = isKnown && !status.access.allowed_domains && !hasMoved && !isSaved;
  const isChecked = isReview && !hasMoved && !isDenied;
  const check = useCheck(status, isChecked ? `domains ${keyOf(domains)}` : null, (signal) =>
    previewAllowedDomains(status, session.uuid, domains, signal),
  );
  const { result: review, error } = check;
  const isBlocked = review !== undefined && Object.keys(review.blocked_removals).length > 0;
  const isStuck = isThere || isDenied || error !== null || isBlocked;
  const isReady = isStuck ? "never" : readyAfter(check);
  const isStopped = isOld || isReady === "never";
  const isHidden = error instanceof ApiError && error.status === 403;
  const problem = () => {
    if (isManaged && domains.length === 0) {
      return t("provisioning.enterDomains");
    }
    // The server accepts more than this form, so one that is already there can stay.
    const known = domainsIn(policy.allowed_domains.join(" "));
    if (!domains.every((domain) => isDomain(domain) || known.includes(domain))) {
      return t("provisioning.badDomains");
    }
    return keyOf(domains) === now ? t("provisioning.sameDomains") : null;
  };
  const describe = useDescription(status, app);
  return (
    <CommandDialog
      app={app}
      hasChanged={isOld}
      onClose={onClose}
      unconfirmed={isThere ? undefined : t("provisioning.domainsMaybe")}
      {...(isReview || isThere || isDenied
        ? {
            // The user has to look again, so the focus leaves the main button whenever this loads.
            step: isStopped ? "stopped" : review ? "review" : "loading",
            title: t("provisioning.changeDomainsTitle"),
            description: isChecked && review ? describe(review) : "",
            action: t("actions.change"),
            isReady,
            done: t("profile.saved"),
            onBack: hasMoved || isDenied || isHidden ? undefined : () => setIsReview(false),
          }
        : {
            step: "edit",
            title: t("provisioning.changeDomains"),
            description: t("provisioning.changeDomainsText", { app }),
            action: t("login.continue"),
            check: () => ({ domains: problem() }),
            onNext: () => setIsReview(true),
          })}
      change={async () => {
        if (review) {
          // Exactly what the user has seen. The server refuses it if that is not right any more.
          await check.submit(() => applyAllowedDomains(status, review));
          setIsSaved(true);
        }
      }}
    >
      {({ problems, isPending }) => {
        if (isThere) {
          return (
            <InfoNote>
              {domains.length > 0
                ? t("provisioning.domainsNow", { domains: domains.join(", ") })
                : t("provisioning.domainsNowAll")}
            </InfoNote>
          );
        }
        if (isDenied) {
          // Somebody whom the user can't see also hides the rules.
          return (
            <Note>
              {status.rules ? t("provisioning.refused") : t("provisioning.domainsHidden")}
            </Note>
          );
        }
        if (!isReview) {
          return (
            <Field
              label={t("provisioning.allowedDomains")}
              hint={
                isManaged ? t("provisioning.domainsHint") : t("provisioning.domainsHintOptional")
              }
              error={problems["domains"]}
              name="domains"
              autoComplete="off"
              autoCapitalize="none"
              spellCheck={false}
              readOnly={isPending}
              value={entered}
              onChange={({ target }) => setEntered(target.value)}
            />
          );
        }
        if (isOld) {
          return null;
        }
        if (error instanceof AllowedDomainsError) {
          return <LimitProblem block={error.block} rules={status.rules ?? {}} app={app} />;
        }
        return (
          <CheckResult app={app} check={check} hidden={t("provisioning.domainsHidden")}>
            {(result) =>
              isBlocked ? (
                <BlockedDomains domains={result.blocked_removals} rules={status.rules ?? {}} />
              ) : (
                <Changes app={app} policy={policy} review={result} rules={status.rules ?? {}} />
              )
            }
          </CheckResult>
        );
      }}
    </CommandDialog>
  );
}

const changedDomains = ({ previous_domains: previous, change }: AllowedDomainsReview) => {
  const before = new Set(domainsIn(previous.join(" ")));
  const after = new Set(change.allowed_domains);
  return {
    added: [...after].filter((domain) => !before.has(domain)),
    removed: [...before].filter((domain) => !after.has(domain)),
  };
};

/** Every domain is allowed if there is no list, unless extra addresses are managed here. */
const allowsAll = (domains: string[], { email_mode: mode }: Pick<AddressPolicy, "email_mode">) =>
  domains.length === 0 && mode === "contacts";

function useDescription(status: Status, app: string): (review: AllowedDomainsReview) => string {
  const { t } = useTranslation();
  return (review) => {
    const { blocked_removals: blocked, assignments, previous_domains: previous } = review;
    const inUse = Object.keys(blocked).length;
    if (inUse > 0) {
      return t("provisioning.domainsInUseText", { count: inUse });
    }
    const count = assignments.length;
    if (count > 0) {
      return status.enabled && !status.paused
        ? t("provisioning.domainsChange", { count, app })
        : t("provisioning.domainsChangeOff", { count, app });
    }
    const isNew = previous.length > 0 && changedDomains(review).added.length > 0;
    return [t("provisioning.domainsChangeNone", { app }), isNew && t("provisioning.domainsNew")]
      .filter(Boolean)
      .join(" ");
  };
}

function Changes({
  app,
  policy,
  review,
  rules,
}: {
  app: string;
  policy: AddressPolicy;
  review: AllowedDomainsReview;
  rules: Record<string, Rule>;
}) {
  const { t } = useTranslation();
  const effectOf = useDomainEffect(app);
  const { added, removed } = changedDomains(review);
  const { allowed_domains: next } = review.change;
  const accounts = review.assignments.map(({ assignment, person, rule, ...impact }) => {
    const { text, isHeld } = effectOf(impact);
    const by = t("provisioning.byRule", { rule: titleOf({ ...rules[rule], uuid: rule }) });
    return { assignment, person, rule, note: `${by} ${text}`, isHeld };
  });
  const isLimit = allowsAll(review.previous_domains, policy);
  return (
    <>
      {isLimit || allowsAll(next, policy) ? (
        <InfoNote>
          {isLimit
            ? t("provisioning.domainsFirst", { domains: next.join(", ") })
            : t("provisioning.domainsAll")}
        </InfoNote>
      ) : (
        <dl>
          {added.length > 0 && <Detail name={t("entries.added")}>{added.join(", ")}</Detail>}
          {removed.length > 0 && <Detail name={t("entries.removed")}>{removed.join(", ")}</Detail>}
        </dl>
      )}
      <PeopleList
        title={t("provisioning.accounts", { count: accounts.length })}
        // Those that somebody has to do something about are first.
        accounts={accounts
          .toSorted((a, b) => Number(b.isHeld) - Number(a.isHeld))
          .map(({ isHeld, ...account }) => ({
            ...account,
            ...(isHeld && {
              badge: { tone: "destructive" as const, children: t("provisioning.attention") },
            }),
          }))}
      />
    </>
  );
}

const namesOf = (uuids: string[], rules: Record<string, Rule>) =>
  uuids.map((uuid) => titleOf({ ...rules[uuid], uuid })).toSorted((a, b) => a.localeCompare(b));

/** The domains that can't be removed, and what still has them. */
function BlockedDomains({
  domains,
  rules,
}: {
  domains: AllowedDomainsReview["blocked_removals"];
  rules: Record<string, Rule>;
}) {
  const { t } = useTranslation();
  return (
    <ListedRows
      title={t("provisioning.domainsInUse")}
      rows={Object.entries(domains).map(([domain, users]) => {
        const names = namesOf(users, rules);
        return {
          key: domain,
          title: domain,
          text:
            names.length > 0
              ? t("provisioning.domainByRule", { count: names.length, rules: names.join(", ") })
              : t("provisioning.domainByAddress"),
        };
      })}
    />
  );
}

/** Why the server can't say what a shorter list changes. */
function LimitProblem({
  block,
  rules,
  app,
}: {
  block: AllowedDomainsBlock;
  rules: Record<string, Rule>;
  app: string;
}) {
  const { t } = useTranslation();
  const explain = () => {
    if (typeof block === "string") {
      const texts = {
        not_designated: t("provisioning.domainsNoServer", { app }),
        designated_elsewhere: t("provisioning.blockedElsewhere"),
        recovery_required: t("provisioning.domainsRecovery", { app }),
        incomplete_addresses: t("provisioning.domainsAddresses", { app }),
      };
      return texts[block];
    }
    if ("unlinked_accounts" in block) {
      return t("provisioning.domainsUnlinked", { count: block.unlinked_accounts, app });
    }
    const names = namesOf(block.dynamic_domains, rules);
    return t("provisioning.domainsValues", { count: names.length, rules: names.join(", ") });
  };
  return <Note>{`${t("provisioning.domainsLimited")} ${explain()}`}</Note>;
}
