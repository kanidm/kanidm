import { useTranslation } from "react-i18next";
import { ApiError, ServerUnreachableError } from "@/api/request";
import {
  allowsNoDomain,
  WriterError,
  type AddressPolicy,
  type Explanation,
  type Issue,
  type Rule,
  type WriterBlock,
} from "@/api/scimOutbound";
import { formatDateTime } from "@/entry/dates";
import { useErrorText } from "@/layout/errorText";
import { hasUuid, patternProblem, type UsernameDraft } from "./describe";

/** The server has the time in seconds. */
export const formatSeconds = (seconds: number): string => formatDateTime(new Date(seconds * 1000));

/** Returns why a change was not made, or null if the general texts are enough. */
export function useExplain(app: string): (error: Error) => string | null {
  const { t } = useTranslation();
  return (error) => {
    if (error instanceof ApiError && error.status === 409) {
      return t("provisioning.stale");
    }
    if (!(error instanceof WriterError)) {
      return null;
    }
    const texts: Record<WriterBlock, string> = {
      disabled: t("provisioning.blockedOff", { app }),
      paused: t("provisioning.blockedPaused", { app }),
      inactive: t("provisioning.blockedStopped"),
      not_designated: t("provisioning.blockedElsewhere"),
      retired: t("provisioning.blockedRetired"),
      unavailable: t("provisioning.blockedUnavailable", { app }),
      not_running: t("provisioning.blockedNotRunning"),
      credential_rejected: t("provisioning.refusedTitle", { app }),
      held: t("provisioning.blockedHeld"),
      changed: t("provisioning.stale"),
      busy: t("provisioning.blockedBusy"),
    };
    return texts[error.reason];
  };
}

/** The same for a message that is not in a dialog, which always has a text. */
export function useErrorDescription(app: string): (error: Error) => string {
  const { t } = useTranslation();
  const explain = useExplain(app);
  const errorText = useErrorText();
  return (error) => {
    if (error instanceof ApiError && error.status === 403) {
      return t("provisioning.denied");
    }
    const { title, description } = errorText(error);
    return explain(error) ?? (error instanceof ServerUnreachableError ? title : description);
  };
}

/** Why an account waits until somebody does something. */
export function useIssueText(app: string): (issue: Issue) => string {
  const { t } = useTranslation();
  const texts: Record<Issue, string> = {
    AliasConflict: t("issues.AliasConflict"),
    DisplayNameDifference: t("issues.DisplayNameDifference", { app }),
    DisputedLogin: t("issues.DisputedLogin", { app }),
    DomainConflict: t("issues.DomainConflict"),
    DomainNotAllowed: t("issues.DomainNotAllowed"),
    IncompleteProvider: t("issues.IncompleteProvider", { app }),
    InvalidAlias: t("issues.InvalidAlias"),
    InvalidMapping: t("issues.InvalidMapping"),
    InvalidPrimary: t("issues.InvalidPrimary", { app }),
    LoginConflict: t("issues.LoginConflict", { app }),
    MissingDisplayName: t("issues.MissingDisplayName"),
    MissingExtension: t("issues.MissingExtension"),
    MissingLinkedUser: t("issues.MissingLinkedUser", { app }),
    MissingName: t("issues.MissingName"),
    MissingOptionalAlias: t("issues.MissingOptionalAlias"),
    MissingRequiredAlias: t("issues.MissingRequiredAlias"),
    ReservedLogin: t("issues.ReservedLogin"),
    UnapprovedDisplayName: t("issues.UnapprovedDisplayName"),
    UnapprovedPrimary: t("issues.UnapprovedPrimary"),
    UnapprovedRouting: t("issues.UnapprovedRouting"),
    UnknownClaims: t("issues.UnknownClaims"),
    UnknownPerson: t("issues.UnknownPerson"),
    UnknownScope: t("issues.UnknownScope"),
    UnmanagedAlias: t("issues.UnmanagedAlias", { app }),
    UnverifiedOwnership: t("issues.UnverifiedOwnership", { app }),
  };
  return (issue) => texts[issue];
}

type State = "attention" | "waiting" | "done";

/** The server only knows what it last confirmed, so it says these about accounts without a problem. */
const UNREAD: Issue[] = ["IncompleteProvider", "UnknownClaims"];

/**
 * What the directory knows about an account that a rule gives a person. Null if there is none.
 * `isHeld` is whether the server that sends the changes reported that the account needs attention.
 */
export function useAccountText(
  app: string,
): (explanation: Explanation, isHeld: boolean) => { state: State; text: string } | null {
  const { t } = useTranslation();
  const issueText = useIssueText(app);
  return (
    { action, eligibility, issues, warnings, outstanding, observed_at: observedAt },
    isHeld,
  ) => {
    const problems = issues.filter((issue) => !UNREAD.includes(issue));
    if (problems.length > 0) {
      return { state: "attention", text: problems.map(issueText).join(" ") };
    }
    if (action === "PendingReinstatement") {
      return { state: "attention", text: t("provisioning.reinstate", { app }) };
    }
    if (isHeld) {
      return { state: "attention", text: t("provisioning.unknownReason", { app }) };
    }
    if (eligibility === "ConfirmedRemoval") {
      return action === "Suspend" || outstanding
        ? { state: "waiting", text: t("provisioning.waitingSuspend") }
        : null;
    }
    // These don't keep the account from working.
    const withWarnings = (text: string) => [text, ...warnings.map(issueText)].join(" ");
    if (action === "Create" || issues.includes("IncompleteProvider")) {
      return { state: "waiting", text: withWarnings(t("provisioning.waitingCreate")) };
    }
    if (action === "UpdateAliases" || action === "UpdateDisplayName" || outstanding) {
      return { state: "waiting", text: withWarnings(t("provisioning.waitingUpdate")) };
    }
    return {
      state: "done",
      text: withWarnings(
        observedAt === null
          ? t("provisioning.upToDate")
          : t("provisioning.upToDateSince", { date: formatSeconds(observedAt) }),
      ),
    };
  };
}

/** Returns the problem with a pattern, if there is one. */
export function usePatternCheck(
  policy: AddressPolicy,
): (pattern: string, kind: "username" | "address" | "displayName") => string | null {
  const { t } = useTranslation();
  return (pattern, kind) => {
    const found = patternProblem(pattern, kind, policy);
    switch (found?.problem) {
      case undefined:
        return null;
      case "empty":
        return kind === "address" ? t("provisioning.enterAddress") : t("provisioning.enterPattern");
      case "unknown":
        return t("provisioning.patternUnknown", { value: found.value });
      case "notHere":
        return t("provisioning.patternNotHere", { value: found.value });
      case "uuidHere":
        return t("provisioning.patternUuidOnlyExtra");
      case "uuidTransform":
        return t("provisioning.patternUuidTransform");
      case "braces":
        return t("provisioning.patternBraces");
      case "control":
        return t("provisioning.patternControl");
      case "email":
        return t("provisioning.patternEmail");
      case "long":
        return hasUuid(pattern) ? t("provisioning.patternLongUuid") : t("provisioning.patternLong");
      case "noDomain":
        return t("provisioning.noDomain");
      case "domain":
        return t("provisioning.patternDomain", { domains: policy.allowed_domains.join(", ") });
    }
  };
}

/** Returns the problems with a way to make usernames. */
export function useUsernameCheck(
  policy: AddressPolicy,
): (draft: UsernameDraft) => { domain: string | null; pattern: string | null } {
  const { t } = useTranslation();
  const check = usePatternCheck(policy);
  return ({ format, domain, pattern }) => ({
    domain:
      format !== "domain"
        ? null
        : !domain.trim()
          ? t("provisioning.enterDomain")
          : check(`{name}@${domain.trim()}`, "username") &&
            (allowsNoDomain(policy) ? t("provisioning.noDomain") : t("provisioning.badDomain")),
    pattern: format === "pattern" ? check(pattern, "username") : null,
  });
}

/** What happens if somebody changes the display name in the application. */
export function useOwnershipTexts(): Record<Rule["display_ownership"], string> {
  const { t } = useTranslation();
  return {
    Authoritative: t("provisioning.keepBack"),
    InitialOnly: t("provisioning.keepLeave"),
    ReportOnly: t("provisioning.keepNever"),
  };
}

/** How usernames and addresses work in the application. */
export function usePolicyTexts() {
  const { t } = useTranslation();
  return {
    username_format: {
      unrestricted: t("provisioning.usernamesAny"),
      email: t("provisioning.usernamesEmail"),
    },
    email_mode: {
      contacts: t("provisioning.extraNotManaged"),
      managed_aliases: t("provisioning.extraManaged"),
    },
    one_per_person_per_domain: {
      no: t("provisioning.limitNone"),
      yes: t("provisioning.limitOne"),
    },
  };
}

/** What happens to somebody who has no value for an extra address. */
export function useMissingTexts() {
  const { t } = useTranslation();
  return {
    optional: t("provisioning.extraOptional"),
    required: t("provisioning.extraRequired"),
  };
}
