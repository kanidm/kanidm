import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { BRANDING_ATTRIBUTE } from "@/api/branding";
import { DOMAIN, saveEntry } from "@/api/entry";
import { isRefused } from "@/api/request";
import { ActionDialog } from "@/administration/ActionDialog";
import { PageHeader } from "@/administration/PageHeader";
import { RowsCard } from "@/administration/RowsCard";
import { Problem } from "@/administration/listParts";
import { useDialog } from "@/administration/useDialog";
import { BrandingCard } from "@/branding/BrandingCard";
import { useBrandingView } from "@/branding/useBrandingAccess";
import { Card } from "@/components/Card";
import { Button } from "@/components/ui/button";
import { Detail } from "@/entry/DetailsCard";
import { administrationQuery, domainQuery, isOffered } from "@/entry/queries";
import { useSession } from "@/session/SessionGate";
import { siteQuery } from "@/session/queries";

const SETTING = "domain_allow_email_login";

/** The settings of the whole server. */
export function SettingsPage() {
  const { t } = useTranslation();
  const session = useSession();
  const client = useQueryClient();
  const administration = useQuery(administrationQuery);
  const canView = isOffered(administration.data?.domain);
  const domain = useQuery({ ...domainQuery(session), enabled: canView });
  // The user can perhaps only see some of this entry, or nothing of it.
  const isHidden = domain.data?.canSee(SETTING) === false;
  const canSee = useBrandingView(administration, domain);
  const hasBranding = canView && canSee.domain === true;
  const entry = canView && !isHidden ? domain.data : undefined;
  const { error, refetch } = canView ? domain : administration;
  const isCurrent = entry !== undefined && !domain.isPlaceholderData;
  const {
    dialog,
    isOffered: canChange,
    open,
    close,
  } = useDialog<"turnOn" | "turnOff">(
    { isCurrent, isKnown: isCurrent && session.privilege.state === "active" },
    entry?.canChange(SETTING) ?? false,
    t("settings.changeDenied"),
  );
  const isUnlocked = session.privilege.state === "active" && !domain.isPlaceholderData;
  // The server only says so once editing is unlocked, as in `EntryState`.
  const canBrand =
    session.privilege.state !== "read_only" &&
    (!isUnlocked || domain.data?.canChange(BRANDING_ATTRIBUTE) === true);
  const isOn = entry?.texts[SETTING] === "true";
  const { queryKey } = domainQuery(session);
  const change = async (isAllowed: boolean) => {
    try {
      const saved = await saveEntry(DOMAIN, { [SETTING]: String(isAllowed) });
      return { saved, queryKey };
    } finally {
      // The sign-in page uses this. Without an answer, the change can have been made as well.
      void client.invalidateQueries({ queryKey: siteQuery.queryKey });
    }
  };
  // Editing can have been unlocked again since. The answer belongs to when this was sent.
  const onDone = ({ saved, queryKey: sentWith }: Awaited<ReturnType<typeof change>>) => {
    client.setQueryData(sentWith, saved);
    close();
  };
  // These settings always exist. The server says that they don't to somebody who can't see them.
  const explain = (reason: Error) => (isRefused(reason) ? t("settings.refused") : null);
  return (
    <>
      <PageHeader title={t("settings.title")} subtitle={t("settings.description")} />
      {entry && (
        <RowsCard
          title={t("settings.emailTitle")}
          description={t("settings.emailText")}
          button={
            canChange && (
              <Button variant="outline" onClick={() => open(isOn ? "turnOff" : "turnOn")}>
                {isOn ? t("settings.turnOff") : t("settings.turnOn")}
              </Button>
            )
          }
          none={false}
        >
          <li className="border-t px-5 py-3 max-md:px-4">
            {isOn ? t("settings.emailOn") : t("settings.emailOff")}
          </li>
        </RowsCard>
      )}
      {hasBranding && <BrandingCard canChange={canBrand} />}
      {!entry && !hasBranding && (
        <Card className="overflow-hidden p-0">
          <Problem
            texts={{ failed: t("settings.failed"), denied: t("settings.denied") }}
            isDenied={administration.data !== undefined && (!canView || isHidden)}
            error={error}
            onRetry={() => void refetch()}
          />
        </Card>
      )}
      {/* An open dialog shows its result, also if the user can't see the settings any more. */}
      {dialog === "turnOn" && (
        <ActionDialog
          title={t("settings.emailTurnOnTitle")}
          description={t("settings.emailTurnOnText")}
          action={t("settings.turnOn")}
          change={() => change(true)}
          done={t("settings.turnedOn")}
          refused={t("settings.refused")}
          explain={explain}
          unconfirmed={t("settings.unconfirmed")}
          onDone={onDone}
          onClose={close}
        >
          {() => (
            <dl>
              <Detail name={t("settings.privacyName")}>{t("settings.privacy")}</Detail>
              <Detail name={t("settings.usernamesName")}>{t("settings.usernames")}</Detail>
              <Detail name={t("settings.othersName")}>{t("settings.others")}</Detail>
            </dl>
          )}
        </ActionDialog>
      )}
      {dialog === "turnOff" && (
        <ActionDialog
          title={t("settings.emailTurnOffTitle")}
          description={t("settings.emailTurnOffText")}
          action={t("settings.turnOff")}
          isDestructive
          change={() => change(false)}
          done={t("settings.turnedOff")}
          refused={t("settings.refused")}
          explain={explain}
          unconfirmed={t("settings.unconfirmed")}
          onDone={onDone}
          onClose={close}
        />
      )}
    </>
  );
}
