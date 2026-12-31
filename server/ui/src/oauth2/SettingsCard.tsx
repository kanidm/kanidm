import { useTranslation } from "react-i18next";
import { shortName } from "@/api/entry";
import type { EntryState } from "@/administration/EntryPage";
import { DetailsCard } from "@/entry/DetailsCard";
import { fromSeconds, toSeconds, type Duration } from "@/entry/dates";
import { canHaveAdfs, isPublicClient } from "@/entry/describe";
import { DEFAULT_ALGORITHM } from "./keys";
import type { TextField } from "@/entry/fields";
import { useSession } from "@/session/SessionGate";

const DEFAULT_HOURS = 16;
/** The server stores the seconds in 32 bits. */
const MAX_SECONDS = 2 ** 32 - 1;

/** What the fields have in common that are durations. The server has seconds. */
function duration(
  attribute: Duration,
  format: (value: number) => string,
  problem: string,
): Pick<TextField, "attribute" | "input" | "format" | "check"> {
  return {
    attribute,
    input: { inputMode: "decimal" },
    format: (seconds) => format(Number(fromSeconds(attribute, seconds))),
    check: (value) => {
      const seconds = Number(toSeconds(attribute, value));
      return seconds >= 0 && seconds <= MAX_SECONDS && (seconds > 0 || !value) ? null : problem;
    },
  };
}

/**
 * As the user would enter it, because 1.000 is one in the field and a thousand in some languages.
 * It has enough digits for a second in days, the shortest time that the server can have.
 */
const plain = (value: number) => String(Number(value.toFixed(6)));

/** How an application and the server work together. The defaults suit most applications. */
export function SettingsCard({
  state: { entry, isCurrent },
  onEditing,
}: {
  state: EntryState;
  onEditing: (isEditing: boolean) => void;
}) {
  const { t } = useTranslation();
  const { spn } = useSession();
  const formatHours = (hours: number) => t("clients.hours", { count: hours, hours: plain(hours) });
  const formatDays = (days: number) => t("clients.days", { count: days, days: plain(days) });
  const confidential: TextField[] = [
    {
      attribute: "oauth2_consent_prompt_enable",
      label: t("clients.consent"),
      hint: t("clients.consentHint"),
      options: [
        { value: "true", label: t("clients.yes") },
        { value: "false", label: t("clients.no") },
      ],
    },
    {
      attribute: "oauth2_allow_insecure_client_disable_pkce",
      label: t("clients.pkce"),
      hint: t("clients.pkceHint"),
      options: [
        { value: "false", label: t("clients.pkceRequired") },
        { value: "true", label: t("clients.pkceOptional") },
      ],
    },
  ];
  const publicOnly: TextField[] = [
    {
      attribute: "oauth2_allow_localhost_redirect",
      label: t("clients.localhost"),
      hint: t("clients.localhostHint"),
      options: [
        { value: "false", label: t("clients.notAllowed") },
        { value: "true", label: t("clients.allowed") },
      ],
    },
  ];
  const fields: TextField[] = [
    {
      attribute: "oauth2_prefer_short_username",
      label: t("clients.username"),
      hint: t("clients.usernameHint"),
      options: [
        { value: "false", label: t("clients.usernameLong", { name: spn }) },
        { value: "true", label: t("clients.usernameShort", { name: shortName(spn) }) },
      ],
    },
    ...(isPublicClient(entry) ? [] : confidential),
    {
      attribute: "oauth2_id_token_algorithm",
      label: t("clients.signature"),
      hint: [t("clients.signatureHint"), canHaveAdfs(entry) && t("adfs.signatureHint")]
        .filter(Boolean)
        .join(" "),
      options: [
        { value: DEFAULT_ALGORITHM, label: DEFAULT_ALGORITHM },
        { value: "RS256", label: t("clients.signatureOld") },
      ],
    },
    {
      label: t("clients.refresh"),
      inputLabel: t("clients.refreshHours"),
      hint: t("clients.refreshHint", { hours: DEFAULT_HOURS }),
      none: t("clients.default", { value: formatHours(DEFAULT_HOURS) }),
      ...duration("oauth2_refresh_token_expiry", formatHours, t("clients.enterDuration")),
    },
    {
      label: t("clients.stay"),
      inputLabel: t("clients.stayDays"),
      hint: t("clients.stayHint"),
      none: t("clients.default", { value: t("clients.stayNone") }),
      ...duration("oauth2_grant_lifetime", formatDays, t("clients.enterDuration")),
    },
    ...(isPublicClient(entry) ? publicOnly : []),
  ];
  return (
    <DetailsCard
      entry={entry}
      isCurrent={isCurrent}
      title={t("clients.settings")}
      fields={fields}
      fixed={t("entries.fixed")}
      refused={t("entries.refused")}
      onEditing={onEditing}
    />
  );
}
