import { useTranslation } from "react-i18next";
import type { Application } from "@/api/sessions";
import { daysAgo, formatLongDay } from "@/entry/dates";

/** The day of a time in the past, for use within a sentence. */
export function useDay(): (time: number) => string {
  const { t } = useTranslation();
  return (time) => {
    const date = new Date(time);
    const days = daysAgo(date);
    if (days <= 0) {
      return t("sessions.today");
    }
    return days === 1
      ? t("sessions.yesterday")
      : t("sessions.onDay", { date: formatLongDay(date) });
  };
}

/** What to call an application. */
export function useApplicationName(): (application: Application) => string {
  const { t } = useTranslation();
  return ({ client, unverified }) =>
    unverified
      ? (unverified.name ?? t("connectedApps.unnamed"))
      : (client ?? t("sessions.unknownApplication"));
}
