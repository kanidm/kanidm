import type { ComponentProps } from "react";
import { useTranslation } from "react-i18next";
import type { Grant } from "@/api/dynamicRegistration";
import type { Badge } from "@/components/Badge";

/** Returns what to call the state of what a person approved for an app. */
export function useStateBadge(): (state: Grant["state"]) => ComponentProps<typeof Badge> {
  const { t } = useTranslation();
  const badges = {
    active: { children: t("connectedApps.connected"), tone: "success" },
    pending: { children: t("connectedApps.pending") },
    blocked: { children: t("connectedApps.blocked"), tone: "destructive" },
    expired: { children: t("connectedApps.expired") },
    revoked: { children: t("connectedApps.disconnected") },
  } as const;
  return (state) => badges[state];
}
