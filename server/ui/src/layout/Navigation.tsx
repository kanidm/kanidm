import { Link } from "@tanstack/react-router";
import { useQuery } from "@tanstack/react-query";
import {
  ArrowRightLeftIcon,
  BotIcon,
  KeyIcon,
  LayersIcon,
  LayoutGridIcon,
  ListPlusIcon,
  MonitorIcon,
  MonitorSmartphoneIcon,
  Settings2Icon,
  UserIcon,
  UsersIcon,
} from "lucide-react";
import { useTranslation } from "react-i18next";
import type { AuthenticatedSession } from "@/api/session";
import { administrationQuery, isOffered } from "@/entry/queries";
import { navItem } from "./navItem";

interface Props {
  session: AuthenticatedSession;
  onNavigate?: () => void;
}

/**
 * Links to the pages that the session supports. This only avoids offering pages that are of no use
 * to the account. The server decides what the account can read and change.
 */
export function Navigation({ session, onNavigate }: Props) {
  const { t } = useTranslation();
  const { data } = useQuery(administrationQuery);
  const own = [
    { to: "/", label: t("applications.title"), icon: LayoutGridIcon, visible: true },
    { to: "/profile", label: t("profile.title"), icon: UserIcon, visible: true },
    {
      to: "/credentials",
      label: t("credentials.title"),
      icon: KeyIcon,
      visible: session.ui_hints.includes("credentialupdate"),
    },
    { to: "/sessions", label: t("sessions.title"), icon: MonitorSmartphoneIcon, visible: true },
  ] as const;
  const administration = [
    { to: "/people", label: t("people.title"), icon: UsersIcon, visible: isOffered(data?.person) },
    { to: "/groups", label: t("groups.title"), icon: LayersIcon, visible: isOffered(data?.group) },
    {
      to: "/oauth2-clients",
      label: t("clients.title"),
      icon: MonitorIcon,
      visible: isOffered(data?.oauth2_client),
    },
    {
      to: "/service-accounts",
      label: t("accounts.title"),
      icon: BotIcon,
      visible: isOffered(data?.service_account),
    },
    {
      to: "/custom-fields",
      label: t("fields.title"),
      icon: ListPlusIcon,
      visible: isOffered(data?.custom_field),
    },
    {
      to: "/provisioning",
      label: t("provisioning.title"),
      icon: ArrowRightLeftIcon,
      visible: isOffered(data?.scim_outbound),
    },
    {
      to: "/settings",
      label: t("settings.title"),
      icon: Settings2Icon,
      visible: isOffered(data?.domain),
    },
  ] as const;
  const listOf = (items: typeof own | typeof administration) => (
    <ul className="flex flex-col gap-0.5">
      {items
        .filter(({ visible }) => visible)
        .map(({ to, label, icon: Icon }) => (
          <li key={to}>
            <Link
              to={to}
              activeOptions={{ exact: to === "/" }}
              {...(onNavigate && { onClick: onNavigate })}
              className={navItem}
            >
              <Icon className="size-4.5" strokeWidth={1.8} aria-hidden />
              {label}
            </Link>
          </li>
        ))}
    </ul>
  );

  return (
    <nav aria-label={t("app.navigation")}>
      {listOf(own)}
      {administration.some(({ visible }) => visible) && (
        <>
          <p className="px-3 pt-5 pb-1.5 text-sm text-sidebar-muted">{t("app.administration")}</p>
          {listOf(administration)}
        </>
      )}
    </nav>
  );
}
