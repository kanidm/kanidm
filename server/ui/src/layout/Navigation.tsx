import { Link } from "@tanstack/react-router";
import { useQuery } from "@tanstack/react-query";
import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";
import type { AuthenticatedSession } from "@/api/session";
import { administrationQuery, isOffered } from "@/entry/queries";
import { navItem } from "./navItem";
import { useNavigationItems } from "./navigationItems";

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
  const { own, administration } = useNavigationItems();
  const isVisible = {
    "/": true,
    "/profile": true,
    "/credentials": session.ui_hints.includes("credentialupdate"),
    "/sessions": true,
    "/people": isOffered(data?.person),
    "/groups": isOffered(data?.group),
    "/oauth2-clients": isOffered(data?.oauth2_client),
    "/service-accounts": isOffered(data?.service_account),
    "/custom-fields": isOffered(data?.custom_field),
    "/provisioning": isOffered(data?.scim_outbound),
    "/settings": isOffered(data?.domain),
  };
  const listOf = (items: typeof own | typeof administration) => (
    <NavigationList>
      {items
        .filter(({ to }) => isVisible[to])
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
    </NavigationList>
  );

  return (
    <nav aria-label={t("app.navigation")}>
      {listOf(own)}
      {administration.some(({ to }) => isVisible[to]) && (
        <>
          <NavigationHeading />
          {listOf(administration)}
        </>
      )}
    </nav>
  );
}

export function NavigationList({ children }: { children: ReactNode }) {
  return <ul className="flex flex-col gap-0.5 branded:gap-1.5">{children}</ul>;
}

/** Above the pages for administrators. */
export function NavigationHeading() {
  const { t } = useTranslation();
  return <p className="px-3 pt-5 pb-1.5 text-sm text-sidebar-muted">{t("app.administration")}</p>;
}
