import { Button } from "@base-ui/react/button";
import { cn } from "cn";
import { LogOutIcon } from "lucide-react";
import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";
import type { AuthenticatedSession } from "@/api/session";
import { useSite } from "@/branding/site";
import { Navigation } from "./Navigation";
import { SmallLogo } from "./SiteLogo";
import { ThemeControl } from "./ThemeControl";
import { navItem } from "./navItem";

export interface SidebarProps {
  session: AuthenticatedSession;
  isSigningOut: boolean;
  /** Returns whether it has begun. The user can have to confirm it first. */
  onSignOut: () => boolean;
  onNavigate?: () => void;
  /** Shown beside the name of the site. */
  closeButton?: ReactNode;
  /** Shown below that. */
  note?: ReactNode;
}

/** The content of the sidebar, and of the menu that replaces it on narrow screens. */
export function Sidebar({
  session,
  isSigningOut,
  onSignOut,
  onNavigate,
  closeButton,
  note,
}: SidebarProps) {
  const { t } = useTranslation();
  const { palette } = useSite().look;
  return (
    <SidebarFrame closeButton={closeButton}>
      {note && <div className="pb-3">{note}</div>}
      <Navigation session={session} {...(onNavigate && { onNavigate })} />
      <SidebarEnd name={session.spn}>
        <ThemeControl />
        <Button
          className={navItem}
          // Keep the focus here if signing out fails.
          focusableWhenDisabled
          disabled={isSigningOut}
          onClick={onSignOut}
        >
          <LogOutIcon className="size-4.5" strokeWidth={1.8} aria-hidden />
          {/* Nothing else shows that the button is busy if it does not fade. */}
          {palette && isSigningOut ? t("actions.signingOut") : t("actions.signOut")}
        </Button>
      </SidebarEnd>
    </SidebarFrame>
  );
}

/** The surface of the sidebar, with the logo and name of the site. */
export function SidebarFrame({
  closeButton,
  children,
}: Pick<SidebarProps, "closeButton"> & { children: ReactNode }) {
  const {
    name,
    look: { palette },
  } = useSite();
  return (
    <div
      className={cn(
        "flex h-full flex-col gap-1 overflow-y-auto bg-sidebar [--ring:var(--sidebar-ring)] px-3 py-3.5 text-sidebar-foreground",
        // The outline of the focus needs space, also where this scrolls.
        palette && "branded scroll-py-3",
      )}
    >
      <div className="flex items-center gap-2.5 px-1 pb-3">
        <SmallLogo />
        <span className="min-w-0 flex-1 text-lg font-semibold wrap-anywhere">
          <bdi>{name}</bdi>
        </span>
        {closeButton}
      </div>
      {children}
    </div>
  );
}

/** The bottom of the sidebar, with the name of the account. */
export function SidebarEnd({ name, children }: { name: string; children: ReactNode }) {
  return (
    <div className="mt-auto flex flex-col gap-0.5 pt-4 branded:gap-1.5">
      {children}
      <p className="px-3 pt-2 text-sm wrap-anywhere text-sidebar-muted">{name}</p>
    </div>
  );
}
