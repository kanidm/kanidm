import { cn } from "cn";
import { LockIcon, LogOutIcon, MenuIcon, SearchIcon } from "lucide-react";
import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { ApplicationTile } from "@/components/ApplicationTile";
import { Card } from "@/components/Card";
import { inputStyle } from "@/components/Field";
import { buttonVariants } from "@/components/ui/button";
import { NavigationHeading, NavigationList } from "@/layout/Navigation";
import { PublicLayout } from "@/layout/PublicLayout";
import { SidebarEnd, SidebarFrame } from "@/layout/Sidebar";
import { ThemeButtons } from "@/layout/ThemeControl";
import { navItem } from "@/layout/navItem";
import { useNavigationItems } from "@/layout/navigationItems";
import { ScreenContext } from "@/layout/useScreen";
import { IsolatedText } from "./IsolatedText";
import { WelcomeCard } from "./WelcomeCard";
import { paletteProperties } from "./document";
import type { Presentation } from "./look";
import { PreviewSite, useSite } from "./site";

export type PreviewTheme = "light" | "dark";

/** Somebody who does not exist. */
const PERSON = {
  username: "maya.okafor",
  name: "Maya Okafor",
  account: "maya.okafor@idm.example.com",
};
const APPLICATIONS = ["Forgejo", "Grafana", "Home Assistant", "Nextcloud", "Paperless", "Wiki"];

/** The size of each screen, and how much smaller to show it on a page and in a dialog. */
const SCREENS = {
  computer: {
    size: "[--height:600px] [--width:960px]",
    page: "[--scale:0.256] min-[24.375rem]:[--scale:0.329] md:[--scale:0.6]",
    dialog: "[--scale:0.32] max-md:[--scale:0.24]",
  },
  /** The same for a page that needs more height. */
  tallComputer: {
    size: "[--height:760px] [--width:1216px]",
    page: "[--scale:0.2021] min-[24.375rem]:[--scale:0.2597] md:[--scale:0.4737]",
    dialog: "[--scale:0.2526] max-md:[--scale:0.1895]",
  },
  phone: {
    size: "[--height:844px] [--width:390px]",
    page: "[--scale:0.4265] max-md:[--scale:0.4]",
    dialog: "[--scale:0.2275] max-md:[--scale:0.1706]",
  },
  menu: {
    size: "[--height:800px] [--width:248px]",
    page: "[--scale:0.45] max-md:[--scale:0.4225]",
    dialog: "[--scale:0.45] max-md:[--scale:0.4225]",
  },
};

interface Props {
  presentation: Presentation;
  theme: PreviewTheme;
  place: "page" | "dialog";
}

/** A smaller copy of a screen, which nobody can use. */
function Screen({
  name,
  presentation,
  theme,
  place,
  children,
}: Props & { name: keyof typeof SCREENS; children: ReactNode }) {
  const { palette } = presentation.look;
  const screen = SCREENS[name];
  return (
    <div
      inert
      aria-hidden
      className={cn(
        "h-[calc(var(--height)*var(--scale))] w-[calc(var(--width)*var(--scale))] overflow-hidden rounded-md ring-1 ring-border",
        screen.size,
        screen[place],
      )}
    >
      <div
        className={cn(
          "relative h-(--height) w-(--width) origin-top-left scale-(--scale) overflow-hidden bg-background text-foreground [--screen-height:var(--height)]",
          theme === "dark" ? "dark scheme-dark" : "light scheme-light",
        )}
        style={palette ? paletteProperties(palette) : undefined}
      >
        <PreviewSite presentation={presentation}>
          <ScreenContext value={{ isWide: name !== "phone", isShort: false }}>
            {children}
          </ScreenContext>
        </PreviewSite>
      </div>
    </div>
  );
}

type ScreenProps = Props & { screen: "computer" | "phone" };

/** The page where people enter their username. */
export function SignInPreview({ screen, ...props }: ScreenProps) {
  return (
    <Screen name={screen} {...props}>
      <PublicLayout canSplit isPreview>
        <SignInContent />
      </PublicLayout>
    </Screen>
  );
}

/** The next step of a login. All of them are centred, and so is the first one after an error. */
export function PasswordPreview({ screen, ...props }: ScreenProps) {
  return (
    <Screen name={screen} {...props}>
      <PublicLayout canSplit={false} isPreview>
        <PasswordContent />
      </PublicLayout>
    </Screen>
  );
}

/** A real field would get the focus of a dialog, and what a password manager fills in. */
function PreviewField({ name, value }: { name: string; value: string }) {
  return (
    <div className="flex flex-col gap-1.5">
      <p className="font-medium">{name}</p>
      <div className={cn(inputStyle, "flex items-center")}>{value}</div>
    </div>
  );
}

function SignInTitle() {
  const { t } = useTranslation();
  const site = useSite().isolatedName;
  return (
    <p className="text-center text-2xl font-semibold text-balance wrap-anywhere">
      <IsolatedText>{t("login.title", { site })}</IsolatedText>
    </p>
  );
}

function PasswordContent() {
  const { t } = useTranslation();
  return (
    <Card className="flex w-full flex-col gap-4.5 p-7">
      <div className="flex flex-col gap-1 text-center">
        <SignInTitle />
        <p className="wrap-anywhere text-muted-foreground">
          {t("login.asUser", { user: PERSON.username })}{" "}
          <span className={buttonVariants({ variant: "link", size: "inline" })}>
            {t("login.changeUser")}
          </span>
        </p>
      </div>
      <PreviewField name={t("login.password")} value="••••••••••••" />
      <span className={buttonVariants()}>{t("actions.signIn")}</span>
    </Card>
  );
}

function SignInContent() {
  const { t } = useTranslation();
  return (
    <Card className="flex w-full flex-col gap-4.5 p-7">
      <SignInTitle />
      <PreviewField name={t("login.username")} value={PERSON.username} />
      <span className={buttonVariants()}>{t("login.continue")}</span>
      <p>
        <span className={buttonVariants({ variant: "link", size: "inline" })}>
          {t("login.cannotSignIn")}
        </span>
      </p>
    </Card>
  );
}

/** The page where people ask for a link to recover their account. */
export function HelpPreview({ screen, ...props }: ScreenProps) {
  const { t } = useTranslation();
  return (
    <Screen name={screen === "computer" ? "tallComputer" : screen} {...props}>
      <PublicLayout art="help" isPreview>
        <MessageContent title={t("recover.title")} text={t("recover.description")}>
          <div className="flex flex-col gap-1.5">
            <p className="font-medium">{t("recover.email")}</p>
            <div className={inputStyle} />
          </div>
          <span className={buttonVariants()}>{t("recover.submit")}</span>
          <span
            className={buttonVariants({
              variant: "link",
              size: "inline",
              className: "self-center",
            })}
          >
            {t("actions.backToSignIn")}
          </span>
        </MessageContent>
      </PublicLayout>
    </Screen>
  );
}

/** What people see after they sign out. */
export function GoodbyePreview({ screen, ...props }: ScreenProps) {
  const { t } = useTranslation();
  return (
    <Screen name={screen === "computer" ? "tallComputer" : screen} {...props}>
      <PublicLayout art="signed_out" isPreview>
        <MessageContent title={t("signedOut.title")} text={t("signedOut.signedOut")}>
          <span className={buttonVariants()}>{t("signedOut.signInAgain")}</span>
        </MessageContent>
      </PublicLayout>
    </Screen>
  );
}

function MessageContent({
  title,
  text,
  children,
}: {
  title: string;
  text: string;
  children: ReactNode;
}) {
  return (
    <Card className="flex w-full flex-col gap-4.5 p-7">
      <div className="flex flex-col gap-2 text-center">
        <p className="text-2xl font-semibold text-balance">{title}</p>
        <p className="text-muted-foreground">{text}</p>
      </div>
      {children}
    </Card>
  );
}

/** The first page after signing in. */
export function ApplicationsPreview({ screen, ...props }: ScreenProps) {
  return (
    <Screen name={screen} {...props}>
      <ApplicationsContent isWide={screen === "computer"} theme={props.theme} />
    </Screen>
  );
}

function ApplicationsContent({ isWide, theme }: { isWide: boolean; theme: PreviewTheme }) {
  const { t } = useTranslation();
  const { welcome } = useSite().look;
  return (
    <div className="flex h-full">
      {isWide && (
        <div className="h-full w-sidebar shrink-0">
          <MenuContent theme={theme} />
        </div>
      )}
      <div className="min-w-0 flex-1">
        <div className="flex min-h-15 items-center gap-3 border-b bg-card px-5 py-2">
          {!isWide && (
            <span className={buttonVariants({ variant: "ghost", size: "icon" })}>
              <MenuIcon className="size-5" strokeWidth={1.8} />
            </span>
          )}
          <p className="min-w-0 flex-1 truncate">{t("applications.title")}</p>
          <span className={buttonVariants({ variant: "outline" })}>
            <LockIcon className="size-4.5" strokeWidth={1.8} />
            {t("unlock.title")}
          </span>
        </div>
        <div className={cn("flex flex-col gap-5", isWide ? "px-8 pt-7" : "px-4 pt-5")}>
          <div
            className={cn(
              "flex flex-wrap items-center justify-between gap-3",
              welcome && "gap-y-5",
            )}
          >
            <p className="text-2xl font-semibold">{t("applications.title")}</p>
            {welcome && <WelcomeCard heading={welcome.heading} name={PERSON.name} />}
            <div
              className={cn(
                inputStyle,
                "flex items-center gap-2.5 text-muted-foreground",
                isWide && "max-w-75",
              )}
            >
              <SearchIcon className="size-4.5 text-foreground" strokeWidth={1.8} />
              {t("applications.search")}
            </div>
          </div>
          <div className="grid grid-cols-[repeat(auto-fill,minmax(min(14.375rem,100%),1fr))] gap-3.5">
            {APPLICATIONS.map((name) => (
              <ApplicationTile key={name} displayName={name} image={null} />
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}

/** The menu with every page, as the preview can't know what people can use. */
export function MenuPreview(props: Props) {
  return (
    <Screen name="menu" {...props}>
      <MenuContent theme={props.theme} />
    </Screen>
  );
}

function MenuContent({ theme }: { theme: PreviewTheme }) {
  const { t } = useTranslation();
  const { own, administration } = useNavigationItems();
  const listOf = (items: typeof own | typeof administration) => (
    <NavigationList>
      {items.map(({ to, label, icon: Icon }) => (
        <li key={to}>
          <span className={navItem} aria-current={to === "/" ? "page" : undefined}>
            <Icon className="size-4.5" strokeWidth={1.8} />
            {label}
          </span>
        </li>
      ))}
    </NavigationList>
  );
  return (
    <SidebarFrame>
      <div>
        {listOf(own)}
        <NavigationHeading />
        {listOf(administration)}
      </div>
      <SidebarEnd name={PERSON.account}>
        <ThemeButtons theme={theme} />
        <span className={navItem}>
          <LogOutIcon className="size-4.5" strokeWidth={1.8} />
          {t("actions.signOut")}
        </span>
      </SidebarEnd>
    </SidebarFrame>
  );
}
