import { Link, useMatches } from "@tanstack/react-router";
import { MenuIcon, XIcon } from "lucide-react";
import { Suspense, useRef, useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { Button } from "@/components/ui/button";
import { Sheet, SheetClose, SheetContent, SheetTitle, SheetTrigger } from "@/components/ui/sheet";
import { EditingStatus } from "./EditingStatus";
import { PageNameContext } from "./PageTitle";
import { Sidebar, type SidebarProps } from "./Sidebar";

type Props = Pick<SidebarProps, "session" | "isSigningOut" | "onSignOut"> & {
  /** When the server last confirmed the session. */
  checkedAt: number;
  children: ReactNode;
};

/** For pages that need a session. */
export function AppLayout({ checkedAt, children, ...sidebar }: Props) {
  const { t } = useTranslation();
  const { parent, ParentLink } = useMatches({
    select: (matches) => matches.at(-1)?.staticData ?? {},
  });
  const [name, setName] = useState<string | null>(null);
  return (
    <div className="flex min-h-dvh">
      <a
        href="#content"
        className="sr-only z-50 rounded-md bg-card px-3 py-2 focus:not-sr-only focus:absolute focus:top-3 focus:left-3"
      >
        {t("app.skipToContent")}
      </a>
      <div className="sticky top-0 h-dvh w-sidebar shrink-0 max-md:hidden">
        <Sidebar {...sidebar} />
      </div>
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex min-h-15 items-center gap-3 border-b bg-card px-5 py-2">
          <MenuSheet {...sidebar} />
          <p className="min-w-0 flex-1 truncate">
            {(parent || ParentLink) && (
              <>
                {parent && (
                  <Link to={parent.to} className="font-medium text-link hover:underline">
                    {parent.title(t)}
                  </Link>
                )}
                {ParentLink && (
                  <Suspense>
                    <ParentLink />
                  </Suspense>
                )}{" "}
                <span className="text-muted-foreground" aria-hidden>
                  /
                </span>{" "}
              </>
            )}
            {name}
          </p>
          <EditingStatus privilege={sidebar.session.privilege} checkedAt={checkedAt} />
        </header>
        <main
          id="content"
          tabIndex={-1}
          className="mx-auto flex w-full max-w-page flex-col gap-5 px-4 pt-5 pb-12 outline-none md:px-8 md:pt-7 md:pb-14"
        >
          <PageNameContext value={setName}>{children}</PageNameContext>
        </main>
      </div>
    </div>
  );
}

/** The sidebar on narrow screens. */
function MenuSheet({ onSignOut, ...sidebar }: Omit<Props, "checkedAt" | "children">) {
  const { t } = useTranslation();
  const [isOpen, setIsOpen] = useState(false);
  // Following a link moves the focus to the heading of the page, even if it is the current page.
  // Otherwise it returns to the button.
  const hasNavigated = useRef(false);

  return (
    <Sheet
      open={isOpen}
      onOpenChange={(open) => {
        hasNavigated.current = false;
        setIsOpen(open);
      }}
    >
      <SheetTrigger
        render={
          <Button
            variant="ghost"
            size="icon"
            className="md:hidden"
            aria-label={t("app.openMenu")}
          />
        }
      >
        <MenuIcon className="size-5" strokeWidth={1.8} />
      </SheetTrigger>
      <SheetContent
        side="left"
        className="data-[side=left]:w-sidebar data-[side=left]:border-r-0"
        finalFocus={() =>
          !hasNavigated.current || document.querySelector<HTMLElement>("#content h1")
        }
      >
        <SheetTitle className="sr-only">{t("app.navigation")}</SheetTitle>
        <Sidebar
          {...sidebar}
          onNavigate={() => {
            hasNavigated.current = true;
            setIsOpen(false);
          }}
          onSignOut={() => {
            // An error is shown in the page.
            setIsOpen(false);
            onSignOut();
          }}
          closeButton={
            <SheetClose
              aria-label={t("app.closeMenu")}
              className="flex size-11 shrink-0 cursor-pointer items-center justify-center rounded-md text-sidebar-item hover:bg-sidebar-item-hover"
            >
              <XIcon className="size-4.5" strokeWidth={1.8} />
            </SheetClose>
          }
        />
      </SheetContent>
    </Sheet>
  );
}
