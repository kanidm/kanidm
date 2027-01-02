import { cn } from "cn";
import { createContext, use, useEffect, useRef } from "react";
import { useTranslation } from "react-i18next";
import { IsolatedText } from "@/branding/IsolatedText";
import { useSite } from "@/branding/site";

let isFirstPage = true;

/** Shows the name of the page outside of it. Null while there is none. */
export const PageNameContext = createContext<(name: string | null) => void>(() => undefined);

/**
 * The heading of a page, which is also the title of the document. After the first page, showing
 * another moves the focus to its heading, so that keyboard and screen reader users continue there.
 *
 * Names that somebody else chose have to come from `isolate`.
 */
export function PageTitle({ children, className }: { children: string; className?: string }) {
  const { t } = useTranslation();
  const heading = useRef<HTMLHeadingElement>(null);
  const site = useSite().isolatedName;

  useEffect(() => {
    if (!isFirstPage) {
      heading.current?.focus();
    }
    isFirstPage = false;
  }, []);

  useEffect(() => {
    document.title = t("app.documentTitle", { page: children, site });
  }, [t, children, site]);

  const setPageName = use(PageNameContext);
  useEffect(() => {
    setPageName(children);
    return () => setPageName(null);
  }, [setPageName, children]);

  return (
    <h1
      ref={heading}
      tabIndex={-1}
      className={cn("text-2xl font-semibold text-balance wrap-anywhere outline-none", className)}
    >
      <IsolatedText>{children}</IsolatedText>
    </h1>
  );
}
