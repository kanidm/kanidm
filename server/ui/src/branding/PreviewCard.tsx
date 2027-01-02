import { useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { code } from "@/administration/RowsCard";
import { Card } from "@/components/Card";
import { Segments } from "@/components/Segments";
import type { PreviewTheme } from "./Preview";
import { PageChoice, PreviewFigures } from "./PreviewPages";
import { pagesOf, type BrandedPage } from "./theme";
import type { Presentation } from "./look";

const currentTheme = (): PreviewTheme =>
  document.documentElement.classList.contains("dark") ? "dark" : "light";

/** What the pages look like, on a computer and on a phone. */
export function PreviewCard({
  presentation,
  text,
  children,
}: {
  presentation: Presentation;
  /** Says what the preview has. */
  text: string;
  /** What is published on the server that answered. */
  children: ReactNode;
}) {
  const { t } = useTranslation();
  const [chosen, setChosen] = useState<BrandedPage>("signIn");
  const pages = pagesOf(presentation.look.layout);
  const page = pages.includes(chosen) ? chosen : "signIn";
  const [theme, setTheme] = useState(currentTheme);
  return (
    <Card className="p-0">
      <div className="flex flex-wrap items-center justify-between gap-3 p-5 pb-4">
        <div className="flex-[1_1_16.25rem]">
          <h2 className="text-lg font-semibold">{t("branding.preview.title")}</h2>
          <p className="text-muted-foreground">{text}</p>
        </div>
        <div className="flex flex-wrap gap-2.5">
          <PageChoice pages={pages} value={page} onChange={setChosen} />
          <Segments
            label={t("branding.preview.theme")}
            value={theme}
            options={[
              { value: "light", label: t("theme.light") },
              { value: "dark", label: t("theme.dark") },
            ]}
            onChange={setTheme}
          />
        </div>
      </div>
      <div className="flex flex-wrap items-start gap-4 px-5 pb-4.5">
        <PreviewFigures page={page} presentation={presentation} theme={theme} place="page" />
      </div>
      <p className="flex flex-wrap gap-x-3 gap-y-1 border-t px-5 py-3 text-muted-foreground max-md:px-4">
        {children}
      </p>
    </Card>
  );
}

/** Identifies what is published, to compare it between servers. */
export function Version({ revision, isOld }: { revision: string; isOld: boolean }) {
  const { t } = useTranslation();
  return (
    <>
      <span>
        {isOld ? t("branding.stale.version") : t("branding.preview.version")}{" "}
        <span className={`${code} text-foreground`}>
          {revision.slice(0, 4)} {revision.slice(4, 8)}
        </span>
      </span>
      <span>{t("branding.preview.versionText")}</span>
    </>
  );
}
