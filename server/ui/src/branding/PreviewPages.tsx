import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { Segments } from "@/components/Segments";
import {
  ApplicationsPreview,
  GoodbyePreview,
  HelpPreview,
  MenuPreview,
  PasswordPreview,
  SignInPreview,
  type PreviewTheme,
} from "./Preview";
import type { Presentation } from "./look";
import type { BrandedPage } from "./theme";

const PREVIEWS = {
  signIn: SignInPreview,
  password: PasswordPreview,
  applications: ApplicationsPreview,
  help: HelpPreview,
  goodbye: GoodbyePreview,
};

/** Chooses one of the pages, or only names it if there is no other. */
export function PageChoice({
  pages,
  value,
  onChange,
}: {
  pages: readonly BrandedPage[];
  value: BrandedPage;
  onChange: (page: BrandedPage) => void;
}) {
  const { t } = useTranslation();
  const names = {
    signIn: t("branding.preview.signIn"),
    password: t("branding.preview.password"),
    applications: t("applications.title"),
    help: t("branding.preview.help"),
    goodbye: t("branding.preview.goodbye"),
  };
  if (pages.length === 1) {
    return <p className="font-semibold">{names[value]}</p>;
  }
  return (
    <Segments
      label={t("branding.preview.page")}
      value={value}
      options={pages.map((page) => ({ value: page, label: names[page] }))}
      onChange={onChange}
    />
  );
}

/** What a page looks like on a computer and on a phone, and the menu, which a phone only shows on request. */
export function PreviewFigures({
  page,
  ...props
}: {
  page: BrandedPage;
  presentation: Presentation;
  theme: PreviewTheme;
  place: "page" | "dialog";
}) {
  const { t } = useTranslation();
  const Preview = PREVIEWS[page];
  const hasMenu = page === "applications" || (page === "signIn" && props.place === "page");
  return (
    <>
      <Figure name={t("branding.preview.computer")}>
        <Preview screen="computer" {...props} />
      </Figure>
      <Figure name={t("branding.preview.phone")}>
        <Preview screen="phone" {...props} />
      </Figure>
      {hasMenu && (
        <Figure name={t("branding.preview.menu")}>
          <MenuPreview {...props} />
        </Figure>
      )}
    </>
  );
}

function Figure({ name, children }: { name: string; children: ReactNode }) {
  return (
    <figure className="flex flex-col gap-2">
      {children}
      <figcaption className="text-sm text-muted-foreground">{name}</figcaption>
    </figure>
  );
}
