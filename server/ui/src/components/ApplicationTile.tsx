import { ExternalLinkIcon } from "lucide-react";
import { useTranslation } from "react-i18next";
import type { Application } from "@/api/applications";
import { ApplicationIcon } from "./ApplicationIcon";

/** A link to an application. Without an address, it only shows what that looks like. */
export function ApplicationTile({
  displayName,
  address,
  image,
}: Pick<Application, "displayName" | "image"> & { address?: string }) {
  const { t } = useTranslation();
  return (
    <a
      href={address}
      target="_blank"
      rel="noreferrer"
      className="flex h-full min-h-21 items-center gap-3.5 rounded-xl border bg-card px-4.5 py-2 font-medium hover:bg-muted"
    >
      <ApplicationIcon image={image} name={displayName} className="size-11" />
      <span className="min-w-0 flex-1 wrap-anywhere">
        {displayName} <span className="sr-only">{t("applications.newTab")}</span>
      </span>
      <ExternalLinkIcon
        className="size-4 shrink-0 text-muted-foreground"
        strokeWidth={1.8}
        aria-hidden
      />
    </a>
  );
}
