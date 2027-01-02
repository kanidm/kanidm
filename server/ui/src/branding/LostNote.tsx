import { useTranslation } from "react-i18next";
import { InfoNote } from "@/layout/Note";
import type { Model } from "./model";

/** Says that these requests have no answer, and what the server calls them. Nothing without one. */
export function LostNote({ lost }: { lost: Model["lost"] }) {
  const { t } = useTranslation();
  const operationIds = lost.filter((id) => id !== null);
  if (lost.length === 0) {
    return null;
  }
  return (
    <InfoNote>
      <p>
        {t("branding.lost.earlier", { count: lost.length })}{" "}
        {operationIds.length > 0 && t("branding.lost.report", { count: operationIds.length })}
      </p>
      {operationIds.map((id) => (
        <p key={id} className="font-mono text-sm wrap-anywhere">
          {id}
        </p>
      ))}
    </InfoNote>
  );
}
