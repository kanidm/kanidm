import { useTranslation } from "react-i18next";
import { InfoNote } from "@/layout/Note";
import type { Model } from "./model";

/** Says that these requests have no answer, and what the server calls them. Nothing without one. */
export function LostNote({ lost }: { lost: Model["lost"] }) {
  const { t } = useTranslation();
  if (lost.length === 0) {
    return null;
  }
  return (
    <InfoNote>
      <WithOperationIds operationIds={lost}>
        {t("branding.lost.earlier", { count: lost.length })}
      </WithOperationIds>
    </InfoNote>
  );
}

/** A text about some requests, and once what to do with what the server calls them. */
export function WithOperationIds({
  children,
  operationIds,
}: {
  /** Not needed if there are several texts before this. */
  children?: string;
  /** Null for each one that the server did not name. */
  operationIds: (string | null)[];
}) {
  const { t } = useTranslation();
  const known = [...new Set(operationIds)].filter((id) => id !== null);
  const report = known.length > 0 ? t("branding.lost.report", { count: known.length }) : "";
  return (
    <>
      <p className="empty:hidden">{[children, report].filter(Boolean).join(" ")}</p>
      {known.map((id) => (
        <p key={id} className="font-mono text-sm wrap-anywhere">
          {id}
        </p>
      ))}
    </>
  );
}
