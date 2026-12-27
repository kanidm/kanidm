import { useTranslation } from "react-i18next";
import { conflictsOf } from "@/api/entry";
import { isUnknownName } from "@/api/administration";
import { ApiError } from "@/api/request";
import { ErrorNote, Note } from "@/layout/Note";
import type { EntryField } from "./fields";

/** Why the server did not make a change. */
export function ChangeError({
  error,
  refused,
  invalid,
  text = null,
}: {
  error: Error;
  refused: string;
  /** Shown if the server can't accept the change, in place of a general text. */
  invalid?: string | undefined;
  /** Shown in place of all other texts. */
  text?: string | null;
}) {
  const { t } = useTranslation();
  const status = error instanceof ApiError ? error.status : null;
  if (text !== null) {
    return <Note>{text}</Note>;
  }
  if (status === 403) {
    return <Note>{refused}</Note>;
  }
  return status === 400 ? (
    <Note>{invalid ?? t("profile.invalid")}</Note>
  ) : (
    <ErrorNote error={error} />
  );
}

/** Returns the problem of each field that the server had one with, by its attribute. */
export function useFieldErrors(
  fields: Pick<EntryField, "attribute" | "taken">[],
): (error: Error) => Record<string, string> {
  const { t } = useTranslation();
  return (error) => {
    if (isUnknownName(error)) {
      return { entry_managed_by: t("entries.unknownName") };
    }
    const problems = conflictsOf(error).map((attribute) => [
      attribute,
      fields.find((field) => field.attribute === attribute)?.taken ?? t("profile.valueTaken"),
    ]);
    return Object.fromEntries(problems);
  };
}

/** Shown while editing is locked again before the user has finished. */
export function LockedNote({ children }: { children: string }) {
  return (
    <output className="rounded-md border border-editing-border bg-editing-soft px-3.5 py-2.5">
      {children}
    </output>
  );
}
