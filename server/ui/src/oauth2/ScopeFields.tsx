import { useState } from "react";
import { useTranslation } from "react-i18next";
import { CheckList } from "@/components/CheckList";
import { Field } from "@/components/Field";
import { isScope, listOf, valuesIn } from "./values";

/** What someone who only signs in to an application usually needs. */
export const USUAL_SCOPES = ["openid", "profile", "email"];

/** The scopes that the user chooses with `ScopeFields`. */
export function useScopes(before: string[], hasStandard = true) {
  const { t } = useTranslation();
  // The server itself has a meaning for these.
  const standard = [
    { value: "openid", label: t("clients.scopeOpenid") },
    { value: "profile", label: t("clients.scopeProfile") },
    { value: "email", label: t("clients.scopeEmail") },
    { value: "groups", label: t("clients.scopeGroups") },
    { value: "ssh_publickeys", label: t("clients.scopeSshKeys") },
  ];
  const isStandard = (scope: string) =>
    hasStandard && standard.some(({ value }) => value === scope);
  const [checked, setChecked] = useState(() => before.filter(isStandard));
  const [text, setText] = useState(() => listOf(before.filter((scope) => !isStandard(scope))));
  const others = valuesIn(text);
  const scopes = [...new Set([...checked, ...others])];
  return {
    scopes,
    /** The problem with them, if there is one. */
    check: (): string | null => {
      if (!others.every(isScope)) {
        return t("clients.invalidScope");
      }
      if (scopes.length > 0) {
        return null;
      }
      return hasStandard ? t("clients.chooseScope") : t("clients.enterScope");
    },
    fields: {
      standard: hasStandard ? standard : [],
      // These can also be typed. Each has only one state.
      checked: scopes.filter(isStandard),
      setChecked: (next: string[]) => {
        setChecked(next);
        if (others.some(isStandard)) {
          setText(listOf(others.filter((scope) => !isStandard(scope))));
        }
      },
      text,
      setText,
    },
  };
}

export function ScopeFields({
  fields: { standard, checked, setChecked, text, setText },
  legend,
  hint,
  otherHint,
  error,
  isPending,
}: {
  fields: ReturnType<typeof useScopes>["fields"];
  legend: string;
  hint?: string;
  otherHint: string;
  error: string | null | undefined;
  isPending: boolean;
}) {
  const { t } = useTranslation();
  const hasStandard = standard.length > 0;
  return (
    <>
      {hasStandard && (
        <CheckList
          legend={legend}
          options={standard}
          checked={checked}
          onChange={setChecked}
          hint={hint}
          disabled={isPending}
        />
      )}
      <Field
        label={hasStandard ? t("clients.otherScopes") : t("clients.scopes")}
        hint={otherHint}
        error={error}
        name="scopes"
        autoComplete="off"
        autoCapitalize="none"
        spellCheck={false}
        readOnly={isPending}
        value={text}
        onChange={(event) => setText(event.target.value)}
      />
    </>
  );
}
