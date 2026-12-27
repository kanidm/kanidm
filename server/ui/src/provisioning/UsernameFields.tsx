import { Menu } from "@base-ui/react/menu";
import { useRef, type RefObject } from "react";
import { useTranslation } from "react-i18next";
import { shortName } from "@/api/entry";
import type { AddressPolicy } from "@/api/scimOutbound";
import type { Problems } from "@/administration/ActionDialog";
import { Field, SelectField } from "@/components/Field";
import { Button } from "@/components/ui/button";
import { useCustomFieldLabels } from "@/entry/useCustomFieldLabels";
import { useSession } from "@/session/SessionGate";
import type { UsernameDraft, UsernameFormat } from "./describe";

const FORMATS: UsernameFormat[] = ["name", "domain", "pattern"];

/** What the application calls the people of a rule. */
export function UsernameFields({
  app,
  policy: { username_format: format, allowed_domains: domains },
  draft,
  hint,
  problems,
  isPending,
  onChange,
}: {
  app: string;
  policy: AddressPolicy;
  draft: UsernameDraft;
  hint?: string;
  problems: Problems;
  isPending: boolean;
  onChange: (draft: UsernameDraft) => void;
}) {
  const { t } = useTranslation();
  const name = shortName(useSession().spn);
  const texts = {
    name: t("provisioning.formatName", { name }),
    domain: t("provisioning.formatDomain", {
      address: `${name}@${draft.domain.trim() || "example.com"}`,
    }),
    pattern: t("provisioning.formatPattern"),
  };
  return (
    <>
      <SelectField
        label={t("provisioning.usernameIn", { app })}
        {...(hint && { hint })}
        name="format"
        disabled={isPending}
        options={FORMATS.filter((value) => format !== "email" || value !== "name").map((value) => ({
          value,
          label: texts[value],
        }))}
        value={draft.format}
        onChange={({ target }) =>
          onChange({
            ...draft,
            format: FORMATS.find((value) => value === target.value) ?? draft.format,
          })
        }
      />
      {draft.format === "domain" &&
        (domains.length > 0 ? (
          <SelectField
            label={t("provisioning.domain")}
            error={problems["domain"]}
            name="domain"
            disabled={isPending}
            options={domains.map((value) => ({ value, label: value }))}
            value={draft.domain}
            onChange={({ target }) => onChange({ ...draft, domain: target.value })}
          />
        ) : (
          <Field
            label={t("provisioning.domain")}
            error={problems["domain"]}
            name="domain"
            autoComplete="off"
            autoCapitalize="none"
            spellCheck={false}
            readOnly={isPending}
            value={draft.domain}
            onChange={({ target }) => onChange({ ...draft, domain: target.value })}
          />
        ))}
      {draft.format === "pattern" && (
        <PatternField
          label={t("provisioning.pattern")}
          hint={t("provisioning.patternHint")}
          error={problems["pattern"]}
          name="pattern"
          isUsername
          isPending={isPending}
          value={draft.pattern}
          onChange={(pattern) => onChange({ ...draft, pattern })}
        />
      )}
    </>
  );
}

/** A pattern, which can have values of a person in it. */
export function PatternField({
  label,
  hint,
  error,
  name,
  describedBy,
  isUsername = false,
  hasUuid = false,
  isPending,
  value,
  onChange,
}: {
  label: string;
  hint: string;
  error: string | null | undefined;
  name: string;
  /** What else is about it on the page. */
  describedBy?: string;
  /** Display names aren't unique, so a username can't have one. */
  isUsername?: boolean;
  /** Only an extra address can have the person's UUID. */
  hasUuid?: boolean;
  isPending: boolean;
  value: string;
  onChange: (value: string) => void;
}) {
  const input = useRef<HTMLInputElement>(null);
  const insert = (text: string) => {
    const { selectionStart, selectionEnd } = input.current ?? {};
    const start = selectionStart ?? value.length;
    onChange(value.slice(0, start) + text + value.slice(selectionEnd ?? start));
  };
  return (
    <div className="flex flex-col items-start gap-1.5 *:first:w-full">
      <Field
        ref={input}
        label={label}
        hint={hint}
        error={error}
        name={name}
        aria-describedby={describedBy}
        className="font-mono text-sm"
        autoComplete="off"
        autoCapitalize="none"
        spellCheck={false}
        readOnly={isPending}
        value={value}
        onChange={({ target }) => onChange(target.value)}
      />
      <InsertMenu
        isUsername={isUsername}
        hasUuid={hasUuid}
        disabled={isPending}
        finalFocus={input}
        onInsert={insert}
      />
    </div>
  );
}

/** The values of a person that a pattern can have. */
function InsertMenu({
  isUsername,
  hasUuid,
  disabled,
  finalFocus,
  onInsert,
}: {
  isUsername: boolean;
  hasUuid: boolean;
  disabled: boolean;
  finalFocus: RefObject<HTMLInputElement | null>;
  onInsert: (text: string) => void;
}) {
  const { t } = useTranslation();
  const labels = useCustomFieldLabels();
  const values = [
    { name: "name", label: t("profile.username") },
    ...(isUsername ? [] : [{ name: "displayname", label: t("profile.displayName") }]),
    ...(hasUuid ? [{ name: "uuid", label: t("entries.uuid") }] : []),
    ...[...labels]
      .map(([name, label]) => ({ name, label: label ?? name }))
      .toSorted((a, b) => a.label.localeCompare(b.label)),
  ];
  return (
    <Menu.Root>
      <Menu.Trigger render={<Button variant="outline" disabled={disabled} />}>
        {t("provisioning.insert")}
      </Menu.Trigger>
      <Menu.Portal>
        <Menu.Positioner sideOffset={4} align="start" className="z-50">
          <Menu.Popup
            finalFocus={finalFocus}
            className="max-h-[min(15rem,var(--available-height))] max-w-(--available-width) overflow-y-auto rounded-xl border bg-popover p-1 text-popover-foreground shadow-floating"
          >
            {values.map(({ name, label }) => (
              <Menu.Item
                key={name}
                onClick={() => onInsert(`{${name}}`)}
                className="flex min-h-10 cursor-pointer flex-wrap items-center gap-x-2.5 rounded-md px-2.5 font-medium wrap-anywhere data-highlighted:bg-muted max-md:min-h-11"
              >
                {label}
                <span className="font-mono text-sm font-normal text-muted-foreground">{`{${name}}`}</span>
              </Menu.Item>
            ))}
          </Menu.Popup>
        </Menu.Positioner>
      </Menu.Portal>
    </Menu.Root>
  );
}
