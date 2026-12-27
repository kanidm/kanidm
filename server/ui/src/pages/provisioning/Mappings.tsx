import { useState } from "react";
import { useTranslation } from "react-i18next";
import {
  uuidPattern,
  type Alias,
  type Mapping,
  type Rule,
  type Source,
  type Status,
} from "@/api/scimOutbound";
import { Button } from "@/components/ui/button";
import { field, Sources, textField } from "./shared";

type Access = Status["access"] | null;

function ids(sources: Source[], kind: "Person" | "Group") {
  return sources.flatMap((source) => {
    if ("Person" in source) return kind === "Person" ? [source.Person] : [];
    return kind === "Group" ? [source.Group] : [];
  });
}

function parseIds(text: string) {
  return [...new Set(text.toLowerCase().trim().split(/\s+/).filter(Boolean))].toSorted();
}

export function readSources(data: FormData, id: string, previous: Source[]): Source[] {
  const read = (kind: "Person" | "Group") => {
    const value = data.get(id + kind);
    return typeof value === "string" ? parseIds(value) : ids(previous, kind);
  };
  return [
    ...read("Person").map((Person) => ({ Person })),
    ...read("Group").map((Group) => ({ Group })),
  ];
}

export function Selectors({
  id,
  sources,
  access,
  alias = false,
}: {
  id: string;
  sources: Source[];
  access: Access;
  alias?: boolean;
}) {
  const { t } = useTranslation();
  return (["Person", "Group"] as const).map((kind) => {
    const label =
      kind === "Person"
        ? alias
          ? t("scim.aliasPeople")
          : t("scim.people")
        : alias
          ? t("scim.aliasGroups")
          : t("scim.groups");
    const values = ids(sources, kind);
    return (kind === "Person" ? access?.assign : access?.rules && access.group) ? (
      <label key={kind}>
        {label}
        <textarea
          className={field}
          name={id + kind}
          rows={2}
          spellCheck={false}
          defaultValue={values.join("\n")}
          onChange={(event) => {
            const input = event.currentTarget;
            input.setCustomValidity(
              parseIds(input.value).every((value) => new RegExp(`^${uuidPattern}$`).test(value))
                ? ""
                : t("scim.invalidId"),
            );
          }}
        />
      </label>
    ) : (
      <p key={kind}>
        {label} · {values.join(", ") || t("scim.none")}
      </p>
    );
  });
}

function readValue(data: FormData, id: string): Mapping {
  const value = textField(data, id + "value");
  switch (data.get(id + "type")) {
    case "Fixed":
      return { Fixed: value };
    case "Template":
      return { Template: value };
    case "LowercaseName":
      return { LowercaseName: { suffix: value } };
    default:
      throw new Error();
  }
}

// Only editable fields participate in FormData. Retain all other settings exactly.
export function readMappings(data: FormData, id: string, rule: Rule): Rule {
  const next = { ...rule };
  if (data.has(id + "type")) next.primary = readValue(data, id);
  if (data.has(id + "display")) next.display_name = true;
  const ownership = data.get(id + "ownership");
  if (ownership === "InitialOnly" || ownership === "ReportOnly" || ownership === "Authoritative") {
    next.display_ownership = ownership;
    const prefix = id + "display";
    next.display_mapping = data.get(prefix + "type") === "Default" ? null : readValue(data, prefix);
  }
  const aliases = { ...rule.aliases };
  for (const key of data.getAll(id + "alias")) {
    if (typeof key !== "string") continue;
    const prefix = id + key;
    if (data.has(prefix + "remove")) delete aliases[key];
    else
      aliases[key] = {
        value: readValue(data, prefix),
        required: data.has(prefix + "required"),
        sources: data.has(prefix + "all") ? null : readSources(data, prefix, []),
      };
  }
  if (rule.aliases || Object.keys(aliases).length) next.aliases = aliases;
  return next;
}

function mappingValue(value: Mapping) {
  return "Fixed" in value
    ? value.Fixed
    : "Template" in value
      ? value.Template
      : value.LowercaseName.suffix;
}

function ValueFields({
  id,
  target,
  value,
  disabled = false,
}: {
  id: string;
  target: "login" | "display" | "alias";
  value: Mapping | null;
  disabled?: boolean;
}) {
  const { t } = useTranslation();
  const [label, valueLabel] = {
    login: [t("scim.mapping"), t("scim.value")],
    display: [t("scim.displayMapping"), t("scim.displayValue")],
    alias: [t("scim.aliasMapping"), t("scim.aliasValue")],
  }[target];
  const [type, setType] = useState<string>(
    !value
      ? "Default"
      : "Fixed" in value
        ? "Fixed"
        : "Template" in value
          ? "Template"
          : "LowercaseName",
  );
  return (
    <div className="grid gap-3 md:grid-cols-2">
      <label>
        {label}
        <select
          className={field}
          name={id + "type"}
          disabled={disabled}
          value={type}
          onChange={(event) => setType(event.currentTarget.value)}
        >
          {target === "display" && <option value="Default">{t("scim.defaultDisplay")}</option>}
          <option value="LowercaseName">{t("scim.lowercase")}</option>
          <option value="Fixed">{t("scim.fixed")}</option>
          <option value="Template">{t("scim.template")}</option>
        </select>
      </label>
      {type !== "Default" && (
        <label>
          {valueLabel}
          <input
            className={field}
            name={id + "value"}
            disabled={disabled}
            required={type !== "LowercaseName"}
            defaultValue={value ? mappingValue(value) : ""}
          />
        </label>
      )}
    </div>
  );
}

interface Props {
  id: string;
  rule: Rule;
  access: Access;
  managedAliases: boolean;
}

export function Mappings({ id, rule, access, managedAliases }: Props) {
  const { t } = useTranslation();
  const [added, setAdded] = useState<string[]>([]);
  const display = access?.rules && access.display;
  const routing = access?.rules && access.routing;
  const aliases = { ...rule.aliases };
  for (const key of added) aliases[key] = { value: { Template: "" }, required: false, sources: [] };
  return (
    <>
      {(display || routing) && <p className="text-muted-foreground">{t("scim.templateHelp")}</p>}
      <ValueFields id={id} target="login" value={rule.primary} disabled={!routing} />
      {!rule.display_name && (
        <label>
          <input type="checkbox" name={id + "display"} disabled={!display} required />{" "}
          {t("scim.display")}
        </label>
      )}
      <ValueFields
        id={id + "display"}
        target="display"
        value={rule.display_mapping ?? null}
        disabled={!display}
      />
      <label>
        {t("scim.ownership")}
        <select
          className={field}
          name={id + "ownership"}
          disabled={!display}
          defaultValue={rule.display_ownership ?? "Authoritative"}
        >
          <option value="Authoritative">{t("ownership.Authoritative")}</option>
          <option value="InitialOnly">{t("ownership.InitialOnly")}</option>
          <option value="ReportOnly">{t("ownership.ReportOnly")}</option>
        </select>
      </label>
      {Object.entries(aliases).map(([key, alias]) => {
        // The server checks both the previous and proposed selectors even for a value-only change.
        const editable =
          managedAliases &&
          routing &&
          (alias.sources ?? []).every((source) =>
            "Person" in source ? access.assign : access.group,
          );
        return editable ? (
          <AliasFields key={key} id={id} aliasId={key} alias={alias} access={access} />
        ) : (
          <div key={key}>
            <p>
              {alias.required
                ? t("scim.requiredAlias", { value: mappingValue(alias.value) })
                : t("scim.optionalAlias", { value: mappingValue(alias.value) })}
            </p>
            {alias.sources === null ? t("scim.all") : <Sources sources={alias.sources} />}
          </div>
        );
      })}
      {managedAliases && routing && (
        <Button
          type="button"
          variant="ghost"
          className="justify-self-start"
          onClick={() => setAdded([...added, crypto.randomUUID()])}
        >
          {t("scim.addAlias")}
        </Button>
      )}
    </>
  );
}

function AliasFields({
  id,
  aliasId,
  alias,
  access,
}: {
  id: string;
  aliasId: string;
  alias: Alias;
  access: Access;
}) {
  const { t } = useTranslation();
  const [all, setAll] = useState(alias.sources === null);
  const [remove, setRemove] = useState(false);
  const prefix = id + aliasId;
  return (
    <fieldset className="grid min-w-0 grid-cols-1 gap-3 border-t pt-3">
      <legend className="max-w-full font-medium">{t("scim.aliasId", { id: aliasId })}</legend>
      <input type="hidden" name={id + "alias"} value={aliasId} />
      <label>
        <input
          type="checkbox"
          name={prefix + "remove"}
          checked={remove}
          onChange={(event) => setRemove(event.currentTarget.checked)}
        />{" "}
        {t("scim.removeAlias")}
      </label>
      <fieldset disabled={remove} className="grid min-w-0 grid-cols-1 gap-3">
        <ValueFields id={prefix} target="alias" value={alias.value} />
        <label>
          <input type="checkbox" name={prefix + "required"} defaultChecked={alias.required} />{" "}
          {t("scim.requireAlias")}
        </label>
        <label>
          <input
            type="checkbox"
            name={prefix + "all"}
            checked={all}
            onChange={(event) => setAll(event.currentTarget.checked)}
          />{" "}
          {t("scim.all")}
        </label>
        <fieldset hidden={all} disabled={all} className="min-w-0 space-y-3">
          <p>{t("scim.aliasSelectors")}</p>
          <Selectors id={prefix} sources={alias.sources ?? []} access={access} alias />
        </fieldset>
      </fieldset>
    </fieldset>
  );
}
