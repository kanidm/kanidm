import { useMutation } from "@tanstack/react-query";
import { useLayoutEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { preview, canonicalRule, type Proposal, type Rule, type Status } from "@/api/scimOutbound";
import { Card } from "@/components/Card";
import { Button } from "@/components/ui/button";
import { useSession } from "@/session/SessionGate";
import type { Save } from "../ProvisioningPage";
import { Failure, field } from "./shared";
import { Mappings, Selectors, readMappings, readSources } from "./Mappings";

interface Props {
  status: Status;
  active: boolean;
  save: (command: Save) => void;
}

function selectorSources(rule: Rule) {
  return [
    ...rule.sources,
    ...Object.values(rule.aliases ?? {}).flatMap((alias) => alias.sources ?? []),
  ];
}

function proposal(status: Status, data: FormData, rules: Record<string, Rule>): Proposal {
  const changes: Record<string, Rule> = {};
  for (const [id, rule] of Object.entries(rules)) {
    if (rule.retired) {
      if (data.has(id + "clearSources"))
        changes[id] = {
          ...rule,
          sources: [],
          aliases: Object.fromEntries(
            Object.entries(rule.aliases ?? {}).map(([aliasId, alias]) => [
              aliasId,
              {
                ...alias,
                sources: alias.sources === null ? null : [],
              },
            ]),
          ),
        };
      continue;
    }
    const next = readMappings(data, id, rule);
    next.sources = readSources(data, id, rule.sources);
    next.retired = data.has(id + "retire");
    const previous = status.rules?.[id];
    if (!previous || canonicalRule(next) !== canonicalRule(previous)) changes[id] = next;
  }
  const threshold = data.has("threshold") ? Number(data.get("threshold")) : status.loss_threshold;
  return {
    revision: status.revision,
    rules: changes,
    loss_threshold: threshold === status.loss_threshold ? null : threshold,
  };
}

export function Rules({ status, active, save }: Props) {
  const { t } = useTranslation();
  const { uuid } = useSession();
  const { access, rules } = status;
  const [newId, setNewId] = useState<string>();
  const [unchanged, setUnchanged] = useState(false);
  const result = useRef<HTMLDivElement>(null);
  const returning = useRef(false);
  const reviewButton = useRef<HTMLButtonElement>(null);
  const impact = useMutation({
    mutationFn: (change: Proposal) => preview(status, uuid, change),
    gcTime: 0,
  });
  useLayoutEffect(() => {
    if (impact.isSuccess || impact.isError) result.current?.focus();
    if (impact.isIdle && returning.current) {
      returning.current = false;
      reviewButton.current?.focus();
    }
  }, [impact.isSuccess, impact.isError, impact.isIdle]);
  const editable = active && (access.assign || access.rules || access.configure);
  const draft = { ...rules };
  if (newId)
    draft[newId] = {
      sources: [],
      primary: { LowercaseName: { suffix: "" } },
      display_name: false,
      retired: false,
    };
  const review = editable && impact.data?.review;
  return (
    <Card>
      <h2 className="mb-3 text-lg font-semibold">{t("scim.rules")}</h2>
      {rules === null ? (
        <p>{t("scim.hidden")}</p>
      ) : (
        <>
          {editable && <p className="mb-4">{t("scim.delegation")}</p>}
          <form
            onSubmit={(event) => {
              event.preventDefault();
              if (!editable || review || impact.isPending) return;
              const change = proposal(status, new FormData(event.currentTarget), draft);
              if (change.loss_threshold === null && !Object.keys(change.rules).length) {
                impact.reset();
                setUnchanged(true);
              } else {
                setUnchanged(false);
                impact.mutate(change);
              }
            }}
          >
            <fieldset
              className="grid min-w-0 grid-cols-1 gap-4"
              disabled={impact.isPending || !!review}
            >
              {!Object.keys(draft).length && <p>{t("scim.empty")}</p>}
              {Object.entries(draft).map(([id, rule]) => (
                <RuleEditor
                  key={id}
                  id={id}
                  rule={rule}
                  access={editable ? access : null}
                  isNew={id === newId}
                  managedAliases={status.policy?.email_mode === "managed_aliases"}
                />
              ))}
              {editable && (
                <>
                  {access.rules && access.routing && access.display && (
                    <Button
                      variant="ghost"
                      className="justify-self-start"
                      type="button"
                      onClick={() => setNewId(newId ? undefined : crypto.randomUUID())}
                    >
                      {newId ? t("scim.discard") : t("scim.add")}
                    </Button>
                  )}
                  {access.configure && (
                    <label>
                      {t("scim.threshold")}
                      <input
                        className={field}
                        type="number"
                        name="threshold"
                        min="0"
                        max="4294967295"
                        required
                        defaultValue={status.loss_threshold}
                      />
                    </label>
                  )}
                  <Button ref={reviewButton} className="justify-self-start" type="submit">
                    {t("scim.preview")}
                  </Button>
                </>
              )}
            </fieldset>
          </form>
          {active &&
            access.rules &&
            access.routing &&
            access.display &&
            Object.entries(rules).map(([id, rule]) => {
              const sources = selectorSources(rule);
              if (
                rule.retired ||
                !sources.every((source) => ("Person" in source ? access.assign : access.group))
              )
                return null;
              return (
                <form
                  className="mt-4 grid min-w-0 justify-items-start gap-3 border-t pt-4"
                  key={id}
                  onSubmit={(event) => {
                    event.preventDefault();
                    save({ reapprove: { revision: status.revision, rule: id } });
                  }}
                >
                  <fieldset
                    disabled={impact.isPending || !!review}
                    className="grid min-w-0 max-w-full gap-3"
                  >
                    <label className="[overflow-wrap:anywhere]">
                      <input type="checkbox" required /> {t("scim.reapproveWarning", { id })}
                    </label>
                    <Button
                      className="max-w-full whitespace-normal [overflow-wrap:anywhere]"
                      type="submit"
                    >
                      {t("scim.reapprove", { id })}
                    </Button>
                  </fieldset>
                </form>
              );
            })}
          {unchanged && <output>{t("scim.unchanged")}</output>}
          {impact.isPending && <output>{t("app.loading")}</output>}
          <div ref={result} tabIndex={-1} className="mt-4 empty:hidden">
            {impact.error && <Failure error={impact.error} />}
            {review && (
              <form
                className="grid gap-3 border-t pt-4"
                onSubmit={(event) => {
                  event.preventDefault();
                  // Return this exact review even below the threshold. The server recomputes it atomically.
                  save({ apply: { proposal: review.proposal, confirmation: review } });
                }}
              >
                <h3 className="text-lg font-semibold">
                  {t("scim.impact", { destination: review.destination })}
                </h3>
                <p>
                  {t("scim.losses", {
                    total: review.losses.length,
                    threshold: review.previous_threshold,
                  })}
                </p>
                {Object.values(review.proposal.rules).some(
                  (rule) => Object.keys(rule.aliases ?? {}).length,
                ) ||
                Object.keys(review.proposal.rules).some(
                  (id) => Object.keys(rules[id]?.aliases ?? {}).length,
                ) ? (
                  <p>{t("scim.aliasImpact")}</p>
                ) : null}
                <ul>
                  {review.losses.map((loss) => (
                    <li className="my-2" key={loss.assignment}>
                      {t("scim.loss", loss)}
                    </li>
                  ))}
                </ul>
                {impact.data?.confirmation_required && (
                  <label>
                    <input type="checkbox" required /> {t("scim.confirm")}
                  </label>
                )}
                <div className="flex flex-wrap gap-2">
                  <Button
                    variant="ghost"
                    type="button"
                    onClick={() => {
                      returning.current = true;
                      impact.reset();
                    }}
                  >
                    {t("scim.back")}
                  </Button>
                  <Button type="submit">{t("scim.apply")}</Button>
                </div>
              </form>
            )}
          </div>
        </>
      )}
    </Card>
  );
}

function RuleEditor({
  id,
  rule,
  access,
  isNew,
  managedAliases,
}: {
  id: string;
  rule: Rule;
  access: Status["access"] | null;
  isNew: boolean;
  managedAliases: boolean;
}) {
  const { t } = useTranslation();
  return (
    <fieldset className="grid min-w-0 grid-cols-1 gap-3 rounded-lg border p-3">
      <legend className="max-w-full font-semibold">{t("scim.rule", { id })}</legend>
      {rule.retired && <p>{t("scim.retired")}</p>}
      <Selectors id={id} sources={rule.sources} access={rule.retired ? null : access} />
      <Mappings
        id={id}
        rule={rule}
        access={rule.retired ? null : access}
        managedAliases={managedAliases}
      />
      {rule.retired &&
        access?.rules &&
        selectorSources(rule).length > 0 &&
        selectorSources(rule).every((source) =>
          "Person" in source ? access.assign : access.group,
        ) &&
        (!Object.values(rule.aliases ?? {}).some((alias) => alias.sources?.length) ||
          (managedAliases && access.routing)) && (
          <label className="[overflow-wrap:anywhere]">
            <input type="checkbox" name={id + "clearSources"} />{" "}
            {t("scim.clearRetiredSources", { id })}
          </label>
        )}
      {access?.rules && !isNew && !rule.retired && (
        <label>
          <input type="checkbox" name={id + "retire"} /> {t("scim.retire", { id })}
        </label>
      )}
    </fieldset>
  );
}
