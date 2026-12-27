import { Link } from "@tanstack/react-router";
import { useTranslation } from "react-i18next";
import { AddButton, Row, RowsCard, code } from "@/administration/RowsCard";
import type { Rule } from "@/api/scimOutbound";
import { titleOf as entryTitle } from "@/entry/describe";
import { patternOf, sortedRules, titleOf, uuidOf } from "./describe";
import { useEntries } from "./queries";
import type { DestinationActions } from "./rights";
import type { DestinationState } from "./useActions";

/** How many people and groups of a rule are listed. */
const LISTED = 5;

/** The rules, each of which has a page. */
export function RulesTab({
  state: { status },
  actions: { isOffered, open },
}: {
  state: DestinationState;
  actions: DestinationActions;
}) {
  const { t } = useTranslation();
  const { destination, policy, rules, active_accounts: active } = status;
  const all = sortedRules(rules ?? {});
  const entries = useEntries(
    all.flatMap(([, { sources }]) => sources.slice(0, LISTED).map((source) => uuidOf(source))),
  );
  const namesOf = (sources: string[]) => {
    const names = sources
      .slice(0, LISTED)
      .map((uuid) => {
        const entry = entries.get(uuid);
        return entry ? entryTitle(entry) : uuid;
      })
      .join(", ");
    const more = sources.length - LISTED;
    return more > 0 ? t("provisioning.andMore", { names, count: more }) : names;
  };
  const retiredText = (count: number | undefined) => {
    if (count === undefined) {
      return t("provisioning.retiredText");
    }
    return count > 0
      ? t("provisioning.retiredActive", { count })
      : t("provisioning.retiredSuspended");
  };
  const badgeOf = (uuid: string, { retired }: Rule) => {
    const count = active?.[uuid];
    return retired
      ? { children: t("provisioning.retired") }
      : count === undefined
        ? undefined
        : { children: t("provisioning.accounts", { count }) };
  };
  return (
    <RowsCard
      title={t("provisioning.whoGets")}
      description={
        policy?.one_per_person_per_domain
          ? t("provisioning.twoRulesLimited")
          : t("provisioning.twoRules")
      }
      button={
        rules &&
        isOffered("addRule") && (
          <AddButton onClick={() => open("addRule")}>{t("provisioning.newRule")}</AddButton>
        )
      }
      none={
        !rules ? t("provisioning.rulesHidden") : all.length === 0 && t("provisioning.rulesNone")
      }
    >
      {all.map(([uuid, rule]) => (
        <Row
          key={uuid}
          title={
            <Link
              to="/provisioning/$id/rules/$rule"
              params={{ id: destination, rule: uuid }}
              className="text-link hover:underline"
            >
              {titleOf({ ...rule, uuid })}
            </Link>
          }
          text={
            rule.retired ? (
              retiredText(active?.[uuid])
            ) : (
              <>
                <p>{namesOf(rule.sources.map(uuidOf)) || t("provisioning.nobodyYet")}</p>
                <p className={code}>{patternOf(rule.primary)}</p>
              </>
            )
          }
          badge={badgeOf(uuid, rule)}
        />
      ))}
    </RowsCard>
  );
}
