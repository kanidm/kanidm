import { useId, useState } from "react";
import { flushSync } from "react-dom";
import { useTranslation } from "react-i18next";
import { operate, type HeldAccount } from "@/api/scimOutbound";
import {
  MoreRows,
  Row,
  RowsCard,
  keepFocus,
  nestedStyle,
  rowStyle,
  useMore,
} from "@/administration/RowsCard";
import { Button } from "@/components/ui/button";
import { titleOf as entryTitle } from "@/entry/describe";
import { EntryLink } from "./EntryLink";
import { canOperate, groupHeld, heldAccounts, heldCount, titleOf } from "./describe";
import { useChangingEntries } from "./queries";
import { useHeldTexts } from "./texts";
import { useOperation, type DestinationState } from "./useActions";

/** With more accounts than this, those with the same problem are together. */
const UNGROUPED = 5;
/** How many people of a group are named before it is opened. */
const NAMED = 3;
/** How many rows of a group are shown at first, and added at a time. */
const GROUP_STEP = 10;

interface Checked {
  person: string;
  rule: string;
  revision: string;
  name: string;
}

interface ListProps {
  state: DestinationState;
  retry: ReturnType<typeof useOperation<Checked>>;
  accounts: HeldAccount[];
}

/** The accounts that wait until somebody does something. */
export function HeldCard({ state, reported }: { state: DestinationState; reported: number }) {
  const { t, i18n } = useTranslation();
  const { details, status, app } = state;
  const textsOf = useHeldTexts(app);
  const accounts = heldAccounts(details);
  const count = heldCount(details, reported);
  const hidden = typeof details?.held === "object" ? details.held.listed.hidden : 0;
  // Those of nobody here are a group without a problem.
  const groups =
    accounts.length > UNGROUPED
      ? groupHeld(accounts, ({ person, reason }) => (person ? (textsOf(reason)[0] ?? "") : ""))
      : [];
  const names = useChangingEntries(
    groups.flatMap(({ accounts: members }) => peopleOf(members.slice(0, NAMED))),
  );
  const retry = useOperation(
    state,
    status.access.retry,
    ({ person, rule, revision }: Checked) => operate(status, "retry", { person, rule, revision }),
    ({ name }) => t("provisioning.checked", { name }),
  );
  /** Said in place of the rows. */
  const missing = () => {
    if (count === 0) {
      return t("provisioning.attentionNone");
    }
    if (details === null) {
      return status.rules === null
        ? t("provisioning.attentionRulesHidden", { count, app })
        : t("provisioning.attentionHidden", { count });
    }
    if (details?.held === "not_reported") {
      return t("provisioning.attentionNotReported", { count });
    }
    if (details?.held === "too_many") {
      return t("provisioning.attentionTooMany", { count });
    }
    return accounts.length === 0 && hidden > 0
      ? t("provisioning.attentionUnseen", { count: hidden })
      : false;
  };
  return (
    <RowsCard
      title={t("provisioning.attention")}
      description={t("provisioning.attentionText")}
      badge={count > 0 ? { children: count.toLocaleString(i18n.language) } : undefined}
      button={null}
      none={missing()}
      more={
        accounts.length > 0 &&
        hidden > 0 && (
          <p className="border-t px-5 py-4 text-muted-foreground max-md:px-4">
            {t("provisioning.attentionMoreUnseen", { count: hidden })}
          </p>
        )
      }
    >
      {groups.length === 0 ? (
        <HeldRows state={state} retry={retry} accounts={accounts} />
      ) : (
        groups.map(({ problem, accounts: members }) =>
          problem ? (
            <HeldGroup
              key={problem}
              state={state}
              retry={retry}
              problem={problem}
              accounts={members}
              names={peopleOf(members.slice(0, NAMED)).map((person) => {
                const entry = names.get(person);
                return entry ? entryTitle(entry) : person;
              })}
            />
          ) : (
            <UnknownPeople key="unknown" app={app} count={members.length} />
          ),
        )
      )}
    </RowsCard>
  );
}

const peopleOf = (accounts: HeldAccount[]) => accounts.flatMap(({ person }) => person ?? []);

/**
 * The ref of what is below the people of a group. It is removed once everybody is shown, which can
 * happen while it has the focus because the group got smaller.
 */
const keepFocusInGroup = (more: HTMLDivElement) => () => {
  if (more.contains(document.activeElement)) {
    more.closest("li")?.querySelector("button")?.focus();
  }
};

/** The people whose accounts have the same problem. */
function HeldGroup({
  state,
  retry,
  problem,
  accounts,
  names,
}: ListProps & {
  problem: string;
  names: string[];
}) {
  const { t } = useTranslation();
  const id = useId();
  const [isOpen, setIsOpen] = useState(false);
  const { list, limit, reset, showMore } = useMore(GROUP_STEP);
  const more = accounts.length - names.length;
  const listed = names.join(", ");
  const toggle = () => {
    flushSync(() => {
      reset();
      setIsOpen(!isOpen);
    });
    const first = list.current?.firstElementChild;
    if (first instanceof HTMLElement) {
      first.focus();
    }
  };
  return (
    <li ref={keepFocus}>
      <div className={rowStyle}>
        <div className="min-w-0 flex-[1_1_15rem] wrap-anywhere">
          <h3 className="font-medium">{problem}</h3>
          <p className="text-muted-foreground">
            {more > 0 ? t("provisioning.andMore", { names: listed, count: more }) : listed}
          </p>
        </div>
        <Button
          variant="ghost"
          className="ml-auto"
          aria-expanded={isOpen}
          aria-controls={isOpen ? id : undefined}
          aria-label={
            isOpen
              ? t("provisioning.hidePeopleFor", { reason: problem })
              : t("provisioning.showPeopleFor", { reason: problem })
          }
          onClick={toggle}
        >
          {isOpen ? t("provisioning.hidePeople") : t("provisioning.showPeople")}
        </Button>
      </div>
      {isOpen && (
        <div id={id}>
          <ul ref={list} aria-label={problem}>
            <HeldRows state={state} retry={retry} accounts={accounts.slice(0, limit)} isGrouped />
          </ul>
          <MoreRows
            ref={keepFocusInGroup}
            total={accounts.length}
            limit={limit}
            showMore={showMore}
            isNested
          />
        </div>
      )}
    </li>
  );
}

function HeldRows({
  state,
  retry,
  accounts,
  isGrouped = false,
}: ListProps & {
  /** Whether the title of a group already says their first problem. */
  isGrouped?: boolean;
}) {
  const { t } = useTranslation();
  const { status, app } = state;
  const textsOf = useHeldTexts(app);
  const entries = useChangingEntries(peopleOf(accounts));
  const canRetry = canOperate(status) && (!state.isKnown || status.access.retry);
  return accounts.map(({ assignment, person, rule, reason }, index) => {
    if (!person) {
      return <UnknownPeople key={assignment ?? index} app={app} count={1} />;
    }
    const entry = entries.get(person);
    const name = entry ? entryTitle(entry) : person;
    const problems = textsOf(reason);
    // A person can have an account from each rule.
    const ruleTitle = rule && titleOf({ ...status.rules?.[rule], uuid: rule });
    return (
      <Row
        key={assignment}
        className={isGrouped ? nestedStyle : ""}
        title={<EntryLink uuid={person} entry={entry} />}
        text={[
          ruleTitle && t("provisioning.byRule", { rule: ruleTitle }),
          ...(isGrouped && problems.length === 1 ? [] : problems),
        ]
          .filter(Boolean)
          .join(" ")}
      >
        {canRetry && rule && (
          <Button
            variant="ghost"
            aria-label={t("provisioning.updateNowFor", { name, rule: ruleTitle ?? "" })}
            disabled={retry.isPending}
            focusableWhenDisabled
            // Not for what somebody changes while the user unlocks editing.
            onClick={() => retry.start({ person, rule, revision: status.revision, name })}
          >
            {t("provisioning.updateNow")}
          </Button>
        )}
      </Row>
    );
  });
}

/** Accounts that nobody in the directory has. */
function UnknownPeople({ app, count }: { app: string; count: number }) {
  const { t } = useTranslation();
  return (
    <Row
      title={t("provisioning.unknownPeople", { count })}
      text={t("provisioning.unknownPeopleText", { count, app })}
    />
  );
}
