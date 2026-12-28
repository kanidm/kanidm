import type { ComponentProps, ReactNode, Ref } from "react";
import type { Entry } from "@/api/entry";
import type { Assignment, Rule } from "@/api/scimOutbound";
import { MoreRows, useMore } from "@/administration/RowsCard";
import { Badge } from "@/components/Badge";
import { titleOf } from "@/entry/describe";
import { fill, patternOf } from "./describe";
import { useChangingEntries } from "./queries";

/** How many people are shown at first, and added at a time. */
const PEOPLE_STEP = 10;

export interface ListedRow {
  key: string;
  title: string;
  text?: ReactNode;
  badge?: ComponentProps<typeof Badge> | undefined;
}

/** Everybody or everything that a change is about, inside of a dialog. */
export function ListedRows({
  title,
  rows,
  list,
  more,
}: {
  title: string;
  rows: ListedRow[];
  list?: Ref<HTMLUListElement>;
  /** Shown below the rows, which scroll on their own. */
  more?: ReactNode;
}) {
  if (rows.length === 0) {
    return null;
  }
  return (
    <div className="flex flex-col gap-1.5">
      <h3 className="font-semibold">{title}</h3>
      <div className="rounded-xl border">
        <section
          // Without this, somebody with only a keyboard couldn't scroll.
          // oxlint-disable-next-line jsx-a11y/no-noninteractive-tabindex
          tabIndex={0}
          aria-label={title}
          className="max-h-66 overflow-y-auto rounded-xl"
        >
          <ul ref={list}>
            {rows.map(({ key, title: name, text, badge }) => (
              <li
                key={key}
                tabIndex={-1}
                className="flex flex-wrap items-center gap-2.5 border-t px-3.5 py-2.5 first:border-t-0"
              >
                <div className="min-w-0 flex-[1_1_12.5rem] wrap-anywhere">
                  <p className="font-medium">{name}</p>
                  <p className="text-sm text-muted-foreground empty:hidden">{text}</p>
                </div>
                {badge && <Badge {...badge} />}
              </li>
            ))}
          </ul>
        </section>
        {more}
      </div>
    </div>
  );
}

/** What the application calls somebody, or their username here if that is not certain. */
export function accountName(rule: Rule | undefined, { texts }: Entry): string | undefined {
  return (rule && fill(patternOf(rule.primary), texts)) ?? texts.name;
}

/**
 * People with the account that each of them gets, or with their username here. Only those that are
 * shown are loaded, so a longer list keeps its order.
 */
export function PeopleList({
  title,
  accounts,
  rules,
}: {
  title: string;
  accounts: (Assignment & Pick<ListedRow, "badge"> & { note?: string | undefined })[];
  /**
   * Left out for accounts that exist. They keep the username that they got, which the rule can have
   * changed since.
   */
  rules?: Record<string, Rule>;
}) {
  const { list, limit, showMore } = useMore(PEOPLE_STEP);
  const total = accounts.length;
  const shown = accounts.slice(0, limit);
  const people = useChangingEntries(shown.map(({ person }) => person));
  const rows = shown.map(({ assignment, person, rule, note, badge }) => {
    const entry = people.get(person);
    return {
      key: assignment,
      title: entry ? titleOf(entry) : person,
      text: [entry && accountName(rules?.[rule], entry), note].filter(Boolean).join(". "),
      badge,
    };
  });
  if (total <= PEOPLE_STEP) {
    rows.sort((a, b) => Number(!a.badge) - Number(!b.badge) || a.title.localeCompare(b.title));
  }
  return (
    <ListedRows
      title={title}
      rows={rows}
      list={list}
      more={<MoreRows total={total} limit={limit} showMore={showMore} />}
    />
  );
}
