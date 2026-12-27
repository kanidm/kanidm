import { Link } from "@tanstack/react-router";
import { useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import type { Entry, Reference } from "@/api/entry";
import { Badge } from "@/components/Badge";
import { Card } from "@/components/Card";
import { SearchField } from "@/components/SearchField";
import { Button } from "@/components/ui/button";
import { titleOf } from "@/entry/describe";
import { CardHeader, MoreRows, STEP, keepFocus, useMore } from "./RowsCard";
import { pageOf, useKind } from "./kinds";

export interface LinkedEntry {
  reference: Reference;
  /** Null if the user can't see the entry itself. */
  entry: Entry | null;
  canRemove: boolean;
}

/** What to call an entry that the user perhaps can't see. */
export const linkTitle = ({ entry, reference }: Omit<LinkedEntry, "canRemove">): string =>
  entry ? titleOf(entry) : reference.value;

interface Props {
  title: string;
  description: string;
  /** The button to add one, if the user can. */
  addButton: ReactNode;
  links: LinkedEntry[];
  /** Shown below the name of an entry, for one that the user can see. */
  subtitle: (entry: Entry) => string | undefined;
  /** Whether to say which entries are not people. */
  hasKinds?: boolean;
  searchLabel: string;
  noMatches: (text: string) => string;
  /** Shown if there are none. */
  none: string;
  onRemove: (link: LinkedEntry) => void;
}

/** The members of a group, or the groups of an entry. */
export function LinksCard({
  title,
  description,
  addButton,
  links,
  subtitle,
  hasKinds = false,
  searchLabel,
  noMatches,
  none,
  onRemove,
}: Props) {
  const { t } = useTranslation();
  const kindOf = useKind();
  const { list, limit, reset, showMore } = useMore();
  // Null until the user searches. From then on the field stays.
  const [text, setText] = useState<string | null>(null);
  const searched = (text ?? "").trim().toLowerCase();
  const matches = links
    .filter((link) =>
      [link.reference.value, linkTitle(link), link.entry && subtitle(link.entry)].some((value) =>
        value?.toLowerCase().includes(searched),
      ),
    )
    .toSorted((a, b) => linkTitle(a).localeCompare(linkTitle(b)));
  return (
    <Card className="p-0">
      <CardHeader title={title} description={description}>
        {addButton}
      </CardHeader>
      {(links.length > STEP || text !== null) && (
        <div className="flex px-5 pb-4">
          <SearchField
            label={searchLabel}
            value={text ?? ""}
            onChange={(event) => {
              setText(event.target.value);
              reset();
            }}
          />
        </div>
      )}
      <ul ref={list}>
        {matches.slice(0, limit).map((link) => {
          const { entry, reference } = link;
          const page = entry && pageOf(entry);
          const kind = hasKinds && entry && kindOf(entry);
          const name = linkTitle(link);
          return (
            <li
              key={reference.uuid}
              ref={keepFocus}
              tabIndex={-1}
              className="flex min-h-16 items-center gap-3 border-t px-5 py-3 max-md:px-4"
            >
              <div className="min-w-0 flex-1 wrap-anywhere">
                {page ? (
                  <Link
                    to={page}
                    params={{ id: reference.uuid }}
                    className="font-medium text-link hover:underline"
                  >
                    {name}
                  </Link>
                ) : (
                  <p className="font-medium">{name}</p>
                )}
                <p className="text-muted-foreground empty:hidden">{entry && subtitle(entry)}</p>
              </div>
              {kind && <Badge>{kind}</Badge>}
              {link.canRemove && (
                <Button
                  variant="remove"
                  aria-label={t("entries.removeNamed", { name })}
                  onClick={() => onRemove(link)}
                >
                  {t("actions.remove")}
                </Button>
              )}
            </li>
          );
        })}
      </ul>
      {matches.length === 0 && (
        <p className="border-t px-5 py-4 text-muted-foreground max-md:px-4">
          {links.length === 0 ? none : noMatches((text ?? "").trim())}
        </p>
      )}
      <MoreRows total={matches.length} limit={limit} showMore={showMore} />
    </Card>
  );
}
