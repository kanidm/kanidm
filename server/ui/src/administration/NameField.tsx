import { Autocomplete } from "@base-ui/react/autocomplete";
import { cn } from "cn";
import { queryOptions, useQuery } from "@tanstack/react-query";
import { ChevronsUpDownIcon } from "lucide-react";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { contains, listEntries, type List } from "@/api/administration";
import { type Entry, type Reference } from "@/api/entry";
import { FieldTexts, inputStyle } from "@/components/Field";
import { useDebounced } from "@/components/useDebounced";
import { isDynamic, titleOf } from "@/entry/describe";
import type { InputProps } from "@/entry/fields";
import { ENTRIES_KEY } from "@/entry/queries";
import { useKind } from "./kinds";

const range = { start: 0, count: 25 };

/**
 * The entries that a text could mean, or the first ones if there is none. Only entries whose
 * attributes the user can read match.
 */
const suggestionsQuery = (type: Type, text: string) =>
  queryOptions({
    queryKey: [...ENTRIES_KEY, "suggestions", type, text],
    queryFn: async ({ signal }) => {
      const byName = text ? contains(["name"], text) : undefined;
      const ofKinds = (kinds: string) => (byName ? `${byName} and ${kinds}` : kinds);
      const [listed, filter] = {
        group: ["group", byName] as const,
        person: ["person", byName] as const,
        personOrGroup: ["any", ofKinds(PERSON_OR_GROUP)] as const,
        any: ["any", ofKinds(KINDS)] as const,
      }[type];
      const lists: Promise<List>[] = [listEntries(listed, { filter, range }, signal)];
      if (text && type !== "group") {
        const byDisplayName = contains(["displayname"], text);
        lists.push(listEntries("person", { filter: byDisplayName, range }, signal));
      }
      const found = new Map<string, Entry>();
      for (const list of await Promise.allSettled(lists)) {
        // These only help. The user can enter any name without them.
        for (const entry of list.status === "fulfilled" ? list.value.entries : []) {
          found.set(entry.uuid, entry);
        }
      }
      return [...found.values()];
    },
    retry: false,
  });

/** What to suggest. */
type Type = "group" | "person" | "personOrGroup" | "any";

const PERSON_OR_GROUP = '(class eq "person" or class eq "group")';
const KINDS = '(class eq "person" or class eq "group" or class eq "service_account")';

/**
 * Looks up an entry that the user can see, by its name or from a list. The user can also enter the
 * name of one that they can't see.
 */
export function NameField({
  type,
  exclude = [],
  hasDynamic = false,
  label,
  hint,
  error,
  onValueChange,
  placeholder,
  ...props
}: InputProps & {
  type: Type;
  /** Shown in the field in place of the label above it. */
  placeholder?: string;
  /** Entries that it makes no sense to choose. */
  exclude?: Pick<Reference, "uuid">[];
  /** Whether to suggest groups whose members only the server can change. */
  hasDynamic?: boolean;
}) {
  const { t } = useTranslation();
  const kindOf = useKind();
  const hasKinds = type === "any" || type === "personOrGroup";
  const [isOpen, setIsOpen] = useState(false);
  // After a choice, the list has everything again.
  const [chosen, setChosen] = useState<string | null>(null);
  const typed = props.value.trim();
  const isChosen = typed !== "" && typed === chosen;
  const excluded = new Set(exclude.map(({ uuid }) => uuid));
  const canChoose = (entry: Entry) =>
    !excluded.has(entry.uuid) && (hasDynamic || !isDynamic(entry));
  const text = useDebounced(isChosen ? "" : typed);
  const first = useQuery(suggestionsQuery(type, ""));
  const { data = [] } = useQuery(suggestionsQuery(type, text));
  // The answer can be for what was there before.
  const matches = ({ texts: { name, displayname } }: Entry) =>
    name !== typed &&
    [name, displayname].some((value) => value?.toLowerCase().includes(typed.toLowerCase()));
  const suggestions = data.filter((entry) => canChoose(entry) && (isChosen || matches(entry)));
  return (
    <Autocomplete.Root
      items={suggestions}
      mode="none"
      itemToStringValue={(entry: Entry) => entry.texts.name ?? entry.uuid}
      onValueChange={(value, { reason }) => {
        setChosen(reason === "item-press" ? value : null);
        onValueChange(value);
      }}
      open={isOpen && suggestions.length > 0}
      onOpenChange={setIsOpen}
      openOnInputClick
      {...props}
    >
      <FieldTexts
        label={label}
        {...(hint && { hint })}
        error={error}
        describedBy={undefined}
        isLabelHidden={Boolean(placeholder)}
      >
        {(control) => (
          <Autocomplete.InputGroup className="relative">
            <Autocomplete.Input
              {...control}
              // The label is hidden from screen readers while there are suggestions.
              aria-label={label}
              autoComplete="off"
              autoCapitalize="none"
              spellCheck={false}
              placeholder={placeholder}
              className={cn(inputStyle, "pr-11")}
            />
            {first.data?.some(canChoose) && (
              <Autocomplete.Trigger
                aria-label={t("entries.browse")}
                disabled={props.readOnly}
                className="absolute inset-y-0 right-0 grid w-10.5 cursor-pointer place-items-center rounded-md text-muted-foreground hover:text-foreground"
              >
                <ChevronsUpDownIcon className="size-4" strokeWidth={1.8} aria-hidden />
              </Autocomplete.Trigger>
            )}
          </Autocomplete.InputGroup>
        )}
      </FieldTexts>
      <Autocomplete.Portal>
        <Autocomplete.Positioner sideOffset={4} className="z-50">
          <Autocomplete.Popup className="w-(--anchor-width) rounded-xl border bg-popover p-1 text-popover-foreground shadow-floating">
            <Autocomplete.List
              aria-label={t("entries.suggestions")}
              className="max-h-[min(15rem,var(--available-height))] overflow-y-auto"
            >
              {(entry: Entry) => (
                <Autocomplete.Item
                  key={entry.uuid}
                  value={entry}
                  className="flex min-h-10 cursor-pointer flex-wrap items-center gap-x-2.5 rounded-md px-2.5 font-medium wrap-anywhere data-highlighted:bg-muted max-md:min-h-11"
                >
                  {titleOf(entry)}
                  <span className="font-normal text-muted-foreground">
                    {entry.texts.displayname ? entry.texts.name : hasKinds && kindOf(entry)}
                  </span>
                </Autocomplete.Item>
              )}
            </Autocomplete.List>
          </Autocomplete.Popup>
        </Autocomplete.Positioner>
      </Autocomplete.Portal>
    </Autocomplete.Root>
  );
}
