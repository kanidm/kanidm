import type { Changes, Entry, Mail, TextAttribute } from "@/api/entry";
import { fromLocalInput, fromSeconds, isDate, isDuration, toLocalInput, toSeconds } from "./dates";

/** What the user has entered. */
export interface Draft {
  texts: Entry["texts"];
  mail: Mail[];
}

export function draftOf({ texts, mail }: Pick<Entry, "texts" | "mail">): Draft {
  const shown = Object.entries(texts).map(([attribute, value]) => [
    attribute,
    value && toInput(attribute, value),
  ]);
  return { texts: Object.fromEntries(shown), mail };
}

/** The value as the user enters it. */
function toInput(attribute: string, value: string): string {
  if (isDate(attribute)) {
    return toLocalInput(value);
  }
  return isDuration(attribute) ? fromSeconds(attribute, value) : value;
}

function fromInput(attribute: string, value: string): string {
  if (isDate(attribute)) {
    return fromLocalInput(value);
  }
  return isDuration(attribute) ? toSeconds(attribute, value) : value;
}

/** The attributes that differ from the entry, and that the user can change. */
export function changesOf(entry: Entry, draft: Draft, attributes: TextAttribute[]): Changes {
  const original = draftOf(entry);
  const changes: Changes = {};
  for (const attribute of attributes) {
    const before = original.texts[attribute] ?? "";
    const after = draft.texts[attribute] ?? "";
    // Only what the user changed loses the spaces around it.
    const value = attribute.startsWith("ext_") ? after : after.trim();
    if (entry.canChange(attribute) && after !== before && value !== before) {
      changes[attribute] = value ? fromInput(attribute, value) : null;
    }
  }
  const mail = distinct(draft.mail);
  if (entry.canChange("mail") && !isSame(mail, entry.mail)) {
    changes.mail = mail.length > 0 ? mail : null;
  }
  return changes;
}

/** The addresses, each only once. */
function distinct(mail: Mail[]): Mail[] {
  const primaries = new Map<string, boolean>();
  for (const { value, primary } of mail) {
    const address = value.trim();
    primaries.set(address, primary || primaries.get(address) === true);
  }
  return [...primaries].map(([value, primary]) => ({ value, primary }));
}

/** The order has no meaning. */
function isSame(a: Mail[], b: Mail[]): boolean {
  return (
    a.length === b.length &&
    a.every((mail) => b.some((o) => o.value === mail.value && o.primary === mail.primary))
  );
}
