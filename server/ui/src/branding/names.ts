/** These change the direction of everything after them, and can reorder the text around a name. */
const DIRECTIONS = /[\u202A-\u202E\u2066-\u2069]/g;

/** Begins text whose direction depends only on itself. */
export const ISOLATE = "\u2068";
export const END_ISOLATE = "\u2069";

/** A name that somebody else chose, without what could reorder the text around it. */
export const cleanName = (name: string): string => name.replace(DIRECTIONS, "");

/**
 * Mark a name as separate from the text that it becomes part of. The title of the document and
 * `IsolatedText` understand this.
 */
export const isolate = (name: string): string => `${ISOLATE}${cleanName(name)}${END_ISOLATE}`;

/** The parts of a text, each either a name or what is between the names. */
export function partsOf(text: string): { text: string; isName: boolean }[] {
  return text
    .split(/(\u2068[^\u2068\u2069]*\u2069)/)
    .filter(Boolean)
    .map((part) =>
      part.startsWith(ISOLATE) && part.endsWith(END_ISOLATE)
        ? { text: part.slice(1, -1), isName: true }
        : { text: part, isName: false },
    );
}
