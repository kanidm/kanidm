/** The most characters in a greeting, counted as the server does. */
export const GREETING_LENGTH = 64;
const GREETING_BYTES = 256;

// Every version of Unicode adds letters, and the browser can have another one than the server. So this
// only refuses characters that the browser knows to be something else, as these never become letters.
// It lets through those that only the server can judge.
//
// Some letters and marks are invisible, and would make a greeting look empty or broken.
const ALLOWED = /^(?:(?!\p{Default_Ignorable_Code_Point})[\p{L}\p{M}\p{Nd}\p{Cn} .,!?'’&():-])*$/u;
const LETTER_OR_DIGIT = /[\p{L}\p{Nd}\p{Cn}]/u;

export type GreetingProblem = "missing" | "tooLong" | "characters";

/** Why the server would not accept this greeting. Null if it probably would. */
export function greetingProblem(text: string): GreetingProblem | null {
  if (!ALLOWED.test(text) || text !== text.trim()) {
    return "characters";
  }
  if (!LETTER_OR_DIGIT.test(text)) {
    return text ? "characters" : "missing";
  }
  const isShort =
    Array.from(text).length <= GREETING_LENGTH &&
    new TextEncoder().encode(text).length <= GREETING_BYTES;
  return isShort ? null : "tooLong";
}
