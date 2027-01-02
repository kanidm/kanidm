import { createContext } from "react";

/**
 * Whether the page now has a picture beside or above its form. Null if it never has one, whatever the
 * size of the screen and the step of the form.
 */
export const SplitContext = createContext<boolean | null>(null);
