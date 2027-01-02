import { createContext, use, useSyncExternalStore } from "react";

interface Screen {
  /** Whether there is space for a picture beside a form. */
  isWide: boolean;
  /** Whether a form needs all of the height. */
  isShort: boolean;
}

/** What to assume in place of the real screen, for a preview. */
export const ScreenContext = createContext<Screen | null>(null);

// Up to 830px, and up to 480px, if the text has its usual size. Both follow the zoom.
const WIDE = "(min-width: 51.9375rem)";
const SHORT = "(max-height: 30rem)";

function useMedia(query: string): boolean {
  return useSyncExternalStore(
    (onChange) => {
      const media = window.matchMedia(query);
      media.addEventListener("change", onChange);
      return () => media.removeEventListener("change", onChange);
    },
    () => window.matchMedia(query).matches,
  );
}

export function useScreen(): Screen {
  const assumed = use(ScreenContext);
  const isWide = useMedia(WIDE);
  const isShort = useMedia(SHORT);
  return assumed ?? { isWide, isShort };
}
