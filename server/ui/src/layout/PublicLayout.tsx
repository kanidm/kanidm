import { cn } from "cn";
import type { ReactNode } from "react";
import { BoxArt, SignInArt } from "@/branding/Art";
import { useSite } from "@/branding/site";
import { Rosette } from "./Rosette";
import { LargeLogo } from "./SiteLogo";
import { SplitContext } from "./splitLayout";
import { useScreen } from "./useScreen";

interface Props {
  /**
   * Whether the page can have a picture beside the card now, if the theme has that layout. Left out
   * for a page that never can.
   */
  canSplit?: boolean;
  /** A picture that the theme can have for this page, above the card. */
  art?: "help" | "signed_out" | null;
  /** Whether this is a part of another page. */
  isPreview?: boolean;
  children: ReactNode;
}

/** For pages without a session. */
export function PublicLayout({ canSplit, art = null, isPreview = false, children }: Props) {
  const { palette, layout } = useSite().look;
  const { isWide, isShort } = useScreen();
  // On a short and narrow screen, the picture would push the form out of it.
  const isSplit = canSplit === true && layout === "split" && (isWide || !isShort);
  const Main = isPreview ? "div" : "main";
  return (
    <Main
      className={cn(
        "relative grid bg-hero",
        isPreview ? "h-full" : "min-h-dvh",
        palette && "branded",
        !isSplit && "place-items-center overflow-hidden px-4 py-8",
        isSplit && (isWide ? "grid-cols-[54fr_46fr]" : "grid-rows-[auto_1fr]"),
      )}
    >
      {!palette && !isSplit && (
        <Rosette className="top-1/2 left-1/2 w-[min(68.75rem,190vw)] -translate-1/2" />
      )}
      {isSplit && <SignInArt isWide={isWide} />}
      {/* The form has to stay the same element in both layouts, so that it keeps what the user has
          entered and the focus. */}
      <div
        className={cn(
          "relative flex w-full flex-col items-center gap-3",
          isSplit
            ? cn("min-w-0 justify-center", isWide ? "px-6 py-8" : "px-4 py-6")
            : "max-w-message",
        )}
      >
        {!isSplit && <LargeLogo />}
        {art && !isShort && <BoxArt name={art} />}
        <div className="flex w-full max-w-message flex-col items-center gap-3">
          <SplitContext value={canSplit === undefined || layout !== "split" ? null : isSplit}>
            {children}
          </SplitContext>
        </div>
      </div>
    </Main>
  );
}
