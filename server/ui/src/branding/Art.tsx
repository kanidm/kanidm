import { cn } from "cn";
import { useState } from "react";
import { Rosette } from "@/layout/Rosette";
import { LargeLogo } from "@/layout/SiteLogo";
import { SURFACES } from "./surfaces";
import { useImageStatus, useSite } from "./site";

/**
 * The part of the sign-in page beside the form, or above it on a narrow screen. Without its picture,
 * this is a part of the background and has the logo.
 */
export function SignInArt({ isWide }: { isWide: boolean }) {
  const { surface, images } = useSite().look;
  const source = isWide ? images.sign_in : images.sign_in_compact;
  const { state, events } = useImageStatus(source);
  const isLoaded = state === "loaded";
  return (
    <div
      className={cn(
        "relative grid min-h-0 min-w-0 grid-cols-1 grid-rows-1 overflow-hidden",
        // The height of the screen is another one in a preview.
        isWide ? "p-7" : "h-[min(18.125rem,calc(var(--screen-height,100dvh)*0.34))] p-3.5",
        isLoaded && SURFACES[surface],
      )}
    >
      {source === undefined || state === "failed" ? (
        <div className="grid min-h-0 place-items-center">
          <div className="flex max-w-full flex-col items-center">
            <LargeLogo />
          </div>
        </div>
      ) : (
        <>
          {isLoaded && surface === "paper" && (
            <Rosette className="top-1/2 left-1/2 w-[135%] -translate-1/2 text-art-paper-line/45" />
          )}
          <div
            className={cn(
              "pointer-events-none relative grid min-h-0 min-w-0 grid-cols-1 grid-rows-1 place-items-center border border-transparent select-none",
              isWide ? "p-8" : "p-3",
              // This also keeps the decoration in the margin.
              isLoaded && SURFACES[surface],
            )}
          >
            <img
              key={source}
              src={source}
              alt=""
              className={cn(
                "size-full max-h-155 max-w-155 object-contain",
                !isLoaded && "opacity-0",
              )}
              {...events}
            />
          </div>
        </>
      )}
    </div>
  );
}

/**
 * A picture between the logo and the card of a page. Nothing if there is none. If it only turns out
 * later that it can't be loaded, its space stays, as somebody can be using the form below.
 */
export function BoxArt({ name }: { name: "help" | "signed_out" }) {
  const { surface, images } = useSite().look;
  const source = images[name];
  const { state, events } = useImageStatus(source);
  const isFailed = state === "failed";
  const [wasFailed] = useState(isFailed);
  if (source === undefined || (isFailed && wasFailed)) {
    return null;
  }
  const isLoaded = state === "loaded";
  return (
    <div
      className={cn(
        "pointer-events-none grid h-47.5 w-full grid-cols-1 grid-rows-1 place-items-center rounded-xl border border-transparent p-3.5 select-none",
        isLoaded && SURFACES[surface],
      )}
    >
      {!isFailed && (
        <img
          key={source}
          src={source}
          alt=""
          className={cn("h-full min-h-0 max-w-full object-contain", !isLoaded && "opacity-0")}
          {...events}
        />
      )}
    </div>
  );
}
