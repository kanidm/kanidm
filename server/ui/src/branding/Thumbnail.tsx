import { cn } from "cn";
import type { ImageName } from "@/api/branding";
import type { Palette } from "./colours";
import { paletteProperties } from "./document";
import type { Look } from "./look";
import { SURFACES } from "./surfaces";

/** A picture of a theme, on the background that it is made for. Empty if there is none. */
export function Thumbnail({
  name,
  source,
  palette,
  surface,
  alt = "",
  className = "h-15 w-19",
}: {
  name: ImageName;
  source: string | undefined;
  palette: Palette | null;
  surface: Look["surface"];
  alt?: string;
  className?: string;
}) {
  const isOnPanel = name === "logo" || name === "sidebar_mark";
  const isOnSurface = !isOnPanel && name !== "icon";
  return (
    <div
      className={cn(
        "grid shrink-0 grid-cols-1 grid-rows-1 place-items-center rounded-md border p-1.5",
        !source && "border-dashed border-input bg-secondary",
        source && isOnPanel && "bg-hero text-hero-foreground",
        source && isOnPanel && palette && "branded",
        source && name === "icon" && "bg-secondary",
        source && isOnSurface && SURFACES[surface],
        className,
      )}
      style={isOnPanel && palette ? paletteProperties(palette) : undefined}
    >
      {source && <img src={source} alt={alt} className="size-full min-h-0 object-contain" />}
    </div>
  );
}
