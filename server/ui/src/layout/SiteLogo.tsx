import { cn } from "cn";
import logo from "@/assets/logo.svg";
import { STOCK_LOOK, logosOf } from "@/branding/look";
import { useFirstImage, useImageStatus, useSite } from "@/branding/site";

/** The logo to show. Null if none of them can be loaded. */
function useLogo(size: "large" | "small") {
  const image = useFirstImage(logosOf(useSite(), size, logo));
  const { events } = useImageStatus(image?.source);
  return { image, events };
}

/**
 * Beside the name of the site, in the sidebar or on a card. There, the pictures of a theme get the
 * background that they are made for.
 */
export function SmallLogo({ isOnCard = false }: { isOnCard?: boolean }) {
  const { image, events } = useLogo("small");
  const { palette } = useSite().look;
  if (!image) {
    return null;
  }
  const isBranding = image.kind === "branding";
  return (
    <span
      className={cn(
        "shrink-0 rounded-md",
        isBranding ? "size-10" : "h-10 w-12 bg-logo p-1",
        isBranding && isOnCard && "size-11 bg-sidebar p-1",
        isBranding && isOnCard && palette && "branded",
      )}
    >
      <img
        key={image.source}
        src={image.source}
        alt=""
        className="size-full object-contain"
        {...events}
      />
    </span>
  );
}

/**
 * For pages without a session, where nothing else names the site. This has the height of the first
 * logo from the beginning, and that of the name if the site has a theme, so that a form below does not
 * move if something else has to replace the logo.
 */
export function LargeLogo() {
  const site = useSite();
  const [first] = logosOf(site, "large", logo);
  const { image, events } = useLogo("large");
  // Any theme counts, also one that only has a layout or the picture of another page.
  const isBranded = site.look !== STOCK_LOOK;
  let height = "min-h-30";
  if (first?.kind === "branding") {
    height = "min-h-31";
  } else if (first?.kind === "packaged" && !site.look.palette) {
    height = "min-h-28.5";
  }
  return (
    <div
      className={cn(
        "grid max-w-full items-end justify-items-center *:col-start-1 *:row-start-1",
        height,
      )}
    >
      {image && <Logo image={image} events={events} />}
      {(!image || isBranded) && (
        <p
          className={cn(
            "mb-3 min-w-0 text-center text-2xl font-semibold wrap-anywhere text-hero-foreground",
            image && "invisible",
          )}
        >
          <bdi>{site.name}</bdi>
        </p>
      )}
    </div>
  );
}

function Logo({
  image: { source, kind },
  events,
}: {
  image: NonNullable<ReturnType<typeof useLogo>["image"]>;
  events: ReturnType<typeof useLogo>["events"];
}) {
  const {
    name,
    look: { palette },
  } = useSite();
  if (kind === "packaged" && !palette) {
    // The bottom of the image is empty.
    return (
      <div className="-mb-8.5 size-37 text-hero-foreground">
        <img src={source} alt={name} className="size-full object-contain" {...events} />
      </div>
    );
  }
  return (
    <img
      key={source}
      src={source}
      alt={name}
      className={cn(
        "h-28 max-w-full object-contain",
        // The picture of a theme is made for the panel. Those of others have unknown shapes and
        // colours, so they need a background and their own space.
        kind === "branding"
          ? "mb-3 text-hero-foreground"
          : "mb-2 rounded-xl bg-logo p-3 text-logo-foreground",
      )}
      {...events}
    />
  );
}
