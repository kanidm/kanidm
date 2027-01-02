import { CancelledError, useQueryClient } from "@tanstack/react-query";
import { useLocation } from "@tanstack/react-router";
import {
  createContext,
  use,
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { useTranslation } from "react-i18next";
import type { Site } from "@/api/site";
import { siteQuery } from "@/session/queries";
import { applyToDocument } from "./document";
import { presentationOf, type Presentation } from "./look";
import { isolate } from "./names";

type ImageState = "loaded" | "failed";

interface SiteContextValue {
  presentation: Presentation;
  /** What became of the pictures, by address. Each is only tried once. */
  imageStates: ReadonlyMap<string, ImageState>;
  onImage: (source: string, state: ImageState) => void;
  /** Ask the server for the look again. It does not change what the user is in the middle of. */
  revalidate: () => Promise<void>;
  /** Keep the look for as long as the result is not called. */
  pin: () => () => void;
}

const SiteContext = createContext<SiteContextValue | null>(null);

function useSiteContext(): SiteContextValue {
  const site = use(SiteContext);
  if (!site) {
    throw new Error("There is no site");
  }
  return site;
}

function useImageStates() {
  const [imageStates, setImageStates] = useState<ReadonlyMap<string, ImageState>>(new Map());
  const onImage = useCallback((source: string, state: ImageState) => {
    setImageStates((states) => new Map(states).set(source, state));
  }, []);
  return { imageStates, onImage, setImageStates };
}

/** Counts what the look must not change during. */
class Pins {
  count = 0;

  readonly add = (): (() => void) => {
    this.count += 1;
    return () => {
      this.count -= 1;
    };
  };
}

/**
 * Asks the server how the site looks before anything else is shown, so that no page changes its look
 * while it is open. Without an answer, the site looks like Kanidm.
 *
 * `siteQuery` also has what people can do without a session, and pages can refresh it at any time. The
 * look only changes here.
 */
export function SiteGate({ children }: { children: ReactNode }) {
  const client = useQueryClient();
  const [presentation, setPresentation] = useState<Presentation | null>(null);
  const { imageStates, onImage, setImageStates } = useImageStates();
  const [pins] = useState(() => new Pins());

  const show = useCallback(
    (site: Site | null) => {
      const next = presentationOf(site);
      setPresentation(next);
      // A picture that was missing can be there now.
      setImageStates((states) => new Map([...states].filter(([, state]) => state === "loaded")));
      applyToDocument(next.look, onImage);
    },
    [setImageStates, onImage],
  );

  useEffect(() => {
    let isCurrent = true;
    const load = async () => {
      // Another attempt would keep people waiting.
      const site = await client.fetchQuery({ ...siteQuery, retry: false }).catch(() => null);
      if (isCurrent) {
        show(site);
      }
    };
    void load();
    return () => {
      isCurrent = false;
    };
  }, [client, show]);

  const revalidate = useCallback(async () => {
    // An answer from before a change does not count.
    await client.cancelQueries({ queryKey: siteQuery.queryKey });
    const answers = () => client.getQueryState(siteQuery.queryKey)?.dataUpdateCount;
    const before = answers();
    let site: Site | null = null;
    try {
      site = await client.fetchQuery({ ...siteQuery, staleTime: 0, retry: false });
      if (answers() === before) {
        // It was cancelled, which returns what was known before.
        return;
      }
    } catch (error) {
      if (error instanceof CancelledError) {
        return;
      }
    }
    // Without an answer, the site looks like Kanidm here as well.
    if (pins.count === 0) {
      show(site);
    }
  }, [client, show, pins]);

  const value = useMemo(
    () => presentation && { presentation, imageStates, onImage, revalidate, pin: pins.add },
    [presentation, imageStates, onImage, revalidate, pins],
  );
  return value ? <SiteContext value={value}>{children}</SiteContext> : <Waiting />;
}

/** Shows nothing of Kanidm, as the site can have another look. */
function Waiting() {
  const { t } = useTranslation();
  return (
    <div className="grid min-h-dvh animate-in place-items-center p-4 text-muted-foreground fill-mode-backwards delay-300 duration-200 fade-in">
      <output>{t("app.loading")}</output>
    </div>
  );
}

/** The name and look of the site. */
export function useSite() {
  const { t } = useTranslation();
  const { presentation } = useSiteContext();
  const name = presentation.name ?? t("app.name");
  return {
    ...presentation,
    name,
    /** The name for use inside of other text. See `IsolatedText`. */
    isolatedName: isolate(name),
  };
}

/** Ask the server how the site looks now. */
export const useRevalidateSite = () => useSiteContext().revalidate;

/** Keep the look while the user is in the middle of something. */
export function usePinnedLook(isPinned: boolean): void {
  const { pin } = useSiteContext();
  useEffect(() => (isPinned ? pin() : undefined), [isPinned, pin]);
}

/** The state of a picture, and the events of the `img` that finds it out. */
export function useImageStatus(source: string | undefined) {
  const { imageStates, onImage } = useSiteContext();
  return {
    state: source === undefined ? "failed" : (imageStates.get(source) ?? "loading"),
    events: {
      onLoad: () => source && onImage(source, "loaded"),
      onError: () => source && onImage(source, "failed"),
    },
  } as const;
}

/** The first of these whose picture has not failed. */
export function useFirstImage<Image extends { source: string }>(images: Image[]): Image | null {
  const { imageStates } = useSiteContext();
  return images.find(({ source }) => imageStates.get(source) !== "failed") ?? null;
}

/** Look for a new look when the user begins something new. The parent of every page has to call it. */
export function useLookOfNextPage(): void {
  const { revalidate, imageStates } = useSiteContext();
  const pathname = useLocation({ select: (location) => location.pathname });
  const last = useRef(pathname);
  const hasFailed = [...imageStates.values()].includes("failed");
  useEffect(() => {
    if (last.current !== pathname) {
      last.current = pathname;
      // Another server can have published something that this one did not have yet.
      if (hasFailed || pathname === "/" || pathname === "/login") {
        void revalidate();
      }
    }
  }, [pathname, hasFailed, revalidate]);
}

const isData = (source: string) => source.startsWith("data:");

/** Shows what is inside with another look than the published one. */
export function PreviewSite({
  presentation,
  children,
}: {
  presentation: Presentation;
  children: ReactNode;
}) {
  const { imageStates, onImage, setImageStates } = useImageStates();
  const { images } = presentation.look;
  const [shown, setShown] = useState(images);
  if (shown !== images) {
    // The address of a picture that is not published yet has all of it.
    const addresses = new Set(Object.values(images));
    setShown(images);
    setImageStates(
      (states) =>
        new Map([...states].filter(([source]) => !isData(source) || addresses.has(source))),
    );
  }
  const value = useMemo(
    () => ({
      presentation,
      imageStates,
      onImage,
      revalidate: async () => undefined,
      pin: () => () => undefined,
    }),
    [presentation, imageStates, onImage],
  );
  return <SiteContext value={value}>{children}</SiteContext>;
}
