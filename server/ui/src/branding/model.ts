import type { Theme } from "@/api/branding";
import { isReadable, type Palette } from "./colours";
import type { View } from "./access";
import type { Read } from "./query";
import { EMPTY_DESIGN, USUAL, designOf, differences, themeOf, type Design } from "./theme";

/**
 * What the branding page knows, and what each event does to that. See "Editing and recovering a theme"
 * in the UI branding design.
 *
 * A revision only says what the content is. It does not say which of two is newer, and another server
 * can be behind. So no answer settles what became of a request whose own answer was lost. What makes
 * a request safe is that the server only takes it if it has the revision that the user has seen.
 *
 * Nothing in here knows about React or the network.
 */
export interface Model {
  /** What the last answer to a read has. No other answer changes this. Null until something has loaded. */
  server: Server | null;
  /**
   * The whole theme that the user wants. Only the user and the answer that it is published remove it,
   * whatever they can see or change meanwhile. Null while the editor only shows what the server has.
   */
  draft: Draft | null;
  confirm: Confirmation | null;
  /** The request that has no answer yet. */
  sending: { kind: Write["kind"]; draft: Draft | null } | null;
  /** Why the user has to load the branding before the next request. */
  mustLoad: "lost" | "different" | null;
  /**
   * The operation ID of each request since the page opened whose answer was lost, or null without one.
   * All of them can still take effect.
   */
  lost: (string | null)[];
  notice: Notice | null;
}

export interface Server extends Read {
  design: Design;
}

export interface Draft {
  design: Design;
  /** The last colours that could be shown. */
  palette: Palette | null;
  isImported: boolean;
}

export type Write = { kind: "publish"; draft: Draft } | { kind: "reset" };

/** What the open dialog is about. */
export type Confirmation = Write & {
  /** What the user compares it with, and what the request replaces. */
  from: Server;
  /**
   * Whether a read had something else since, or the draft is another one. This stays so, whatever comes
   * after that.
   */
  isStale: boolean;
  /** Whether the server has refused it. */
  hasFailed: boolean;
};

/** What became of the last request, if no dialog and no alert says so. It is only about that request. */
export type Notice = "published" | "reset" | "refused";

export type Event =
  /** The last answer to a read, whoever asked for it. */
  | ({ type: "loaded" } & Read)
  /** The user's own read has succeeded. What the server has comes with `loaded`, as for any other. */
  | { type: "read" }
  | { type: "edited"; change: Partial<Design> }
  | { type: "replaced"; design: Design }
  | { type: "discarded" }
  | { type: "asked"; kind: Write["kind"] }
  | { type: "closed" }
  /** The user has confirmed what the dialog is about. */
  | { type: "sent" }
  | { type: "saved" }
  /** There was no answer, or none that says whether the server has made the change. */
  | { type: "lost"; operationId: string | null }
  /** The server refused the request, as it has another revision. */
  | { type: "outdated" }
  /** The server refused the request for another reason. */
  | { type: "refused" }
  /** Whether the user can see the branding has changed. What they can change is not a part of this. */
  | { type: "access"; view: View };

export const EMPTY_MODEL: Model = {
  server: null,
  draft: null,
  confirm: null,
  sending: null,
  mustLoad: null,
  lost: [],
  notice: null,
};

/** What the editor shows. */
export function shownDraft({ server, draft }: Model): Draft {
  const design = server?.design ?? EMPTY_DESIGN;
  return draft ?? { design, palette: design.palette, isImported: false };
}

/** Whether a server has just this. It writes some things down in another way. */
function isPublished(design: Design, { branding: { state }, design: published }: Server): boolean {
  switch (state) {
    case "ready":
      return differences(published, designOf(themeOf(design))).length === 0;
    case "unset":
      return differences(EMPTY_DESIGN, design).length === 0;
    case "unavailable":
      return false;
  }
}

/** Whether there is something to publish, as far as the page knows. */
export const hasChanges = ({ server, draft }: Model): boolean =>
  server !== null && draft !== null && !isPublished(draft.design, server);

/** Whether the user can begin to publish or reset something. */
export const canBegin = ({ server, sending, mustLoad }: Model): boolean =>
  server !== null && !sending && !mustLoad;

/** Whether the user can send what the dialog is about. */
export const canSend = (model: Model): boolean =>
  canBegin(model) && model.confirm?.isStale === false;

/** What the user has confirmed, as the server gets it. Null if they can't send it. */
export function requestOf(model: Model): { base: string; theme: Theme | null } | null {
  const { confirm } = model;
  return confirm && canSend(model)
    ? {
        base: confirm.from.branding.revision,
        theme: confirm.kind === "publish" ? themeOf(confirm.draft.design) : null,
      }
    : null;
}

/** Whether the model already has this, and there was nothing else in between. */
export const hasLoaded = ({ server }: Model, { epoch }: Read): boolean => server?.epoch === epoch;

/** An open dialog is about what was there when it opened, and not about what is there now. */
const asStale = (confirm: Confirmation | null) => confirm && { ...confirm, isStale: true };

const withDraft = (model: Model, draft: Draft | null): Model => ({
  ...model,
  draft,
  confirm: asStale(model.confirm),
  notice: null,
});

/** What the user chose. If it is what people see anyway, this is how the theme says so, if at all. */
function choiceOf({ layout: lastLayout, surface: lastSurface }: Design, change: Partial<Design>) {
  const { layout, surface } = change;
  return {
    ...change,
    ...(layout && layout === (lastLayout ?? USUAL.layout) && { layout: lastLayout }),
    ...(surface && surface === (lastSurface ?? USUAL.surface) && { surface: lastSurface }),
  };
}

const KEYS = ["palette", "layout", "surface", "isWelcoming", "greeting", "images"] as const;

export function reduce(model: Model, event: Event): Model {
  const { server, draft, confirm, sending, mustLoad, notice } = model;
  switch (event.type) {
    case "loaded": {
      const { branding, epoch } = event;
      return hasLoaded(model, event)
        ? model
        : {
            ...model,
            server: { branding, epoch, design: designOf(branding.theme) },
            confirm: asStale(confirm),
          };
    }
    case "read":
      // Without access, the user has seen nothing.
      return server && mustLoad ? { ...model, mustLoad: null } : model;
    case "edited": {
      if (!server) {
        return model;
      }
      const last = shownDraft(model);
      const design = { ...last.design, ...choiceOf(server.design, event.change) };
      if (!draft && KEYS.every((key) => design[key] === last.design[key])) {
        return model;
      }
      const isShowable = design.palette === null || isReadable(design.palette);
      const palette = isShowable ? design.palette : last.palette;
      return withDraft(model, { ...last, design, palette });
    }
    case "replaced": {
      const { design } = event;
      return withDraft(model, { design, palette: design.palette, isImported: true });
    }
    case "discarded":
      return withDraft(model, null);
    case "asked": {
      if (!server || !canBegin(model)) {
        return model;
      }
      const about = { from: server, isStale: false, hasFailed: false };
      if (event.kind === "reset") {
        return { ...model, confirm: { kind: "reset", ...about } };
      }
      return draft && hasChanges(model)
        ? { ...model, confirm: { kind: "publish", draft, ...about } }
        : model;
    }
    case "closed":
      return sending ? model : { ...model, confirm: null };
    case "sent":
      return confirm && canSend(model)
        ? {
            ...model,
            sending: {
              kind: confirm.kind,
              draft: confirm.kind === "publish" ? confirm.draft : null,
            },
            notice: null,
          }
        : model;
    case "saved": {
      if (!sending) {
        return model;
      }
      const isPublishing = sending.kind === "publish";
      return {
        // Only a read says what the server has, which can be something else by now.
        ...model,
        draft: isPublishing && draft === sending.draft ? null : draft,
        confirm: null,
        sending: null,
        notice: isPublishing ? "published" : "reset",
      };
    }
    case "lost": {
      const lost = [...model.lost, event.operationId];
      return sending ? { ...model, confirm: null, sending: null, mustLoad: "lost", lost } : model;
    }
    case "outdated":
      return sending ? { ...model, confirm: null, sending: null, mustLoad: "different" } : model;
    case "refused":
      return sending
        ? {
            ...model,
            confirm: confirm && { ...confirm, hasFailed: true },
            sending: null,
            notice: confirm ? null : "refused",
          }
        : model;
    case "access":
      return event.view === "denied" && (server || confirm)
        ? {
            ...model,
            server: null,
            confirm: null,
            // The dialog said so until now.
            notice: confirm?.hasFailed && !sending ? "refused" : notice,
          }
        : model;
  }
}
