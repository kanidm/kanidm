import type { InvalidBranding } from "@/api/branding";
import { IMAGES } from "@/api/branding";
import { isSame, type Design, type Part } from "./theme";

/** What the server did not accept, in the editor. */
export interface Rejected {
  field: InvalidBranding["field"];
  text: string;
}

export type EditorTab = "colours" | "images" | "layout";

/**
 * Where the user can correct what the server did not accept: the tab that has its control, and the
 * parts of which one has to change. Null if the whole theme is the problem.
 */
export function placeOf({
  field,
  reason,
}: InvalidBranding): { tab: EditorTab; parts: readonly Part[] } | null {
  switch (field) {
    case "format":
      return null;
    case "theme":
      return reason === "size" ? { tab: "images", parts: IMAGES } : null;
    case "palette":
    case "palette.panel":
    case "palette.lettering":
    case "palette.accent":
      return { tab: "colours", parts: ["palette"] };
    case "layout":
    case "surface":
    case "welcome":
      return { tab: "layout", parts: [field] };
    case "welcome.heading":
      return { tab: "layout", parts: ["greeting"] };
    default:
      return { tab: "images", parts: [field] };
  }
}

/** Whether a design still has what the server did not accept in another one. */
export const isStillRejected = (invalid: InvalidBranding, rejected: Design, design: Design) =>
  placeOf(invalid)?.parts.every((part) => isSame(part, rejected, design)) ?? false;
