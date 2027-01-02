import type { Facts } from "./facts";
import type { Write } from "./model";

/**
 * What the branding page lets the user see and do, from what the server has said. See "Editing and
 * recovering a theme" in the UI branding design.
 *
 * Something that is unknown is not a refusal. Nothing here removes the draft, which is what the user
 * has made. If this is wrong for a moment, they can only do less.
 */

type Kind = Write["kind"];

/** Whether the page shows the branding, or why not. */
export type View = "denied" | "shown" | "failed" | "loading";

/** Whether the user can confirm something, or why not. Only `send` permits a request. */
export type Gate =
  | "send"
  /** The dialog asks to unlock editing first. */
  | "unlock"
  | "denied"
  | "readOnly"
  | "cannot"
  | "noAccess"
  | "noBranding"
  | "loading";

export interface Access {
  view: View;
  /** Whether the page has the controls for the draft, and the button to publish it. */
  canEdit: boolean;
  canReset: boolean;
  /** What the page says about that, if anything. */
  note: "readOnly" | "noAccess" | "cannot" | "checking" | null;
  gate: Record<Kind, Gate>;
}

export function accessOf(facts: Facts): Access {
  const { session, administration, domain, branding, last } = facts;
  const sources = [administration, domain, branding];
  let view: View = "loading";
  if (sources.includes("no")) {
    view = "denied";
  } else if (last.hasBranding) {
    view = "shown";
  } else if (sources.includes("failed")) {
    view = "failed";
  }

  // The server permits no change while editing is locked, which says nothing about later.
  const isOffered = (kind: Kind) =>
    last.lock === "locked" || (last.lock === "unlocked" && last[kind] !== false);

  const gateOf = (kind: Kind): Gate => {
    const needed = [session, administration, domain, facts[kind]];
    if (view === "denied") {
      return "denied";
    }
    if (last.lock === "locked") {
      return "unlock";
    }
    if (session === "readOnly") {
      return "readOnly";
    }
    if (needed.includes("failed")) {
      return "noAccess";
    }
    if (last.lock === "unlocked" && facts[kind] === "no") {
      return "cannot";
    }
    if (branding === "failed") {
      return "noBranding";
    }
    const isCertain =
      session === "unlocked" && [...sources, facts[kind]].every((fact) => fact === "yes");
    return isCertain ? "send" : "loading";
  };

  const noteOf = (): Access["note"] => {
    if (last.lock === "locked") {
      return null;
    }
    if (session === "readOnly") {
      return "readOnly";
    }
    if ([administration, domain, facts.publish].includes("failed")) {
      return "noAccess";
    }
    if (isOffered("publish")) {
      return null;
    }
    if (last.lock === "unlocked" && facts.publish === "no") {
      return "cannot";
    }
    return session === "failed" ? "noAccess" : "checking";
  };
  return {
    view,
    canEdit: isOffered("publish"),
    canReset: isOffered("reset"),
    note: noteOf(),
    gate: { publish: gateOf("publish"), reset: gateOf("reset") },
  };
}
