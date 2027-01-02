import { describe, expect, it } from "vitest";
import type { Branding, Theme } from "@/api/branding";
import { ApiError, InvalidResponseError, ServerUnreachableError } from "@/api/request";
import {
  EMPTY_MODEL,
  canBegin,
  canSend,
  hasChanges,
  reduce,
  requestOf,
  shownDraft,
  type Event,
  type Model,
} from "./model";
import { outcomeOf } from "./outcome";
import { designOf, themeOf } from "./theme";

const TEAL = { panel: "#052C36", lettering: "#FFF7E3", accent: "#F6CE80" };
const DARK = { ...TEAL, panel: "#000000" };
const A: Theme = { format: 1, palette: TEAL, layout: "split" };
const B: Theme = { format: 1, surface: "paper" };
const C: Theme = { format: 1, palette: DARK, surface: "paper" };
/** What publishing `DRAFT` sends. */
const WANTED: Theme = { ...A, palette: DARK };

/** What a server answers. The same theme always has the same revision. */
const brandingOf = (theme: Theme | null): Branding =>
  theme
    ? { state: "ready", revision: JSON.stringify(theme), theme }
    : { state: "unset", revision: "unset", theme: null };

/** The history below has its own numbers, which are lower. */
let lastEpoch = 10;
/** A read that has something else than the one before. */
const loadedAs = (branding: Branding): Event => {
  lastEpoch += 1;
  return { type: "loaded", branding, epoch: lastEpoch };
};
const loaded = (theme: Theme | null): Event => loadedAs(brandingOf(theme));
const READ: Event = { type: "read" };
/** What the user has loaded comes like everything else, and then the page says that they did that. */
const read = (theme: Theme | null): Event[] => [loaded(theme), READ];
const edit = (change: Extract<Event, { type: "edited" }>["change"]): Event => ({
  type: "edited",
  change,
});
const imported = (theme: Theme): Event => ({ type: "replaced", design: designOf(theme) });
const DRAFT = edit({ palette: DARK });
const PUBLISH: Event = { type: "asked", kind: "publish" };
const RESET: Event = { type: "asked", kind: "reset" };
const SENT: Event = { type: "sent" };
const SAVED: Event = { type: "saved" };
const LOST: Event = { type: "lost", operationId: "1234" };
const OUTDATED: Event = { type: "outdated" };
const REFUSED: Event = { type: "refused" };
const CLOSED: Event = { type: "closed" };
const DISCARDED: Event = { type: "discarded" };
const DENIED: Event = { type: "access", view: "denied" };

const apply = (model: Model, ...events: Event[]) => events.reduce(reduce, model);
const run = (...events: Event[]) => apply(EMPTY_MODEL, ...events);
const draftIn = ({ draft }: Model) => draft && themeOf(draft.design);
const serverIn = ({ server }: Model) => server?.branding.theme;

describe("a read that has what the draft has (F1)", () => {
  it("does not remove an import after a lost reset", () => {
    const model = run(loaded(A), RESET, SENT, LOST, imported(B), loaded(B));
    expect(draftIn(model)).toEqual(B);
    expect(hasChanges(model)).toBe(false);
    // The reset takes effect only now.
    const after = apply(model, ...read(null));
    expect(draftIn(after)).toEqual(B);
    expect(hasChanges(after)).toBe(true);
  });

  it("does not remove a draft that somebody else has published for a while", () => {
    const model = run(loaded(A), DRAFT, loaded(WANTED));
    expect(draftIn(model)).toEqual(WANTED);
    expect(hasChanges(model)).toBe(false);
    expect(apply(model, PUBLISH)).toBe(model);
    const after = apply(model, loaded(B));
    expect(draftIn(after)).toEqual(WANTED);
    expect(hasChanges(after)).toBe(true);
  });

  it("does not remove an import that is the same from the beginning", () => {
    expect(draftIn(run(loaded(A), imported(A), loaded(B)))).toEqual(A);
  });
});

describe("a request without an answer (F2)", () => {
  const lost = run(loaded(A), DRAFT, PUBLISH, SENT, LOST);

  it("has to be followed by a load of the user", () => {
    expect(lost).toMatchObject({ confirm: null, mustLoad: "lost", lost: ["1234"] });
    for (const model of [lost, apply(lost, loaded(C)), apply(lost, CLOSED)]) {
      expect(canBegin(model)).toBe(false);
      expect(apply(model, PUBLISH)).toBe(model);
      expect(apply(model, RESET)).toBe(model);
    }
  });

  it.each([
    ["the same", A],
    ["something else", C],
    ["what was sent", WANTED],
    ["nothing", null],
  ])("is not settled by a load that finds %s", (_, theme) => {
    const model = apply(lost, ...read(theme));
    expect(model).toMatchObject({ mustLoad: null, lost: lost.lost, notice: null });
    expect(canBegin(model)).toBe(true);
    expect(draftIn(model)).toEqual(WANTED);
    expect(apply(model, RESET).confirm?.from).toBe(model.server);
  });

  it("is not settled by what becomes of the next one", () => {
    const again = apply(lost, ...read(A), PUBLISH, SENT);
    for (const event of [REFUSED, OUTDATED, SAVED]) {
      expect(apply(again, event).lost).toEqual(lost.lost);
    }
    // The page still has to say all of them, also if the next one has none.
    const unnamed = apply(again, { type: "lost", operationId: null });
    expect(unnamed.lost).toEqual(["1234", null]);
    const third = apply(unnamed, ...read(A), PUBLISH, SENT, { type: "lost", operationId: "5678" });
    expect(third.lost).toEqual(["1234", null, "5678"]);
    // The server has refused this one, which can be tried again or closed.
    expect(apply(again, REFUSED)).toMatchObject({ confirm: { hasFailed: true }, mustLoad: null });
  });
});

describe("access that changes (F3)", () => {
  const VIEWS = ["denied", "shown", "failed", "loading"] as const;
  const HISTORIES: [string, Event[]][] = [
    ["alone", []],
    ["with a confirmation", [PUBLISH]],
    ["with a confirmation that was refused", [PUBLISH, SENT, REFUSED]],
    ["with a request", [PUBLISH, SENT]],
    ["after a lost answer", [PUBLISH, SENT, LOST]],
    ["with a confirmation to reset", [RESET]],
    ["after a conflict", [PUBLISH, SENT, OUTDATED]],
  ];

  it.each(HISTORIES)("never changes the draft, %s", (_, events) => {
    const model = run(loaded(A), DRAFT, ...events);
    for (const view of VIEWS) {
      const after = apply(model, { type: "access", view });
      expect(after.draft).toBe(model.draft);
      expect(after).toMatchObject({ mustLoad: model.mustLoad, lost: model.lost });
      expect(after.sending).toBe(model.sending);
      expect(after === model).toBe(view !== "denied" || (!model.server && !model.confirm));
    }
  });

  it.each(HISTORIES)("forgets what the user can't see any more, %s", (_, events) => {
    const model = run(loaded(A), DRAFT, ...events, DENIED);
    expect(model).toMatchObject({ server: null, confirm: null });
    expect(apply(model, DENIED, READ)).toBe(model);
    expect(canBegin(model)).toBe(false);
    // The old confirmation does not come back together with the access.
    const back = apply(model, loaded(B));
    expect(canSend(back)).toBe(false);
    expect(apply(back, SENT)).toBe(back);
    expect(draftIn(back)).toEqual(WANTED);
    expect(serverIn(back)).toEqual(B);
  });

  it("still says what became of the request", () => {
    const model = run(loaded(A), DRAFT, PUBLISH, SENT, DENIED);
    expect(apply(model, REFUSED).notice).toBe("refused");
    expect(apply(model, OUTDATED)).toMatchObject({ notice: null, mustLoad: "different" });
    expect(apply(model, LOST)).toMatchObject({ notice: null, lost: ["1234"] });
    // The dialog said so until it closed.
    expect(run(loaded(A), DRAFT, PUBLISH, SENT, REFUSED, DENIED).notice).toBe("refused");
    expect(run(loaded(A), DRAFT, PUBLISH, DENIED).notice).toBeNull();
  });

  it("does not keep a draft that is published meanwhile", () => {
    const model = run(loaded(A), DRAFT, PUBLISH, SENT, DENIED);
    expect(apply(model, SAVED)).toMatchObject({ draft: null, server: null, notice: "published" });
    // What the user has changed since is another one.
    const edited = apply(model, loaded(A), edit({ surface: "paper" }), SAVED);
    expect(draftIn(edited)).toEqual({ ...WANTED, surface: "paper" });
  });
});

describe("a conflict (F4)", () => {
  it.each([
    ["something else", B],
    ["the same again, as somebody has restored it", A],
  ])("ends with a load that finds %s", (_, theme) => {
    const conflict = run(loaded(A), DRAFT, PUBLISH, SENT, OUTDATED);
    expect(conflict).toMatchObject({ confirm: null, mustLoad: "different", lost: [] });
    expect(canBegin(apply(conflict, loaded(B)))).toBe(false);
    const model = apply(conflict, ...read(theme));
    expect(draftIn(model)).toEqual(WANTED);
    for (const event of [PUBLISH, RESET]) {
      const asked = apply(model, event);
      expect(canSend(asked)).toBe(true);
      expect(asked.confirm?.from.branding).toEqual(brandingOf(theme));
    }
  });
});

it("says nothing about a conflict any more once the user has loaded", () => {
  const conflict = run(loaded(A), DRAFT, PUBLISH, SENT, DENIED, OUTDATED);
  expect(conflict.mustLoad).toBe("different");
  expect(apply(conflict, loaded(A), ...read(A))).toMatchObject({ mustLoad: null, notice: null });
});

describe("a confirmation (F5)", () => {
  const confirming = run(loaded(A), DRAFT, PUBLISH);

  it("stays invalid, also if the same branding loads again", () => {
    const model = apply(confirming, loaded(B), loaded(A));
    expect(serverIn(model)).toEqual(A);
    expect(model.confirm?.isStale).toBe(true);
    expect(canSend(model)).toBe(false);
    expect(apply(model, SENT)).toBe(model);
    expect(canSend(apply(model, CLOSED, PUBLISH))).toBe(true);
  });

  it("only stays valid until there was something else", () => {
    const answer = loaded(A);
    const asked = run(answer, DRAFT, PUBLISH);
    // Another read that has the same has the same number.
    expect(apply(asked, answer, READ, answer)).toBe(asked);
    for (const theme of [A, B, null]) {
      const model = apply(asked, loaded(theme));
      expect(model.confirm?.isStale).toBe(true);
      expect(requestOf(model)).toBeNull();
    }
  });

  it("is invalid if the server can't show the same branding any more", () => {
    const { revision } = brandingOf(A);
    const broken: Branding = { state: "unavailable", revision, theme: null };
    expect(canSend(apply(confirming, loadedAs(broken)))).toBe(false);
  });

  it.each<[string, Event]>([
    ["an edit", edit({ surface: "paper" })],
    ["an import", imported(B)],
    ["a discard", DISCARDED],
  ])("is invalid after %s", (_, event) => {
    for (const model of [confirming, run(loaded(A), DRAFT, RESET)]) {
      const after = apply(model, event, loaded(A));
      expect(after.confirm?.isStale).toBe(true);
      expect(apply(after, SENT)).toBe(after);
    }
    // Also if that comes before the server refuses it, which would keep the dialog open.
    expect(canSend(apply(confirming, SENT, event, REFUSED))).toBe(false);
  });

  it("can't be sent again after a refusal if something else has loaded in between", () => {
    expect(canSend(apply(confirming, SENT, REFUSED))).toBe(true);
    expect(canSend(apply(confirming, SENT, loaded(B), REFUSED))).toBe(false);
    expect(canSend(apply(confirming, SENT, loaded(B), loaded(A), REFUSED))).toBe(false);
  });
});

it("removes a draft once it is published", () => {
  const model = run(loaded(A), DRAFT, PUBLISH, SENT, SAVED);
  expect(model).toMatchObject({ draft: null, confirm: null, sending: null, notice: "published" });
  // The server has said that it took this, also if the next answer has something else.
  for (const event of [loaded(WANTED), loaded(B), ...read(A)]) {
    expect(apply(model, event).notice).toBe("published");
  }
  for (const event of [edit({ surface: "paper" }), DISCARDED, imported(B)]) {
    expect(apply(model, event).notice).toBeNull();
  }
});

it("only replaces what has loaded, and never what it has sent", () => {
  // Somebody else has published B before the answer to this request arrives.
  const model = run(loaded(A), DRAFT, PUBLISH, SENT, loaded(B), SAVED);
  expect(serverIn(model)).toEqual(B);
  expect(apply(model, RESET).confirm?.from.branding).toEqual(brandingOf(B));
});

it("keeps the draft when the branding is reset", () => {
  const model = run(loaded(A), DRAFT, RESET, SENT, SAVED);
  expect(model).toMatchObject({ sending: null, notice: "reset" });
  expect(draftIn(model)).toEqual(WANTED);
});

it("only closes a dialog before the user has sent something", () => {
  const sending = run(loaded(A), DRAFT, PUBLISH, SENT);
  expect(apply(sending, CLOSED)).toBe(sending);
  expect(apply(sending, SENT)).toBe(sending);
  expect(run(loaded(A), DRAFT, PUBLISH, CLOSED).confirm).toBeNull();
});

it("has no draft before the user has changed something", () => {
  const model = run(loaded(A));
  // What people see anyway is no change.
  expect(apply(model, edit({ surface: "plain" }))).toBe(model);
  expect(apply(model, edit({ layout: "split", greeting: "" }))).toBe(model);
  // What the user types stays as it is, even if it makes no difference.
  const typed = run(loaded({ format: 1, welcome: { heading: "Hi" } }), edit({ greeting: "Hi " }));
  expect(shownDraft(typed).design.greeting).toBe("Hi ");
  expect(hasChanges(typed)).toBe(false);
});

it("knows that a theme can't be empty", () => {
  const usual: Theme = { format: 1, layout: "centred" };
  const model = run(loaded(B), edit({ surface: null }));
  expect(draftIn(model)).toEqual(usual);
  expect(hasChanges(apply(model, loaded(usual)))).toBe(false);
  expect(hasChanges(apply(model, loaded(null)))).toBe(false);
  expect(hasChanges(run(loaded(null), imported(usual)))).toBe(true);
});

it("shows the last colours that work", () => {
  const model = run(loaded(A), edit({ palette: { ...TEAL, lettering: TEAL.panel } }));
  expect(shownDraft(model)).toMatchObject({ palette: TEAL, isImported: false });
  expect(shownDraft(run(loaded(A), edit({ palette: null }))).palette).toBeNull();
});

const ERRORS = {
  lost: [
    new ServerUnreachableError(),
    new InvalidResponseError("1234", null),
    new ApiError(500, "1234", "backend"),
    new ApiError(502, "1234", null),
    new ApiError(503, "1234", null),
    // Only one status comes with this before the server does anything.
    new ApiError(500, "1234", "temporarilyunavailable"),
    new ApiError(304, null, null),
    new Error("Something else"),
  ],
  refused: [
    new ApiError(400, "1234", "invalidvaluestate"),
    new ApiError(403, "1234", "accessdenied"),
    new ApiError(413, null, null),
    new ApiError(503, "1234", "temporarilyunavailable"),
  ],
  outdated: [new ApiError(409, "1234", "invalidstate"), new ApiError(409, null, null)],
};

it("only takes some answers as a refusal", () => {
  for (const [type, errors] of Object.entries(ERRORS)) {
    expect(errors.map((error) => outcomeOf(error).type)).toEqual(errors.map(() => type));
  }
  expect(outcomeOf(ERRORS.lost[2])).toEqual({ type: "lost", operationId: "1234" });
  expect(outcomeOf(ERRORS.lost[0])).toEqual({ type: "lost", operationId: null });
  const interrupted = new ServerUnreachableError("", { operationId: "1234" });
  expect(outcomeOf(interrupted)).toEqual({ type: "lost", operationId: "1234" });
});

/**
 * Every history that these events can make, until nothing new comes of them. A server can answer with
 * anything in any order, and everything can happen at any time, also what an open dialog prevents.
 *
 * What the page has to know is worked out from the events alone. Nothing in here asks the model.
 */
describe("every history", () => {
  type Kind = "publish" | "reset";
  /** What the user has confirmed, or can. */
  interface Attempt {
    kind: Kind;
    /** What had loaded last when the dialog opened, and the number that it had. */
    base: string;
    epoch: number;
    /** What the server gets. */
    theme: Theme | null;
    /** Whether the draft is still the one that this was about. */
    isOfDraft: boolean;
  }
  interface History {
    /** The theme that the user has made, exactly as they would publish it, or null for none. */
    wanted: Theme | null;
    /** The last answer to a read, or null without access. */
    snapshot: Branding | null;
    /** The number of the snapshot. Only its order matters, so this is always 1 before the next event. */
    epoch: number;
    dialog: (Attempt & { isStale: boolean; isRefused: boolean }) | null;
    sent: Attempt | null;
    /** What became of the last request that the user has to load something after. */
    toLoad: "lost" | "different" | null;
    /** The operation IDs of the requests without an answer. */
    lost: (string | null)[];
    notice: Model["notice"];
  }
  interface Step {
    model: Model;
    history: History;
    path: string;
  }
  const BEGIN: History = {
    wanted: null,
    snapshot: null,
    epoch: 1,
    dialog: null,
    sent: null,
    toLoad: null,
    lost: [],
    notice: null,
  };
  /** One of them has something that people see anyway. */
  const OWN: Theme = { format: 1, palette: TEAL, surface: "plain" };
  /** It can't be shown any more, which has the same revision as before. */
  const BROKEN: Branding = {
    state: "unavailable",
    revision: brandingOf(OWN).revision,
    theme: null,
  };
  const SERVERS = [brandingOf(null), brandingOf(OWN), brandingOf(B), BROKEN];
  const idOf = (branding: Branding | undefined | null) =>
    branding ? `${branding.state} ${branding.revision}` : null;

  /** A text for a theme, which also says what is only written down in another way. */
  const textOf = (theme: Theme | null) =>
    theme && JSON.stringify([theme.layout, theme.surface, theme.palette]);
  /** The same for a draft in the model, which is not necessarily a theme. */
  const textOfDraft = ({ draft }: Pick<Model, "draft">) => {
    if (!draft) {
      return null;
    }
    const { layout, surface, palette } = draft.design;
    return JSON.stringify([layout ?? undefined, surface ?? undefined, palette ?? undefined]);
  };
  /** A theme needs at least one option. */
  const asSent = (theme: Theme): Theme =>
    Object.keys(theme).length > 1 ? theme : { ...theme, layout: "centred" };
  const isPublished = (wanted: Theme, { state, theme }: Branding) =>
    state !== "unavailable" &&
    (theme ? textOf(asSent(wanted)) === textOf(theme) : Object.keys(wanted).length === 1);

  function withSurface(theme: Theme, value: "plain" | "paper", published: Theme | null): Theme {
    const { surface: _surface, ...rest } = theme;
    // What people see now stays as the server has it.
    const isSeen = value === (published?.surface ?? "plain");
    const surface = isSeen ? published?.surface : value;
    return surface ? { ...rest, surface } : rest;
  }

  /** What can happen next, and what the page has to know then. */
  function next({ snapshot, dialog, sent, ...history }: History): [Event, History][] {
    const now: History = { ...history, snapshot, dialog, sent };
    const canAsk = snapshot !== null && !sent && !history.toLoad;
    const nextEpoch = history.epoch + 1;
    const withRead = (branding: Branding): History => ({
      ...now,
      snapshot: branding,
      epoch: nextEpoch,
      dialog: dialog && { ...dialog, isStale: true },
    });
    const isSnapshot = (branding: Branding) => idOf(branding) === idOf(snapshot);
    const withDraft = (wanted: Theme | null): History => ({
      ...now,
      wanted,
      dialog: dialog && { ...dialog, isStale: true },
      sent: sent && { ...sent, isOfDraft: false },
      notice: null,
    });
    // The server can also have what this page has sent, or what the user wants.
    const more = [sent?.theme, history.wanted && asSent(history.wanted)].filter((theme) => theme);
    const answers = [...SERVERS, ...more.map((theme) => brandingOf(theme ?? null))];
    const steps: [Event, History][] = [
      ...answers
        .filter((branding) => !isSnapshot(branding))
        .map((branding): [Event, History] => [
          { type: "loaded", branding, epoch: nextEpoch },
          withRead(branding),
        ]),
      // A read that has the same as the one before changes nothing.
      ...(snapshot
        ? [[{ type: "loaded", branding: snapshot, epoch: history.epoch }, now] as [Event, History]]
        : []),
      // Without access, the user has seen nothing.
      [READ, snapshot ? { ...now, toLoad: null } : now],
      // Access changes what the user sees of the server, and nothing that they have made. What they can
      // change is not known here at all.
      [
        DENIED,
        {
          ...now,
          snapshot: null,
          dialog: null,
          notice: dialog?.isRefused && !sent ? "refused" : history.notice,
        },
      ],
      [{ type: "access", view: "shown" }, now],
      [{ type: "access", view: "failed" }, now],
      [{ type: "access", view: "loading" }, now],
      [CLOSED, sent ? now : { ...now, dialog: null }],
    ];

    // One error of each kind, as the page gets it.
    const over: History = { ...now, dialog: null, sent: null };
    const refused: History = sent
      ? {
          ...now,
          sent: null,
          dialog: dialog && { ...dialog, isRefused: true },
          notice: dialog ? null : "refused",
        }
      : now;
    const lost = (operationId: string | null): History =>
      sent ? { ...over, toLoad: "lost", lost: [...history.lost, operationId] } : now;
    steps.push(
      [
        SAVED,
        sent
          ? {
              ...over,
              wanted: sent.isOfDraft ? null : history.wanted,
              notice: sent.kind === "publish" ? "published" : "reset",
            }
          : now,
      ],
      [outcomeOf(new ServerUnreachableError()), lost(null)],
      [outcomeOf(new ApiError(500, "1234", "backend")), lost("1234")],
      [outcomeOf(new ApiError(409, null, null)), sent ? { ...over, toLoad: "different" } : now],
      [outcomeOf(new ApiError(503, null, "temporarilyunavailable")), refused],
    );

    const canSendIt = dialog !== null && !dialog.isStale && canAsk;
    steps.push([
      SENT,
      canSendIt
        ? {
            ...now,
            sent: {
              kind: dialog.kind,
              base: dialog.base,
              epoch: dialog.epoch,
              theme: dialog.theme,
              isOfDraft: dialog.kind === "publish",
            },
            notice: null,
          }
        : now,
    ]);

    const ask = (kind: Kind, theme: Theme | null): History =>
      canAsk
        ? {
            ...now,
            dialog: {
              kind,
              base: snapshot.revision,
              epoch: history.epoch,
              theme,
              isOfDraft: kind === "publish",
              isStale: false,
              isRefused: false,
            },
          }
        : now;
    const { wanted } = history;
    steps.push(
      [RESET, ask("reset", null)],
      [
        PUBLISH,
        wanted && snapshot && !isPublished(wanted, snapshot) ? ask("publish", asSent(wanted)) : now,
      ],
      [DISCARDED, withDraft(null)],
    );
    if (snapshot) {
      steps.push([imported(OWN), withDraft(OWN)]);
      for (const surface of ["plain", "paper"] as const) {
        const last = wanted ?? snapshot.theme ?? { format: 1 };
        const theme = withSurface(last, surface, snapshot.theme);
        const isNothing = !wanted && textOf(theme) === textOf(last);
        steps.push([edit({ surface }), isNothing ? now : withDraft(theme)]);
      }
    }
    return steps;
  }

  /** What the page knows that is not so. */
  function check(model: Model, history: History): string[] {
    const { server, confirm, sending, mustLoad, notice } = model;
    const { snapshot, dialog, sent, toLoad } = history;
    const canAsk = snapshot !== null && !sent && !toLoad;
    const facts: [string, unknown, unknown][] = [
      // J1: what they have made, imported or discarded since they last discarded it or it was published.
      ["the draft is what the user has made", textOfDraft(model), textOf(history.wanted)],
      // J2
      ["only a read says what the server has", idOf(server?.branding), idOf(snapshot)],
      ["the page has the number of that", server?.epoch, snapshot ? history.epoch : undefined],
      ["a dialog has the number from then", confirm?.from.epoch, dialog?.epoch],
      ["a dialog is open when the user has opened it", confirm?.kind, dialog?.kind],
      ["a dialog has what had loaded then", confirm?.from.branding.revision, dialog?.base],
      [
        "a dialog has the draft from then",
        confirm?.kind === "publish" ? textOf(themeOf(confirm.draft.design)) : null,
        dialog ? textOf(dialog.theme) : null,
      ],
      ["a dialog stays invalid", confirm?.isStale, dialog?.isStale],
      [
        "only a dialog about the last answer can be sent",
        canSend(model),
        canAsk && dialog?.isStale === false,
      ],
      [
        "what is sent is what the user has confirmed",
        JSON.stringify(requestOf(model)),
        JSON.stringify(
          canAsk && dialog?.isStale === false ? { base: dialog.base, theme: dialog.theme } : null,
        ),
      ],
      ["something can only begin after a load", canBegin(model), canAsk],
      ["a request is on its way after the user has sent it", sending?.kind, sent?.kind],
      ["the user has to load after that", mustLoad, toLoad],
      // J3
      ["the page says which answers were lost", String(model.lost), String(history.lost)],
      ["the page says what became of a request", notice, history.notice],
      ["a dialog says that it was refused", confirm?.hasFailed, dialog?.isRefused],
    ];
    if (sent) {
      if (sending?.draft) {
        const theme = themeOf(sending.draft.design);
        facts.push(["a request has what was confirmed", textOf(theme), textOf(sent.theme)]);
      }
    } else {
      // J4
      const ready = server ? model : reduce(model, loaded(OWN));
      const fresh = apply(ready, CLOSED, ...read(C));
      const { wanted } = history;
      const canPublish = wanted !== null && !isPublished(wanted, brandingOf(C));
      facts.push(
        ["the user can reset after they have loaded", canSend(apply(fresh, RESET)), true],
        ["the user can publish after they have loaded", canSend(apply(fresh, PUBLISH)), canPublish],
      );
    }
    return facts.filter(([, is, should]) => is !== should).map(([fact]) => fact);
  }

  /**
   * The same with fewer numbers, as there would be no end otherwise. Of the reads, only the last one
   * and those before it are told apart. Of the requests without an answer, the next step only needs
   * one to see that it stays.
   */
  function shorten(model: Model, history: History): Omit<Step, "path"> {
    const { server, confirm } = model;
    const { dialog, sent, epoch } = history;
    const orderOf = (other: number) => (other === epoch ? 1 : 0);
    const withOrder = <Value extends { epoch: number }>(value: Value): Value => {
      const order = orderOf(value.epoch);
      return order === value.epoch ? value : { ...value, epoch: order };
    };
    return {
      model: {
        ...model,
        server: server && withOrder(server),
        confirm: confirm && { ...confirm, from: withOrder(confirm.from) },
        lost: model.lost.slice(-1),
      },
      history: {
        ...history,
        epoch: 1,
        dialog: dialog && withOrder(dialog),
        sent: sent && withOrder(sent),
        lost: history.lost.slice(-1),
      },
    };
  }

  it("keeps what the user wants and only sends what they have seen", { timeout: 120_000 }, () => {
    const begin: Step = { model: EMPTY_MODEL, history: BEGIN, path: "" };
    const keyOf = ({ model, history }: Omit<Step, "path">) => JSON.stringify([model, history]);
    const reached = new Set([keyOf(begin)]);
    const problems = new Map<string, string>();
    let count = 0;
    let last = [begin];
    while (last.length > 0) {
      const following: Step[] = [];
      for (const step of last) {
        for (const [event, history] of next(step.history)) {
          const model = reduce(step.model, event);
          count += 1;
          const path = `${step.path} > ${event.type}`;
          const shorter = shorten(model, history);
          const key = keyOf(shorter);
          // The key does not have all of these.
          if (String(model.lost) !== String(history.lost)) {
            problems.set("the page says which answers were lost", path);
          }
          if (reached.has(key)) {
            continue;
          }
          reached.add(key);
          following.push({ ...shorter, path });
          for (const problem of check(model, history)) {
            problems.set(problem, problems.get(problem) ?? path);
          }
        }
      }
      // What follows a problem says nothing more.
      last = problems.size > 0 ? [] : following;
    }
    expect(Object.fromEntries(problems)).toEqual({});
    // Another number means that the events or the model have changed, and not that something is wrong.
    expect({ states: reached.size, steps: count }).toEqual({ states: 193_169, steps: 4_540_403 });
  });
});
