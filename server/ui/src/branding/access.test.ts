import { describe, expect, it } from "vitest";
import { accessOf, type Access } from "./access";
import type { Fact, Facts } from "./facts";
import { EMPTY_MODEL, reduce, type Event, type Model } from "./model";
import { EMPTY_DESIGN } from "./theme";

const KINDS = ["publish", "reset"] as const;
const LOCKS = ["unlocked", "locked", "readOnly"] as const;
const UNKNOWN = ["loading", "failed"] as const;
const FACTS: Fact[] = ["yes", "no", ...UNKNOWN];

/** What is known, with what the page had before. That is the same if it is known now. */
const SESSIONS = [
  ...LOCKS.map((lock) => ({ session: lock, lock })),
  ...UNKNOWN.flatMap((session) => LOCKS.map((lock) => ({ session, lock }))),
];
const RIGHTS: { now: Fact; last: boolean | null }[] = [
  { now: "yes", last: true },
  { now: "no", last: false },
  ...UNKNOWN.flatMap((now) => [true, false, null].map((last) => ({ now, last }))),
];
const BRANDINGS: { branding: Fact; hasBranding: boolean }[] = [
  { branding: "yes", hasBranding: true },
  ...(["no", ...UNKNOWN] as const).flatMap((branding) =>
    [true, false].map((hasBranding) => ({ branding, hasBranding })),
  ),
];

/** Everything that the page can know, also what no server says. */
function* everything(): Generator<Facts> {
  for (const { session, lock } of SESSIONS) {
    for (const administration of FACTS) {
      for (const domain of FACTS) {
        for (const publish of RIGHTS) {
          for (const reset of RIGHTS) {
            for (const { branding, hasBranding } of BRANDINGS) {
              yield {
                session,
                administration,
                domain,
                branding,
                publish: publish.now,
                reset: reset.now,
                last: { lock, publish: publish.last, reset: reset.last, hasBranding },
              };
            }
          }
        }
      }
    }
  }
}

/** Checks all of them, and returns how many there are and the first that is wrong. */
function checkAll(isRight: (access: Access, facts: Facts) => boolean) {
  let count = 0;
  let wrong: { facts: Facts; access: Access } | null = null;
  for (const facts of everything()) {
    count += 1;
    const access = accessOf(facts);
    if (!wrong && !isRight(access, facts)) {
      wrong = { facts, access };
    }
  }
  return { count, wrong };
}
const ALL = { count: 9 * 4 * 4 * 8 * 8 * 7, wrong: null };

const viewsOf = ({ administration, domain, branding }: Facts) => [administration, domain, branding];

describe("with everything that the page can know", () => {
  it("only permits a request if everything is known now and permits it", () => {
    const check = checkAll(({ gate }, facts) =>
      KINDS.every((kind) => {
        const isCertain =
          facts.session === "unlocked" &&
          [...viewsOf(facts), facts[kind]].every((fact) => fact === "yes");
        return (gate[kind] === "send") === isCertain;
      }),
    );
    expect(check).toEqual(ALL);
  });

  it("only refuses something if just that is known to be refused", () => {
    const check = checkAll(({ view, note, gate }, facts) => {
      const isHidden = viewsOf(facts).includes("no");
      const isReadOnly = facts.session === "readOnly";
      return (
        (view !== "denied" || isHidden) &&
        (note !== "cannot" || facts.publish === "no") &&
        (note !== "readOnly" || isReadOnly) &&
        KINDS.every(
          (kind) =>
            (gate[kind] !== "denied" || isHidden) &&
            (gate[kind] !== "cannot" || facts[kind] === "no") &&
            (gate[kind] !== "readOnly" || isReadOnly),
        )
      );
    });
    expect(check).toEqual(ALL);
  });

  it("only says that something failed or has to wait if it did or has to", () => {
    const check = checkAll(({ note, gate }, facts) => {
      const isSome = (fact: Fact, kind: "publish" | "reset") =>
        [facts.session, ...viewsOf(facts), facts[kind]].includes(fact);
      return (
        (note !== "noAccess" || isSome("failed", "publish")) &&
        (note !== "checking" || isSome("loading", "publish")) &&
        KINDS.every(
          (kind) =>
            (gate[kind] !== "noAccess" || isSome("failed", kind)) &&
            (gate[kind] !== "noBranding" || facts.branding === "failed") &&
            (gate[kind] !== "loading" || isSome("loading", kind)),
        )
      );
    });
    expect(check).toEqual(ALL);
  });

  it("hides the branding whenever an answer refuses it, and shows what there is otherwise", () => {
    const check = checkAll(({ view }, facts) => {
      const isHidden = viewsOf(facts).includes("no");
      return (
        (view === "denied") === isHidden &&
        (view === "shown") === (!isHidden && facts.last.hasBranding)
      );
    });
    expect(check).toEqual(ALL);
  });

  it("only takes the controls away if the last answer does, and says something about it", () => {
    const check = checkAll(({ canEdit, canReset, note }, { last }) => {
      const isGone = (said: boolean | null) =>
        last.lock === "readOnly" || (last.lock === "unlocked" && said === false);
      return (
        canEdit === !isGone(last.publish) &&
        canReset === !isGone(last.reset) &&
        (canEdit || note !== null)
      );
    });
    expect(check).toEqual(ALL);
  });

  it("asks to unlock editing whenever it is locked and the user can see the branding", () => {
    const check = checkAll(({ view, gate }, { last }) =>
      KINDS.every(
        (kind) => (gate[kind] === "unlock") === (last.lock === "locked" && view !== "denied"),
      ),
    );
    expect(check).toEqual(ALL);
  });

  it("never removes the draft", () => {
    const draft = { design: EMPTY_DESIGN, palette: null, isImported: false };
    const from = {
      branding: { state: "unset", revision: "unset", theme: null } as const,
      epoch: 1,
      design: EMPTY_DESIGN,
    };
    const about = { from, isStale: false, hasFailed: false };
    const models: Model[] = [
      { ...EMPTY_MODEL, draft },
      { ...EMPTY_MODEL, draft, server: from },
      { ...EMPTY_MODEL, draft, server: from, confirm: { kind: "publish", draft, ...about } },
      { ...EMPTY_MODEL, draft, server: from, confirm: { kind: "reset", ...about } },
      { ...EMPTY_MODEL, draft, server: from, sending: { kind: "publish", draft } },
    ];
    const check = checkAll(({ view }) => {
      // This is all that the model gets to know.
      const event: Event = { type: "access", view };
      return models.every((model) => {
        const after = reduce(model, event);
        return after.draft === draft && after.sending === model.sending;
      });
    });
    expect(check).toEqual(ALL);
  });
});
