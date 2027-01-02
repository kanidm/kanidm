import { describe, expect, it } from "vitest";
import type { Administration } from "@/api/administration";
import { ApiError, InvalidResponseError, ServerUnreachableError } from "@/api/request";
import type { AuthenticatedSession } from "@/api/session";
import { accessOf } from "./access";
import { factsOf, type Answer, type Answers, type Facts } from "./facts";

const STATUS = ["pending", "error", "success"] as const;
const FETCH_STATUS = ["fetching", "paused", "idle"] as const;

const good = <Data>(data: Data): Answer<Data> => ({
  status: "success",
  fetchStatus: "idle",
  isPlaceholderData: false,
  data,
  error: null,
});

const YES = { view: true, create: true };
const NO = { view: false, create: false };
const administrationWith = (domain?: typeof YES): Administration => ({
  person: YES,
  group: YES,
  oauth2_client: YES,
  service_account: YES,
  custom_field: YES,
  dynamic_registration_available: false,
  ...(domain && { domain }),
});
const domainWith = (canSee: boolean, canChange: boolean, canRemove: boolean) => ({
  canSee: () => canSee,
  canChange: () => canChange,
  canRemove: () => canRemove,
});
type Privilege = AuthenticatedSession["privilege"];
const sessionWith = (privilege: Privilege): AuthenticatedSession => ({
  state: "authenticated",
  session_id: "00000000-0000-4000-8000-000000000002",
  uuid: "00000000-0000-4000-8000-000000000001",
  spn: "alice@example.com",
  display_name: "Alice",
  ui_hints: [],
  expires_at: null,
  privilege,
});
const ACTIVE: Privilege = { state: "active", expires_at: 1_000 };

const GOOD: Answers = {
  session: good(sessionWith(ACTIVE)),
  administration: good(administrationWith(YES)),
  domain: good(domainWith(true, true, true)),
  branding: good({ branding: { state: "unset", revision: "unset", theme: null }, epoch: 1 }),
};
const ALL_YES: Facts = {
  session: "unlocked",
  administration: "yes",
  domain: "yes",
  branding: "yes",
  publish: "yes",
  reset: "yes",
  last: { lock: "unlocked", publish: true, reset: true, hasBranding: true },
};

const ERRORS: { name: string; error: Error | null; isRefusal: boolean }[] = [
  { name: "none", error: null, isRefusal: false },
  ...[401, 403, 404, 500, 503].map((status) => ({
    name: String(status),
    error: new ApiError(status, "1"),
    isRefusal: status === 403 || status === 404,
  })),
  { name: "unreachable", error: new ServerUnreachableError(), isRefusal: false },
  { name: "invalid", error: new InvalidResponseError("1", null), isRefusal: false },
];

type Said = Partial<Omit<Facts, "last">>;

/**
 * What each query says with each of its answers. Without a value for something, the answer does not
 * have it. A query can have no data as well.
 */
const QUERIES: {
  [Name in keyof Answers]: {
    /** Whether the server can refuse this because the user can't see the branding. */
    refuses: boolean;
    about: (keyof Said)[];
    data: [data: NonNullable<Answers[Name]["data"]> | undefined, says: Said][];
  };
} = {
  session: {
    refuses: false,
    about: ["session"],
    data: [
      [undefined, {}],
      [{ state: "anonymous" }, { session: "locked" }],
      [sessionWith(ACTIVE), { session: "unlocked" }],
      [sessionWith({ state: "reauth_required" }), { session: "locked" }],
      [sessionWith({ state: "read_only" }), { session: "readOnly" }],
    ],
  },
  administration: {
    refuses: false,
    about: ["administration"],
    data: [
      [undefined, {}],
      [administrationWith(), {}],
      [administrationWith(YES), { administration: "yes" }],
      [administrationWith({ view: true, create: false }), { administration: "yes" }],
      [administrationWith({ view: false, create: true }), { administration: "yes" }],
      [administrationWith(NO), { administration: "no" }],
    ],
  },
  domain: {
    refuses: true,
    about: ["domain", "publish", "reset"],
    data: [
      [undefined, {}],
      [domainWith(true, true, true), { domain: "yes", publish: "yes", reset: "yes" }],
      [domainWith(true, false, true), { domain: "yes", publish: "no", reset: "yes" }],
      [domainWith(true, true, false), { domain: "yes", publish: "yes", reset: "no" }],
      [domainWith(false, false, false), { domain: "no", publish: "no", reset: "no" }],
    ],
  },
  branding: {
    refuses: true,
    about: ["branding"],
    data: [
      [undefined, {}],
      [GOOD.branding.data, { branding: "yes" }],
    ],
  },
};

/** Every answer that this query can have, also what the client never makes of it. */
function* answersOf<Name extends keyof Answers>(name: Name) {
  for (const status of STATUS) {
    for (const fetchStatus of FETCH_STATUS) {
      for (const isPlaceholderData of [false, true]) {
        for (const [data, says] of QUERIES[name].data) {
          for (const { name: problem, error, isRefusal } of ERRORS) {
            const answer = { status, fetchStatus, isPlaceholderData, data, error };
            yield { answer, says, problem, isRefusal };
          }
        }
      }
    }
  }
}

const isUnknown = (fact: string | undefined) => fact === "loading" || fact === "failed";

describe.each(["session", "administration", "domain", "branding"] as const)(
  "each answer about the %s",
  (name) => {
    const { about, refuses, data } = QUERIES[name];
    const count = 3 * 3 * 2 * data.length * ERRORS.length;
    /** How many there are, and everything that is wrong with the answer that it comes from. */
    const check = (isRight: (row: ReturnType<typeof rowOf>) => boolean) => {
      const rows = [...answersOf(name)].map(rowOf);
      return { count: rows.length, wrong: rows.filter((row) => !isRight(row)) };
    };
    const ALL = { count, wrong: [] };
    const rowOf = ({
      answer,
      says,
      problem,
      isRefusal,
    }: ReturnType<ReturnType<typeof answersOf>["next"]>["value"] & object) => {
      const { status, fetchStatus, isPlaceholderData } = answer;
      const isCurrent = fetchStatus === "idle" && !isPlaceholderData;
      return {
        status,
        fetchStatus,
        isPlaceholderData,
        problem,
        says,
        /** What the answer says now. Everything that is not in here has to be unknown. */
        expected: isCurrent && status === "success" && problem === "none" ? says : {},
        isDenial: refuses && isCurrent && status === "error" && isRefusal,
        facts: factsOf({ ...GOOD, [name]: answer }),
      };
    };

    it("is known only from the last one, without an error or another one to come", () => {
      const found = check(({ expected, isDenial, facts }) =>
        about.every((fact) => {
          if (isDenial && fact === name) {
            return facts[fact] === "no";
          }
          const value = expected[fact];
          return value === undefined ? isUnknown(facts[fact]) : facts[fact] === value;
        }),
      );
      expect(found).toEqual(ALL);
    });

    it("has failed if there was an error, or if it came and doesn't say this", () => {
      const found = check(
        ({ status, problem, fetchStatus, isPlaceholderData, expected, isDenial, facts }) =>
          about.every((fact) => {
            if (!isUnknown(facts[fact])) {
              return true;
            }
            const isMissing =
              status === "success" &&
              fetchStatus === "idle" &&
              !isPlaceholderData &&
              expected[fact] === undefined &&
              fact === "administration";
            const hasFailed =
              (status === "error" || problem !== "none") && !(isDenial && fact === name);
            // Without data, the client has nothing that the user could ask for again.
            return facts[fact] === "failed" ? hasFailed || isMissing : !hasFailed;
          }),
      );
      expect(found).toEqual(ALL);
    });

    it("says nothing about the other ones", () => {
      const found = check(({ facts }) =>
        (["session", "administration", "domain", "branding", "publish", "reset"] as const)
          .filter((fact) => !about.includes(fact))
          .every((fact) => facts[fact] === ALL_YES[fact]),
      );
      expect(found).toEqual(ALL);
    });

    it("permits nothing unless it is known and permits it, and refuses nothing otherwise", () => {
      const found = check(({ facts }) => {
        const { view, note, gate } = accessOf(facts);
        const isSure = about.every((fact) => ["yes", "unlocked"].includes(facts[fact]));
        const isRefused = about.some((fact) => ["no", "readOnly"].includes(facts[fact]));
        const texts = [view, note, gate.publish, gate.reset];
        return (
          (isSure
            ? gate.publish === "send" && gate.reset === "send"
            : gate.publish !== "send" || gate.reset !== "send") &&
          (isRefused ||
            !texts.some((text) => ["denied", "cannot", "readOnly"].includes(text ?? "")))
        );
      });
      expect(found).toEqual(ALL);
    });
  },
);

it("knows everything from four good answers", () => {
  expect(factsOf(GOOD)).toEqual(ALL_YES);
});

describe("what was known before", () => {
  const denied = domainWith(true, false, false);

  it.each([
    ["is being loaded again", { fetchStatus: "fetching" }, "loading", "checking"],
    ["waits for the page to be visible", { fetchStatus: "paused" }, "loading", "checking"],
    ["failed", { status: "error", error: new ApiError(500, "1") }, "failed", "noAccess"],
  ] as const)("only hides the controls while the domain %s", (_name, change, gate, note) => {
    const access = accessOf(factsOf({ ...GOOD, domain: { ...good(denied), ...change } }));
    expect(access).toEqual({
      view: "shown",
      canEdit: false,
      canReset: false,
      note,
      gate: {
        publish: gate === "failed" ? "noAccess" : gate,
        reset: gate === "failed" ? "noAccess" : gate,
      },
    });
  });

  it("does not count if it is for the session before", () => {
    const facts = factsOf({ ...GOOD, domain: { ...good(denied), isPlaceholderData: true } });
    expect(facts.last).toEqual({ ...ALL_YES.last, publish: null, reset: null });
    expect(accessOf(facts)).toMatchObject({ canEdit: true, note: null });
  });

  it("is not shown once the last answer has refused it, also while another one loads", () => {
    for (const fetchStatus of FETCH_STATUS) {
      for (const change of [
        { administration: { ...good(administrationWith(NO)), fetchStatus } },
        { domain: { ...good(domainWith(false, false, false)), fetchStatus } },
      ]) {
        expect(factsOf({ ...GOOD, ...change }).last.hasBranding).toBe(false);
      }
    }
  });
});

it("does not take a missing value for a refusal", () => {
  const access = accessOf(factsOf({ ...GOOD, administration: good(administrationWith()) }));
  expect(access).toEqual({
    view: "shown",
    canEdit: true,
    canReset: true,
    note: "noAccess",
    gate: { publish: "noAccess", reset: "noAccess" },
  });
});
