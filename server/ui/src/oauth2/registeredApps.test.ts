import { expect, it } from "vitest";
import type { Grant, GrantPage } from "@/api/dynamicRegistration";
import { appsIn, isConsistent } from "./registeredApps";

const uuid = (number: number) => `11000000-0000-4000-8000-${String(number).padStart(12, "0")}`;
const now = 1_800_000_000;

const grant = (number: number, app: number, name: string, more: Partial<Grant> = {}): Grant => ({
  grant: uuid(number),
  registration: uuid(app),
  person: uuid(name.length),
  person_name: `${name}@example.com`,
  scopes: ["openid"],
  resources: [],
  state: "active",
  authorised_at: now,
  issued_at: now,
  ...more,
});

const page = (
  grants: Grant[],
  counts: [app: number, grants: number, people: number][],
  next: GrantPage["next"] = null,
): GrantPage => ({
  replica: uuid(900),
  observed_at: now,
  partial: false,
  registrations: counts.map(([app, count, people]) => ({
    registration: uuid(app),
    grants: count,
    people,
    can_revoke: false,
  })),
  grants,
  next,
});

it("puts the approvals of an app together, and the newest app first", () => {
  const apps = appsIn([
    page(
      [
        grant(101, 1, "carol", { state: "revoked", authorised_at: now - 10 }),
        grant(102, 1, "carol", { state: "pending", authorised_at: now - 20 }),
        grant(103, 1, "dave", { state: "blocked", authorised_at: now - 30 }),
        grant(104, 2, "dave", { unverified_label: "Calendar" }),
      ],
      [
        [1, 3, 2],
        [2, 1, 1],
      ],
    ),
  ]);
  expect(apps).toEqual([
    {
      id: uuid(2),
      name: "Calendar",
      people: ["dave"],
      peopleCount: 1,
      summary: { state: "active", approvedAt: now },
    },
    {
      id: uuid(1),
      name: null,
      people: ["carol", "dave"],
      peopleCount: 2,
      summary: { state: "pending", approvedAt: now - 10 },
    },
  ]);
});

it("keeps the order of the server, and says nothing about what is not loaded yet", () => {
  const first = grant(101, 1, "carol", { authorised_at: now - 10 });
  const apps = appsIn([
    page(
      [first],
      [
        [1, 3, 3],
        [2, 1, 1],
      ],
      { registration: first.registration, person: first.person, grant: first.grant },
    ),
  ]);
  expect(apps).toEqual([
    { id: uuid(1), name: null, people: ["carol"], peopleCount: 3, summary: null },
  ]);
});

it("counts an approval once if it moved to the next page meanwhile", () => {
  const first = grant(101, 1, "carol", { authorised_at: now - 10 });
  const next = { registration: first.registration, person: first.person, grant: first.grant };
  const counts: [number, number, number][] = [
    [1, 1, 1],
    [2, 1, 1],
  ];
  const apps = appsIn([
    page([first], counts, next),
    page([{ ...first, state: "blocked" }, grant(102, 2, "dave")], counts),
  ]);
  expect(apps.map(({ id, summary }) => [id, summary?.state])).toEqual([
    [uuid(1), "blocked"],
    [uuid(2), "active"],
  ]);
});

it("notices that pages are not parts of one answer", () => {
  const counts: Parameters<typeof page>[1] = [[1, 2, 1]];
  const first = page([grant(1, 1, "carol")], counts);
  expect(isConsistent([])).toBe(true);
  expect(isConsistent([first, page([grant(2, 1, "carol")], counts)])).toBe(true);
  expect(isConsistent([first, page([grant(2, 1, "carol")], [[1, 3, 1]])])).toBe(false);
  // The user can't see the name any more.
  const unnamed = grant(2, 1, "carol", { person_name: null });
  expect(isConsistent([first, page([unnamed], counts)])).toBe(false);
});
