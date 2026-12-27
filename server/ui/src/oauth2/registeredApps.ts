import type { Grant, GrantPage } from "@/api/dynamicRegistration";
import { shortName } from "@/api/entry";

type GrantState = Grant["state"];

/** An app that connected itself, from what the user can see of it. */
export interface ConnectedApp {
  id: string;
  /** What the app calls itself, which nobody checked. */
  name: string | null;
  /** The names of some of the people who approved it. */
  people: string[];
  peopleCount: number;
  /** Null until all approvals of the app are loaded. */
  summary: {
    /** The most useful of its states. */
    state: GrantState;
    approvedAt: number;
  } | null;
}

/** A username without the domain, or the UUID if the user can only see that. */
export const personName = ({ person, person_name: name }: Grant): string =>
  name ? shortName(name) : person;

export const nameOf = (grants: Grant[]): string | null =>
  grants.find(({ unverified_label: label }) => label)?.unverified_label ?? null;

const STATES: GrantState[] = ["active", "pending", "blocked", "expired", "revoked"];

/** Whether an approval still counts, even if the app can't use it at the moment. */
export const isOpen = ({ state }: Pick<Grant, "state">): boolean =>
  state === "active" || state === "pending" || state === "blocked";

const latest = (grants: Grant[]): number =>
  Math.max(...grants.map(({ authorised_at: time }) => time));

const countDistinct = (values: unknown[]): number =>
  new Set(values.map((value) => JSON.stringify(value))).size;

/**
 * Whether these pages are parts of one answer. Each has a summary of the whole, and calls a person
 * the same, unless the user can't see the name any more.
 */
export function isConsistent(pages: GrantPage[]): boolean {
  const grants = pages.flatMap((page) => page.grants);
  return (
    countDistinct(pages.map(({ registrations }) => registrations)) <= 1 &&
    countDistinct(grants.map((grant) => [grant.person, personName(grant)])) ===
      countDistinct(grants.map(({ person }) => person))
  );
}

/** The apps in some pages of approvals. The newest are first if this is everything. */
export function appsIn(pages: GrantPage[]): ConnectedApp[] {
  // Something can have changed between two pages.
  const grants = new Map(pages.flatMap((page) => page.grants).map((grant) => [grant.grant, grant]));
  const summaries = new Map(
    pages.flatMap(({ registrations }) => registrations).map((app) => [app.registration, app]),
  );
  const apps = [...Map.groupBy(grants.values(), ({ registration }) => registration)].map(
    ([id, own]): ConnectedApp => {
      const people = new Map(own.map((grant) => [grant.person, personName(grant)]));
      const expected = summaries.get(id);
      const isComplete = own.length >= (expected?.grants ?? 0);
      const state = STATES.find((name) => own.some((grant) => grant.state === name));
      return {
        id,
        name: nameOf(own),
        people: [...people.values()].toSorted((a, b) => a.localeCompare(b)),
        peopleCount: Math.max(people.size, expected?.people ?? 0),
        summary: isComplete && state ? { state, approvedAt: latest(own) } : null,
      };
    },
  );
  // Later pages would otherwise change the order of what the user has seen.
  return pages.length === 1 && pages[0]?.next === null
    ? apps.toSorted((a, b) => (b.summary?.approvedAt ?? 0) - (a.summary?.approvedAt ?? 0))
    : apps;
}
