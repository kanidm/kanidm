import type { Grant, RegistrationCursor, getRegistrationGrants } from "@/api/dynamicRegistration";
import { isOpen } from "./registeredApps";

export const GRANT_PAGE_SIZE = 100;

/** The answers for the pages do not belong together, so they are not a review. */
export class RegistrationReviewChanged extends Error {}

const cursorKey = ({ registration, person, grant }: RegistrationCursor): string =>
  `${registration.toLowerCase()}/${person.toLowerCase()}/${grant.toLowerCase()}`;

/** Read the whole registration, independently of the filters and pages of the list of apps. */
export async function reviewRegistrationGrants(
  getGrants: typeof getRegistrationGrants,
  resource: string,
  registration: string,
  signal: AbortSignal,
) {
  const seen = new Set<string>();
  const people = new Set<string>();
  const grants: Grant[] = [];
  const cursors = new Set<string>();
  let after: RegistrationCursor | null = null;
  let first:
    | {
        replica: string;
        partial: boolean;
        people: number;
        grants: number;
        canRevoke: boolean;
      }
    | undefined;

  for (;;) {
    const page = await getGrants(
      resource,
      { registration, person: null, include_inactive: true, after, limit: GRANT_PAGE_SIZE },
      signal,
    );
    const [summary] = page.registrations;
    if (page.registrations.length > 1 || (summary && summary.registration !== registration)) {
      throw new RegistrationReviewChanged();
    }
    const observation = {
      replica: page.replica,
      partial: page.partial,
      people: summary?.people ?? 0,
      grants: summary?.grants ?? 0,
      canRevoke: summary?.can_revoke === true,
    };
    first ??= observation;
    if (
      first.replica !== observation.replica ||
      first.partial !== observation.partial ||
      first.people !== observation.people ||
      first.grants !== observation.grants ||
      first.canRevoke !== observation.canRevoke
    ) {
      throw new RegistrationReviewChanged();
    }

    for (const row of page.grants) {
      const id = row.grant.toLowerCase();
      if (row.registration !== registration || seen.has(id)) {
        throw new RegistrationReviewChanged();
      }
      seen.add(id);
      people.add(row.person.toLowerCase());
      grants.push(row);
    }

    if (page.next === null) {
      if (seen.size !== first.grants || people.size !== first.people) {
        throw new RegistrationReviewChanged();
      }
      const open = grants.filter(isOpen);
      return {
        grants,
        open,
        reviewed: Object.freeze(open.map(({ grant }) => grant).toSorted()),
        people: new Set(open.map(({ person }) => person.toLowerCase())).size,
        replica: page.replica,
        observedAt: page.observed_at,
        partial: page.partial,
        canRevoke: first.canRevoke,
      };
    }

    const next = cursorKey(page.next);
    const last = page.grants.at(-1);
    if (!last || next !== cursorKey(last) || cursors.has(next) || seen.size >= first.grants) {
      throw new RegistrationReviewChanged();
    }
    cursors.add(next);
    after = page.next;
  }
}

/** Everything about one app at one time. */
export type RegistrationReview = Awaited<ReturnType<typeof reviewRegistrationGrants>>;
