import { expect, it, vi } from "vitest";
import type { Grant, GrantPage, getRegistrationGrants } from "@/api/dynamicRegistration";
import { RegistrationReviewChanged, reviewRegistrationGrants } from "./registrationReview";

const uuid = (suffix: string) => `11000000-0000-4000-8000-${suffix.padStart(12, "0")}`;
const resource = uuid("1");
const registration = uuid("2");
const replica = uuid("3");
const person = uuid("4");
const otherPerson = uuid("5");
const now = 1_800_000_000;
const controller = new AbortController();

function grant(id: string, state: Grant["state"], holder = person): Grant {
  return {
    grant: uuid(id),
    registration,
    person: holder,
    scopes: ["openid"],
    resources: [],
    state,
    authorised_at: now - 50,
    issued_at: now - 40,
  };
}

const active = grant("103", "active");
const expired = grant("104", "expired");
const blocked = grant("101", "blocked", otherPerson);
const revoked = grant("102", "revoked", otherPerson);
const next = { registration, person, grant: expired.grant };
const summary = { registration, people: 2, grants: 4, can_revoke: true };
const firstPage: GrantPage = {
  replica,
  observed_at: now,
  partial: true,
  registrations: [summary],
  grants: [active, expired],
  next,
};
const secondPage: GrantPage = {
  ...firstPage,
  observed_at: now + 1,
  grants: [blocked, revoked],
  next: null,
};

it("freezes only open grants after reading a complete registration with resource-wide partial visibility", async () => {
  const getGrants = vi
    .fn<typeof getRegistrationGrants>()
    .mockResolvedValueOnce(firstPage)
    .mockResolvedValueOnce(secondPage);
  const review = await reviewRegistrationGrants(
    getGrants,
    resource,
    registration,
    controller.signal,
  );
  const filters = { registration, person: null, include_inactive: true, limit: 100 };
  expect(getGrants.mock.calls).toEqual([
    [resource, { ...filters, after: null }, controller.signal],
    [resource, { ...filters, after: next }, controller.signal],
  ]);
  expect(review).toMatchObject({
    grants: [active, expired, blocked, revoked],
    open: [active, blocked],
    reviewed: [blocked.grant, active.grant],
    people: 2,
    observedAt: now + 1,
    partial: true,
    canRevoke: true,
  });
  expect(Object.isFrozen(review.reviewed)).toBe(true);
});

it.each<[string, GrantPage]>([
  [
    "a changed authority hint",
    { ...secondPage, registrations: [{ ...summary, can_revoke: false }] },
  ],
  ["a short terminal page", { ...secondPage, grants: [blocked] }],
  [
    "a different distinct holder count with the same number of grants",
    {
      ...secondPage,
      grants: [
        { ...blocked, person },
        { ...revoked, person },
      ],
    },
  ],
])("discards the review after %s", async (_name, page) => {
  const getGrants = vi
    .fn<typeof getRegistrationGrants>()
    .mockResolvedValueOnce(firstPage)
    .mockResolvedValueOnce(page);
  await expect(
    reviewRegistrationGrants(getGrants, resource, registration, controller.signal),
  ).rejects.toBeInstanceOf(RegistrationReviewChanged);
});
