import type { Request, Route } from "@playwright/test";
import * as v from "valibot";
import type { AllowedDomainsBlock, AllowedDomainsReview } from "../../src/api/scimOutbound.ts";

type Handler = (route: Route) => Promise<void>;
type Json = (body: unknown, status?: number) => Handler;

const id = (number: number) => `55555555-0000-4000-8000-${String(number).padStart(12, "0")}`;
const ACTOR = "11111111-2222-4333-8444-555555555555";

export type MockSource = { Person: string } | { Group: string };
export interface MockRule {
  name?: string;
  sources: MockSource[];
  primary: { Template: string };
  aliases: Record<
    string,
    { value: { Template: string }; required: boolean; sources: MockSource[] | null }
  >;
  display_mapping: { Template: string } | null;
  display_ownership: string;
  display_name: boolean;
  retired: boolean;
}
interface MockHealth {
  seen_at: number | null;
  completed_at: number | null;
  held: number;
  unresolved: number;
  suspension_due_since: number | null;
  failure: { reason: string; since: number; quarantined_until: number | null } | null;
  recovery_required: boolean;
  drained: boolean;
}
export interface MockDestination {
  destination: string;
  name: string | null;
  revision: string;
  endpoint: string;
  policy: unknown;
  enabled: boolean;
  paused: boolean;
  configured: boolean;
  tested: { at: number; verified: boolean } | null;
  designation: { replica: string; generation: string } | null;
  isActive: boolean;
  /** The generation that a restore has ended. */
  restored?: string;
  /** What the rules now make of a username that an account no longer gets. */
  renamed?: string;
  /** What doesn't keep the accounts from working. */
  warnings?: string[];
  health: MockHealth | null;
  outstanding: number;
  rules: Record<string, MockRule>;
  /** The people whose accounts wait for somebody. */
  held: {
    person: string | null;
    /** Null if nobody has the account. */
    rule: string | null;
    /** Null if the user can't see everything that it depends on. */
    issues: string[] | null;
    action?: string;
    failed?: "unknown" | { refused: number };
  }[];
  /** How many more wait, of people that the user can't see. */
  hiddenHeld: number;
  /** Why there is no list of them. */
  notListed?: "not_reported" | "too_many";
  /** The people who should have lost their account. */
  overdue: { person: string; rule: string }[];
  /** The accounts that nobody is linked to. */
  unlinked: string[];
}

export const THIS_SERVER = id(1);
export const OTHER_SERVER = id(2);

/** A moment of the past, in seconds. */
export const secondsAgo = (seconds: number) => Math.floor(Date.now() / 1000) - seconds;

export const HEALTHY = (): MockHealth => ({
  seen_at: secondsAgo(30),
  completed_at: secondsAgo(30),
  held: 0,
  unresolved: 0,
  suspension_due_since: null,
  failure: null,
  recovery_required: false,
  drained: false,
});

export const PLAIN = {
  username_format: "unrestricted",
  allowed_domains: [],
  email_mode: "contacts",
  one_per_person_per_domain: false,
};
export const MANAGED = {
  username_format: "email",
  allowed_domains: ["example.com", "example.org"],
  email_mode: "managed_aliases",
  one_per_person_per_domain: true,
};

export const rule = (more: Partial<MockRule>): MockRule => ({
  sources: [],
  primary: { Template: "{name}" },
  aliases: {},
  display_mapping: null,
  display_ownership: "Authoritative",
  display_name: true,
  retired: false,
  ...more,
});

/** A destination that is turned on, and works. */
export const destination = (
  number: number,
  name: string,
  more: Partial<MockDestination> = {},
): MockDestination => ({
  destination: id(number),
  name,
  revision: id(number + 100),
  endpoint: `https://${name.toLowerCase()}.example.com/scim/v2`,
  policy: PLAIN,
  enabled: true,
  paused: false,
  configured: true,
  tested: { at: secondsAgo(3600), verified: true },
  designation: { replica: THIS_SERVER, generation: id(number + 200) },
  isActive: true,
  health: HEALTHY(),
  outstanding: 0,
  rules: {},
  held: [],
  hiddenHeld: 0,
  overdue: [],
  unlinked: [],
  ...more,
});

/** The same for one that was just created. */
export const NEW: Partial<MockDestination> = {
  enabled: false,
  configured: false,
  tested: null,
  designation: null,
  isActive: false,
  health: null,
};

const NOBODY = {
  configure: false,
  allowed_domains: false,
  enable: false,
  endpoint: false,
  group: false,
  routing: false,
  display: false,
  designate: false,
  credential: false,
  rules: false,
  assign: false,
  retry: false,
};
const EVERYTHING: typeof NOBODY = {
  configure: true,
  allowed_domains: true,
  enable: true,
  endpoint: true,
  group: true,
  routing: true,
  display: true,
  designate: true,
  credential: true,
  rules: true,
  assign: true,
  retry: true,
};

const Rules = v.record(
  v.string(),
  v.custom<MockRule>((value) => typeof value === "object"),
);
const Proposal = v.strictObject({
  revision: v.string(),
  rules: Rules,
  loss_threshold: v.null(),
});
const DomainsChange = v.strictObject({
  revision: v.string(),
  allowed_domains: v.array(v.string()),
});
const DomainPolicy = v.looseObject({ allowed_domains: v.array(v.string()) });
const Command = v.record(v.string(), v.looseObject({ revision: v.optional(v.string()) }));
const Mutation = v.strictObject({ destination: v.optional(v.string()), command: Command });

const activationOf = ({ designation, isActive }: MockDestination, server: string) =>
  designation?.replica !== server ? "not_designated" : isActive ? "active" : "inactive";

/** Outbound SCIM as kanidmd answers it. */
export class MockProvisioning {
  /** Whether this server has a list of destinations. */
  administration: { view: boolean; create: boolean } | undefined;
  destinations: MockDestination[] = [];
  /** The active accounts of a rule, if they are not those of the people that it covers. */
  stillActive: Record<string, number> = {};
  /** The server that answers. Several can be behind one address. */
  server = THIS_SERVER;
  /** What the user can do once editing is unlocked. */
  access = { ...EVERYTHING };
  /** The user can't see everybody that the rules are about. */
  hasHidden = false;
  domainAssignments: AllowedDomainsReview["assignments"] = [];
  blockedDomainRemovals: AllowedDomainsReview["blocked_removals"] = {};
  /** Why the server can't say what a list of domains changes. */
  domainsBlock: AllowedDomainsBlock | null = null;
  /** Every request for a change, in order. */
  readonly commands: unknown[] = [];
  /** Every other request, in order. */
  readonly queries: unknown[] = [];
  /** These answer the next requests for changes, before the behaviour below. */
  readonly answers: Handler[] = [];
  /** This answers every request of this kind, such as `status`. */
  readonly queryAnswers: Record<string, Handler> = {};
  readonly #json: Json;
  readonly #membersOf: (group: string) => string[];
  #revisions = 0;

  constructor(json: Json, membersOf: (group: string) => string[]) {
    this.#json = json;
    this.#membersOf = membersOf;
  }

  administer(...destinations: MockDestination[]): void {
    this.administration = { view: true, create: true };
    this.destinations = structuredClone(destinations);
  }

  /** The destination with this name. */
  get(name: string): MockDestination {
    const found = this.destinations.find((other) => other.name === name);
    if (!found) {
      throw new Error(`There is no ${name}`);
    }
    return found;
  }

  handle(request: Request, isUnlocked: boolean): Handler | null {
    const { pathname } = new URL(request.url());
    if (pathname === "/v1/scim_outbound") {
      return request.method() === "GET"
        ? this.#list()
        : this.#change(v.parse(Mutation, request.postDataJSON()), isUnlocked);
    }
    const [, uuid] = /^\/v1\/scim_outbound\/([^/]+)\/_query$/.exec(pathname) ?? [];
    if (!uuid) {
      return null;
    }
    const query: unknown = request.postDataJSON();
    this.queries.push(query);
    const kind = typeof query === "string" ? query : Object.keys(query ?? {})[0];
    const found = this.destinations.find((other) => other.destination === uuid);
    const answer = this.queryAnswers[kind ?? ""];
    if (answer) {
      return answer;
    }
    return found
      ? this.#query(found, kind, query, isUnlocked)
      : this.#json("nomatchingentries", 404);
  }

  #list(): Handler {
    return (
      this.queryAnswers["list"] ??
      this.#json({
        destinations: this.destinations.map((found) => ({
          destination: found.destination,
          name: found.name,
          revision: found.revision,
          enabled: found.enabled,
          paused: found.paused,
          endpoint: found.endpoint,
          designation: found.designation,
          local_activation: activationOf(found, this.server),
          health: found.health,
        })),
      })
    );
  }

  #query(
    found: MockDestination,
    kind: string | undefined,
    query: unknown,
    isUnlocked: boolean,
  ): Handler {
    switch (kind) {
      case "status":
        return this.#json({ status: this.#status(found, isUnlocked) });
      case "details":
        return this.#json({ details: this.hasHidden ? null : details(found) });
      case "preview_enable":
        return this.#json({
          enable_preview: isUnlocked && !this.hasHidden ? this.#previewEnable(found) : null,
        });
      case "preview": {
        const { preview } = v.parse(v.strictObject({ preview: Proposal }), query);
        if (!isUnlocked || this.hasHidden) {
          return this.#json("accessdenied", 403);
        }
        const review = this.#review(found, preview);
        return review
          ? this.#json({ impact: { review, confirmation_required: review.losses.length > 0 } })
          : this.#json("invalidstate", 409);
      }
      case "preview_allowed_domains": {
        if (!isUnlocked || !this.access.allowed_domains || this.hasHidden) {
          return this.#json("accessdenied", 403);
        }
        const { preview_allowed_domains: change } = v.parse(
          v.strictObject({ preview_allowed_domains: DomainsChange }),
          query,
        );
        const review = this.#domainReview(found, change);
        if (review && this.domainsBlock) {
          return this.#json({ allowed_domains_blocked: this.domainsBlock });
        }
        return review
          ? this.#json({ allowed_domains_preview: review })
          : this.#json("invalidstate", 409);
      }
      case "explain": {
        const { explain } = v.parse(
          v.strictObject({ explain: v.strictObject({ person: v.string() }) }),
          query,
        );
        return this.#json({
          explanation: this.hasHidden ? null : this.#explain(found, explain.person),
        });
      }
      default:
        throw new Error(`Unexpected query ${kind}`);
    }
  }

  #status(found: MockDestination, isUnlocked: boolean) {
    const {
      designation,
      isActive: _isActive,
      tested,
      held: _held,
      hiddenHeld: _hiddenHeld,
      notListed: _notListed,
      overdue,
      unlinked: _,
      ...shown
    } = found;
    const access = isUnlocked ? this.access : NOBODY;
    const accounts = Object.entries(found.rules).map(
      ([uuid, other]) => [uuid, [...this.#covered(other).keys()]] as const,
    );
    const hasAccounts = found.health?.completed_at != null;
    return {
      ...shown,
      designation,
      local_activation: activationOf(found, this.server),
      active_people: hasAccounts ? new Set(accounts.flatMap(([, people]) => people)).size : 0,
      active_accounts: this.hasHidden
        ? null
        : Object.fromEntries(
            accounts.map(([uuid, people]) => [
              uuid,
              this.stillActive[uuid] ?? (hasAccounts ? people.length : 0),
            ]),
          ),
      ...(access.designate && { local_replica: this.server }),
      last_credential_test: tested,
      loss_threshold: 0,
      pending_suspensions: overdue.length,
      access,
      ...(this.hasHidden && { rules: null, policy: null }),
    };
  }

  /** Who a rule covers, and through what. */
  #covered({ sources, retired }: MockRule): Map<string, MockSource[]> {
    const people = new Map<string, MockSource[]>();
    for (const source of retired ? [] : sources) {
      const covered = "Person" in source ? [source.Person] : this.#membersOf(source.Group);
      for (const person of covered) {
        people.set(person, [...(people.get(person) ?? []), source]);
      }
    }
    return people;
  }

  #review(found: MockDestination, proposal: v.InferOutput<typeof Proposal>) {
    const isSame = ([uuid, next]: [string, MockRule]) =>
      JSON.stringify(found.rules[uuid]) === JSON.stringify(next);
    if (proposal.revision !== found.revision || Object.entries(proposal.rules).some(isSame)) {
      return null;
    }
    const compare = (from: Record<string, MockRule>, to: Record<string, MockRule>) =>
      Object.keys(proposal.rules).flatMap((uuid) => {
        const kept = to[uuid] ? this.#covered(to[uuid]) : new Map();
        return [...(from[uuid] ? this.#covered(from[uuid]).keys() : [])]
          .filter((person) => !kept.has(person))
          .map((person) => assignment(person, uuid));
      });
    return {
      actor: ACTOR,
      destination: found.destination,
      proposal,
      losses: compare(found.rules, proposal.rules),
      additions: compare(proposal.rules, found.rules),
      previous_threshold: 0,
    };
  }

  #domainReview(
    found: MockDestination,
    change: AllowedDomainsReview["change"],
  ): AllowedDomainsReview | null {
    if (change.revision !== found.revision) {
      return null;
    }
    const { allowed_domains: previous_domains } = v.parse(DomainPolicy, found.policy);
    return {
      actor: ACTOR,
      destination: found.destination,
      // The server has them in a set.
      change: { ...change, allowed_domains: change.allowed_domains.toSorted() },
      previous_domains,
      blocked_removals: this.blockedDomainRemovals,
      assignments: this.domainAssignments,
      evidence: "synthetic-domain-review",
    };
  }

  #previewEnable(found: MockDestination) {
    const accounts = Object.entries(found.rules).flatMap(([uuid, other]) =>
      [...this.#covered(other).keys()].map((person) => ({
        ...assignment(person, uuid),
        issues: found.held.find((one) => one.person === person)?.issues ?? [],
      })),
    );
    return { revision: found.revision, accounts };
  }

  #explain(found: MockDestination, person: string) {
    return Object.entries(found.rules).map(([uuid, other]) => {
      const paths = this.#covered(other).get(person) ?? [];
      const held = found.held.find((one) => one.person === person && one.rule === uuid);
      const isKnown = paths.length > 0 && found.health?.completed_at != null;
      // It answers without reading the application, so it can't rule out other claims.
      const issues = [
        // Only the report of the server that sends the changes has this.
        ...(held?.issues ?? []).filter((issue) => issue !== "MissingLinkedUser"),
        ...(paths.length > 0 ? ["UnknownClaims"] : []),
        ...(isKnown ? [] : ["IncompleteProvider"]),
      ];
      return {
        rule: uuid,
        assignment: assignment(person, uuid).assignment,
        eligibility: paths.length > 0 ? "Assigned" : "ConfirmedRemoval",
        paths,
        action: held?.action ?? (isKnown && !held ? "NoChange" : "Hold"),
        issues,
        warnings: found.warnings ?? [],
        primary_difference: found.renamed ?? null,
        observed_at: found.health?.completed_at ?? null,
        outstanding: false,
      };
    });
  }

  #change(
    { destination: uuid, command }: v.InferOutput<typeof Mutation>,
    isUnlocked: boolean,
  ): Handler {
    this.commands.push(command);
    const answer = this.answers.shift();
    if (answer) {
      return answer;
    }
    if (!isUnlocked) {
      return this.#json("accessdenied", 403);
    }
    const [first] = Object.entries(command);
    if (!first) {
      throw new Error("Expected a command");
    }
    const [name, body] = first;
    if (name === "create") {
      const created = v.parse(
        v.strictObject({
          name: v.string(),
          endpoint: v.string(),
          policy: v.custom<object>((value) => typeof value === "object"),
        }),
        body,
      );
      this.destinations.push(
        destination(50 + this.destinations.length, created.name, { ...NEW, ...created }),
      );
      return this.#applied(this.get(created.name));
    }
    const found = this.destinations.find((other) => other.destination === uuid);
    if (!found) {
      return this.#json("nomatchingentries", 404);
    }
    const { revision = found.revision, generation = found.designation?.generation } = body;
    if (revision !== found.revision || generation !== found.designation?.generation) {
      return this.#json("invalidstate", 409);
    }
    return this.#run(found, name, body);
  }

  #run(found: MockDestination, name: string, body: Record<string, unknown>): Handler {
    const off = { enabled: false, paused: false };
    const text = (key: string) => v.parse(v.string(), body[key]);
    switch (name) {
      case "rename_destination":
        return this.#applied(found, { name: text("name") || null });
      case "endpoint":
        return this.#applied(found, {
          ...off,
          endpoint: text("endpoint"),
          configured: false,
          tested: null,
          designation: null,
          isActive: false,
        });
      case "set_credential":
        expectToken(text("token"));
        return this.#applied(found, { configured: true, tested: null });
      case "clear_credential":
        return this.#applied(found, { ...off, configured: false, tested: null });
      case "designate":
        return this.#applied(found, {
          designation: { replica: text("replica"), generation: id(900 + this.#revisions) },
          isActive: false,
          health: found.health && { ...found.health, drained: false },
        });
      case "enable":
        return this.#applied(found, { enabled: true, health: HEALTHY() });
      case "pause":
        return this.#applied(found, { paused: true });
      case "resume":
        return this.#applied(found, { paused: false });
      case "apply_allowed_domains": {
        if (!this.access.allowed_domains || this.hasHidden) {
          return this.#json("accessdenied", 403);
        }
        const submitted = body["review"];
        const { change } = v.parse(v.looseObject({ change: DomainsChange }), submitted);
        const review = this.#domainReview(found, change);
        if (
          !review ||
          this.domainsBlock ||
          Object.keys(review.blocked_removals).length > 0 ||
          JSON.stringify(review) !== JSON.stringify(submitted)
        ) {
          return this.#json("invalidstate", 409);
        }
        const policy = v.parse(DomainPolicy, found.policy);
        return this.#applied(found, {
          policy: { ...policy, allowed_domains: review.change.allowed_domains },
        });
      }
      case "apply": {
        const { proposal, confirmation } = v.parse(
          v.strictObject({ proposal: Proposal, confirmation: v.unknown() }),
          body,
        );
        const review = this.#review(found, proposal);
        return review && JSON.stringify(review) === JSON.stringify(confirmation)
          ? this.#applied(found, { rules: { ...found.rules, ...proposal.rules } })
          : this.#json("invalidstate", 409);
      }
      case "reapprove":
        // The server never approves a retired rule.
        return found.rules[text("rule")]?.retired === false
          ? this.#applied(found)
          : this.#json("invalidstate", 409);
      case "activate":
        v.parse(v.literal(true), body["previous_writer_isolated"]);
        if (found.restored && found.restored === found.designation?.generation) {
          return this.#json({ writer_blocked: "retired" });
        }
        found.isActive = true;
        return this.#json("activated");
      case "deactivate":
        found.isActive = false;
        return this.#json("deactivated");
      case "drain":
        found.isActive = false;
        found.health = { ...HEALTHY(), drained: true };
        return this.#json("drained");
      case "test_credential":
        found.tested = { at: secondsAgo(0), verified: true };
        return this.#json("credential_verified");
      case "retry":
        found.held = found.held.filter(({ person }) => person !== body["person"]);
        found.health = { ...HEALTHY(), held: found.held.length };
        return this.#json("reconciled");
      case "review_recovery": {
        const review = {
          destination: found.destination,
          revision: found.revision,
          generation: found.designation?.generation,
          evidence: "synthetic-evidence",
          unresolved: found.unlinked.length,
        };
        return this.#json({ recovery_review: found.health?.recovery_required ? review : null });
      }
      case "finish_recovery":
        found.health = HEALTHY();
        return this.#json("recovery_finished");
      default:
        throw new Error(`Unexpected command ${name}`);
    }
  }

  #applied(found: MockDestination, change: Partial<MockDestination> = {}): Handler {
    this.#revisions += 1;
    Object.assign(found, change, { revision: id(1000 + this.#revisions) });
    const { destination: uuid, revision } = found;
    return this.#json({ applied: { destination: uuid, revision } });
  }
}

/** The server gives every pair a UUID. */
function assignment(person: string, uuid: string) {
  const combined = `55555555-0000-4000-9000-${person.slice(-6)}${uuid.slice(-6)}`;
  return { assignment: combined, person, rule: uuid };
}

const details = ({
  revision,
  held,
  hiddenHeld,
  notListed,
  overdue,
  unlinked,
  outstanding,
}: MockDestination) => ({
  revision,
  outstanding: overdue.slice(0, outstanding).map((one) => assignment(one.person, one.rule)),
  pending_suspensions: overdue.map((one) => ({
    ...assignment(one.person, one.rule),
    due_since: null,
  })),
  held: notListed ?? {
    listed: {
      accounts: held.map(({ person, rule: uuid, issues, action, failed }) => ({
        assignment: person && uuid && assignment(person, uuid).assignment,
        person,
        rule: uuid,
        reason: person &&
          issues && {
            issues,
            pending_reinstatement:
              action === "PendingReinstatement" && !issues.includes("MissingLinkedUser"),
            failed_attempt: failed ?? null,
          },
      })),
      hidden: hiddenHeld,
    },
  },
  unresolved: unlinked.map((provider_id, index) => ({
    provider_id,
    external_id: id(700 + index),
    active: true,
  })),
});

function expectToken(token: string): void {
  if (!/^[\x21-\x7e]+$/.test(token)) {
    throw new Error("The server would refuse this token");
  }
}
