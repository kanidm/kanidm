import type { Request, Route } from "@playwright/test";

type Handler = (route: Route) => Promise<void>;
type Json = (body: unknown, status?: number) => Handler;

const HOUR = 3600;
const DAY = 24 * HOUR;
/** One time for everything, because the lists are in order of time. `reset` sets it. */
let start = Date.now();
const now = () => Math.floor(start / 1000);
const time = (seconds: number) => new Date(seconds * 1000).toISOString();
const id = (number: number) => `44444444-0000-4000-8000-${String(number).padStart(12, "0")}`;

/** The login of the browser, and another one of the same account. */
export const HERE = "66666666-7777-4888-9999-aaaaaaaaaaaa";
export const ELSEWHERE = id(2);

/** A login that began this many hours ago. */
export const login = (session_id: string, hours: number, more = {}) => ({
  account_id: "11111111-2222-4333-8444-555555555555",
  session_id,
  issued_at: now() - hours * HOUR,
  state: { expiresat: now() + (8 - hours) * HOUR } as unknown,
  /** Only the server's clock can tell. */
  expired: hours >= 8,
  purpose: "privilegecapable",
  ...more,
});

/** The access of an application, which ends with a login. */
export const application = (number: number, name: string, parent: string | null, more = {}) => ({
  id: id(number),
  parent,
  expires: time(now() + 6 * HOUR) as string | null,
  revoked: null,
  issued_at: time(now()),
  oauth_client: name.toLowerCase(),
  oauth_client_display_name: name as string | undefined,
  ...more,
});

/** The same if it can outlive the login. The person approved it this many days ago. */
export const lasting = (
  number: number,
  name: string,
  parent: string,
  { approved, renewed }: { approved: number; renewed: number },
) =>
  application(number, name, parent, {
    authorised_at: time(now() - approved * DAY),
    issued_at: time(now() - renewed * DAY),
    expires: time(now() + (30 - renewed) * DAY),
  });

/** What is signed in to accounts, as kanidmd answers it. */
export class MockSessions {
  logins: ReturnType<typeof login>[] = [];
  applications: ReturnType<typeof application>[] = [];
  /** The path of every request to end something, in order. */
  readonly ended: string[] = [];
  /** These answer the next requests to end something, before the behaviour below. */
  readonly answers: Handler[] = [];
  /** This answers every request for a list. */
  list: Handler | null = null;
  readonly #json: Json;

  constructor(json: Json) {
    this.#json = json;
    this.reset();
  }

  /** What there is at first, as of this time. */
  reset(at = new Date()): void {
    start = at.getTime();
    this.logins = [login(ELSEWHERE, 5), login(HERE, 1)];
    this.applications = [
      application(11, "Grafana", HERE),
      application(12, "Forgejo", ELSEWHERE),
      lasting(13, "Mail", id(3), { approved: 42, renewed: 0 }),
      lasting(14, "Mail", ELSEWHERE, { approved: 9, renewed: 6 }),
    ];
  }

  /** Answers a request that is about these. Null if this one is not. */
  handle(request: Request, own: string, isUnlocked: boolean): Handler | null {
    const { pathname } = new URL(request.url());
    const [, account, type, session] =
      /^\/v1\/(?:person|account)\/([^/]+)\/(_oauth2_sessions|_user_auth_token)(?:\/([^/]+))?$/.exec(
        pathname,
      ) ?? [];
    if (!type) {
      return null;
    }
    if (request.method() === "GET") {
      const list = type === "_user_auth_token" ? this.logins : this.applications;
      return this.list ?? this.#json(list);
    }
    this.ended.push(pathname);
    const answer = this.answers.shift();
    if (answer) {
      return answer;
    }
    // People can always end their own.
    if (account !== own && !isUnlocked) {
      return this.#json("accessdenied", 403);
    }
    return this.end(session ?? "") ? this.#json(null) : this.#json("nomatchingentries", 404);
  }

  /** End a login or the access of an application. Returns whether it was there. */
  end(session: string): boolean {
    const before = this.logins.length + this.applications.length;
    this.logins = this.logins.filter(({ session_id }) => session_id !== session);
    this.applications = this.applications.filter(
      (other) => other.id !== session && other.parent !== session,
    );
    return this.logins.length + this.applications.length < before;
  }
}
