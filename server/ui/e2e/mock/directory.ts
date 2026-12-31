import type { Request, Route } from "@playwright/test";
import * as v from "valibot";
import { CLIENT_ATTRIBUTES, changeClient } from "./clients.ts";
import { MockCustomFields, type MockField } from "./customFields.ts";
import { MockProvisioning } from "./provisioning.ts";
import { createToken, revokeToken } from "./tokens.ts";

type Handler = (route: Route) => Promise<void>;
type Json = (body: unknown, status?: number) => Handler;

export interface MockEntry {
  id: string;
  class: string[];
  name: string;
  displayname?: string;
  /** The IDs of the direct members of a group. */
  member?: string[];
  dynmember?: string[];
  entry_managed_by?: string | null;
  [attribute: string]: unknown;
}

const id = (number: number) => `33333333-0000-4000-8000-${String(number).padStart(12, "0")}`;

export const person = (number: number, name: string, displayname: string, more = {}) => ({
  id: id(number),
  class: ["account", "object", "person"],
  name,
  displayname,
  mail: [{ value: `${name}@example.com`, primary: true }],
  ...more,
});
export const group = (number: number, name: string, more = {}): MockEntry => ({
  id: id(number),
  class: ["group", "object"],
  name,
  ...more,
});

export const CAROL = person(1, "carol", "Carol Jones", { legalname: "Caroline Jones" });
export const DAVE = person(2, "dave", "Dave Smith", { account_expire: "2020-01-01T00:00:00Z" });
export const STAFF = group(11, "staff", {
  description: "Everybody at work",
  entry_managed_by: CAROL.id,
  member: [CAROL.id, DAVE.id],
});
export const ADMINS = group(12, "idm_people_admins", {
  class: ["builtin", "group", "object"],
  description: "Builtin people administrators",
  member: [],
});
export const EVERYBODY = group(13, "idm_all_persons", {
  class: ["builtin", "dyngroup", "group", "object"],
  dynmember: [CAROL.id, DAVE.id],
});

export const serviceAccount = (number: number, name: string, displayname: string, more = {}) => ({
  id: id(number),
  class: ["account", "object", "service_account"],
  name,
  displayname,
  ...more,
});
const apiToken = (number: number, label: string, issuedAt: string, more = {}) => ({
  id: id(number),
  label,
  issuedBy: CAROL.id,
  issuedAt,
  scope: "read_only",
  ...more,
});
export const BACKUP = apiToken(41, "Backup", "2024-01-02T10:00:00Z");
export const DEPLOY = apiToken(42, "Deploy", "2024-03-01T10:00:00.123456789Z", {
  scope: "read_write",
  expires: "2090-02-01T12:00:00Z",
});
export const OLD_SCRIPT = apiToken(43, "Old script", "2019-01-02T10:00:00Z", {
  expires: "2020-01-02T10:00:00Z",
});
export const ROBOT = serviceAccount(21, "robot", "Robot", {
  entry_managed_by: STAFF.id,
  api_token_session: [BACKUP, DEPLOY, OLD_SCRIPT],
});
export const ANONYMOUS = serviceAccount(22, "anonymous", "Anonymous", {
  class: ["account", "builtin", "object", "service_account"],
});

const clientKey = (keyId: string, usage: string, more = {}) => ({
  keyId,
  usage,
  status: "valid",
  validFrom: "1970-01-01T00:00:00Z",
  ...more,
});
/** An OAuth2 client on a server, which nobody can sign in to yet. */
export const client = (number: number, name: string, displayname: string, more = {}) => ({
  id: id(number),
  class: ["account", "oauth2_resource_server", "oauth2_resource_server_basic", "object"],
  name,
  displayname,
  oauth2_rs_origin_landing: `https://${name}.example/`,
  key_internal_data: [clientKey("aaaa1111", "jws_es256"), clientKey("bbbb2222", "jwe_a256gcm")],
  ...more,
});
export const WIKI = client(31, "wiki", "Team Wiki", {
  oauth2_rs_origin: ["https://wiki.example/callback"],
  oauth2_rs_scope_map: [{ group: STAFF.id, scopes: ["openid", "profile", "wiki:read"] }],
  oauth2_rs_sup_scope_map: [{ group: ADMINS.id, scopes: ["admin"] }],
  oauth2_rs_claim_map: [{ group: STAFF.id, claim: "role", joinChar: ";", values: ["editor"] }],
  oauth2_rs_basic_secret: "synthetic-secret-1",
});
export const NOTES = client(32, "notes", "Notes", {
  class: ["account", "oauth2_resource_server", "oauth2_resource_server_public", "object"],
});

/** A custom field that nobody can use yet, as the command line tool adds it. */
export const customField = (number: number, name: string, more: Partial<MockField> = {}) => ({
  name,
  uuid: id(number),
  label: null,
  group: null,
  own: "hidden" as const,
  others: [],
  ...more,
});
export const BADGE = customField(51, "ext_badge", { label: "Work pass", group: STAFF.id });
export const DIET = customField(52, "ext_diet", {
  label: "Dietary needs",
  group: STAFF.id,
  own: "changeable",
});
export const EYE_COLOUR = customField(53, "ext_eye_colour", {
  others: ["example_person_eye_colour", "example_optician"],
});
export const JOB_TITLE = customField(54, "ext_job_title", {
  label: "Job title",
  group: STAFF.id,
  own: "shown",
});

const READABLE = [
  ...CLIENT_ATTRIBUTES,
  "account_expire",
  "account_valid_from",
  "api_token_session",
  "class",
  "description",
  "directmemberof",
  "displayname",
  "dynmember",
  "entry_managed_by",
  "legalname",
  "mail",
  "member",
  "name",
  "oauth2_session",
  "passkeys",
  "spn",
  "uuid",
];
const REFERENCES = ["member", "dynmember", "directmemberof"];
/** These have a group in every value. */
const GROUP_MAPS = ["oauth2_rs_scope_map", "oauth2_rs_sup_scope_map", "oauth2_rs_claim_map"];
const GROUP_MAP = v.array(v.looseObject({ group: v.string() }));
const TYPES = {
  person: "person",
  group: "group",
  oauth2service: "oauth2_resource_server",
  serviceaccount: "service_account",
};
/** What can change of an entry that is built in, if the user can change it at all. */
const BUILT_IN_GROUP = ["member"];
const BUILT_IN_ACCOUNT = ["account_expire", "account_valid_from", "api_token_session", "mail"];
const NAMES = v.array(v.string());
/** The settings of the whole server. Most people can't see them. */
export const DOMAIN: MockEntry = {
  id: "00000000-0000-0000-0000-ffffff000025",
  class: ["domain_info", "object", "system"],
  name: "domain_local",
};
const ATTRIBUTES = v.looseObject({});

/** People, groups, OAuth2 clients and service accounts as kanidmd answers them, for the filters that the client uses. */
export class MockDirectory {
  administration = {
    person: { view: false, create: false },
    group: { view: false, create: false },
    oauth2_client: { view: false, create: false },
    service_account: { view: false, create: false },
  };
  /** The same for the settings of the whole server. */
  canViewSettings = false;
  entries: MockEntry[] = structuredClone([
    CAROL,
    DAVE,
    STAFF,
    ADMINS,
    EVERYBODY,
    ROBOT,
    ANONYMOUS,
    WIKI,
    NOTES,
  ]);
  /** What the user can read. */
  readable = READABLE;
  /** What the user can change once editing is unlocked, for an entry that isn't built in. */
  changeable = [...READABLE, "key_action_rotate", "key_action_revoke"];
  /** The same for what the user can remove but not add. */
  removable: string[] = [];
  canDelete = true;
  /** The method, path and body of every request for a change, in order. */
  readonly changes: [string, string, unknown][] = [];
  /** The filter of every request for a list, in order. */
  readonly filters: string[] = [];
  /** These answer the next requests for changes, before the behaviour below. */
  readonly answers: Handler[] = [];
  /** This answers every request for a list. */
  list: Handler | null = null;
  /** The most entries that the server searches for one request. */
  limit = 1024;
  /** This answers every request for the secret of an OAuth2 client. */
  secret: Handler | null = null;
  readonly customFields: MockCustomFields;
  readonly provisioning: MockProvisioning;
  readonly #json: Json;
  #tokens = 0;

  constructor(json: Json) {
    this.#json = json;
    this.customFields = new MockCustomFields(json, (uuid) => this.#find(uuid)?.name, [
      BADGE,
      DIET,
      EYE_COLOUR,
      JOB_TITLE,
    ]);
    this.provisioning = new MockProvisioning(json, (uuid) => {
      const { member = [], dynmember = [] } = this.#find(uuid) ?? {};
      return [...member, ...dynmember];
    });
  }

  /** Let the user see and create every type of entry. */
  administer(): void {
    const all = { view: true, create: true };
    this.administration = { person: all, group: all, oauth2_client: all, service_account: all };
  }

  /** Answers a request that is about these entries. Null if this one is not. */
  handle(request: Request, isUnlocked: boolean): Handler | null {
    const url = new URL(request.url());
    const { pathname } = url;
    const method = request.method();
    if (pathname === "/v1/self/_administration") {
      const custom_field = this.customFields.administration;
      const scim_outbound = this.provisioning.administration;
      const domain = { view: this.canViewSettings, create: false };
      return this.#json({ ...this.administration, custom_field, scim_outbound, domain });
    }
    if (pathname.startsWith("/v1/scim_outbound")) {
      return this.provisioning.handle(request, isUnlocked);
    }
    const [, type, key] =
      /^\/scim\/v1\/(Person|Group|OAuth2Service|ServiceAccount|Entry)(?:\/([^/]+))?$/.exec(
        pathname,
      ) ?? [];
    const [, application, path] =
      /^\/v1\/oauth2\/(33333333-[^/]+)\/(.+)$/.exec(pathname)?.map(decodeURIComponent) ?? [];
    const [, target] = /^\/v1\/group\/([^/]+)\/_attr\/member$/.exec(pathname) ?? [];
    const [, account] =
      /^\/v1\/person\/([^/]+)\/_credential\/_update_intent\//.exec(pathname) ?? [];
    const [, owner, token] =
      /^\/v1\/service_account\/([^/]+)\/_api_token(?:\/([^/]+))?$/.exec(pathname) ?? [];
    const [isCustomField, customFieldName] =
      /^\/scim\/v1\/PersonField(?:\/([^/]+))?$/.exec(pathname) ?? [];
    if (!type && !target && !account && !application && !owner && !isCustomField) {
      return null;
    }
    if (method === "GET" && isCustomField) {
      return customFieldName ? null : this.customFields.get(this.readable);
    }
    if (method === "GET" && application) {
      // The image, which the browser requests.
      return path === "_basic_secret"
        ? (this.secret ?? this.#json(this.#find(application)?.["oauth2_rs_basic_secret"] ?? null))
        : null;
    }
    if (method === "GET" && type) {
      return key
        ? this.#get(type, decodeURIComponent(key), isUnlocked)
        : this.#search(type, url, isUnlocked);
    }
    // Only the request for an image has a form.
    const body: unknown = path === "_image" ? request.postData() : request.postDataJSON();
    this.changes.push([method, pathname, body]);
    const answer = this.answers.shift();
    if (answer) {
      return answer;
    }
    if (!isUnlocked) {
      return this.#json("accessdenied", 403);
    }
    if (isCustomField) {
      return this.customFields.change(method, customFieldName, body);
    }
    if (account) {
      return this.#json({ token: "synthetic-reset", expiry_time: 4_102_444_800 });
    }
    if (application && path) {
      return this.#changeClient(application, method, path, body);
    }
    if (owner) {
      return this.#changeTokens(method, owner, token, body);
    }
    if (target) {
      return this.#changeMembers(method, target, v.parse(NAMES, body));
    }
    const attributes = v.parse(ATTRIBUTES, body ?? {});
    switch (`${method} ${type}`) {
      case "POST Person":
        return this.#create(["account", "object", "person"], attributes, isUnlocked);
      case "POST Group":
        return this.#create(["group", "object"], attributes, isUnlocked);
      case "POST ServiceAccount":
        return this.#create(["account", "object", "service_account"], attributes, isUnlocked);
      case "POST OAuth2Service":
        return this.#create(
          key === "_public" ? NOTES.class : WIKI.class,
          {
            ...attributes,
            oauth2_rs_basic_secret: key === "_public" ? null : "synthetic-secret-1",
          },
          isUnlocked,
        );
      case "DELETE Entry":
        if (this.customFields.fields.some(({ group: uuid }) => uuid === key)) {
          return this.#json(
            { schemaviolation: { missingmustattribute: ["acp_receiver_group"] } },
            400,
          );
        }
        this.entries = this.entries.filter((entry) => entry.id !== key);
        return this.#json(null);
      default:
        return this.#update(attributes, isUnlocked);
    }
  }

  #find(key: unknown): MockEntry | undefined {
    return this.entries.find((entry) =>
      [entry.id, entry.name, `${entry.name}@example.com`].includes(String(key)),
    );
  }

  #get(type: string, key: string, isUnlocked: boolean): Handler {
    const entry = this.#find(key);
    return entry && isOfType(entry, type)
      ? this.#json(this.#show(entry, isUnlocked))
      : this.#json("nomatchingentries", 404);
  }

  #search(type: string, { searchParams }: URL, isUnlocked: boolean): Handler {
    const filter = searchParams.get("filter") ?? "";
    this.filters.push(filter);
    if (this.list) {
      return this.list;
    }
    if (/\bspn (eq|co|sw)\b/.test(filter)) {
      return this.#json({ invalidattribute: "spn" }, 400);
    }
    const matches = parseFilter(filter);
    const found = this.entries
      .filter((entry) => isOfType(entry, type) && matches(this.#attributes(entry), this.readable))
      .toSorted((a, b) => a.name.localeCompare(b.name));
    if (found.length > this.limit) {
      return this.#json("resourcelimit", 400);
    }
    const start = Number(searchParams.get("startIndex") ?? 1) - 1;
    const count = Number(searchParams.get("count") ?? found.length);
    if (start > 0 && start >= found.length) {
      return this.#json("sc0029paginationoutofbounds", 400);
    }
    return this.#json({
      schemas: [],
      totalResults: found.length,
      resources: found.slice(start, start + count).map((entry) => this.#show(entry, isUnlocked)),
    });
  }

  /** The attributes with every value that filters use. */
  #attributes(entry: MockEntry): Record<string, unknown> {
    const isMember = ({ member, dynmember }: MockEntry) =>
      [...(member ?? []), ...(dynmember ?? [])].includes(entry.id);
    const directmemberof = this.entries.filter(isMember).map((other) => other.id);
    return { ...entry, uuid: entry.id, spn: `${entry.name}@example.com`, directmemberof };
  }

  #show(entry: MockEntry, isUnlocked: boolean) {
    const shown: Record<string, unknown> = {};
    const reference = (uuid: unknown) => {
      const other = this.#find(uuid);
      return { uuid, value: other ? `${other.name}@example.com` : uuid };
    };
    for (const [name, value] of Object.entries(this.#attributes(entry))) {
      if (this.readable.includes(name) || name.startsWith("ext_")) {
        if (REFERENCES.includes(name)) {
          shown[name] = v.parse(NAMES, value).map(reference);
        } else if (GROUP_MAPS.includes(name)) {
          shown[name] = v.parse(GROUP_MAP, value).map(({ group: uuid, ...more }) => ({
            ...more,
            group: reference(uuid).value,
            groupUuid: uuid,
          }));
        } else if (name !== "oauth2_rs_basic_secret") {
          shown[name] = name === "entry_managed_by" && value ? reference(value) : value;
        }
      }
    }
    const isBuiltIn = entry.class.includes("builtin");
    const builtIn = entry.class.includes("group") ? BUILT_IN_GROUP : BUILT_IN_ACCOUNT;
    const access = (names: string[]) =>
      isUnlocked
        ? { Allow: isBuiltIn ? names.filter((name) => builtIn.includes(name)) : names }
        : "Deny";
    return {
      ...shown,
      id: entry.id,
      schemas: [],
      extAccessCheck: {
        ident: entry.id,
        delete: isUnlocked && this.canDelete && !isBuiltIn,
        search: { Allow: this.readable },
        modifyPresent: access(this.changeable),
        modifyRemove: access([...this.changeable, ...this.removable]),
      },
    };
  }

  #create(classes: string[], attributes: MockAttributes, isUnlocked: boolean): Handler {
    const { name } = v.parse(v.looseObject({ name: v.string() }), attributes);
    if (this.#find(name)) {
      return this.#taken("name");
    }
    const known = this.#withManager(attributes);
    if (!known) {
      return this.#unknown();
    }
    const entry = { ...known, id: id(100 + this.entries.length), name, class: classes };
    this.entries.push(entry);
    return this.#json(this.#show(entry, isUnlocked));
  }

  #update({ id: key, extAccessCheck: _check, ...attributes }: MockAttributes, isUnlocked: boolean) {
    const entry = this.#find(key);
    if (!entry) {
      return this.#json("nomatchingentries", 404);
    }
    const other = this.#find(attributes["name"]);
    if (other && other !== entry) {
      return this.#taken("name");
    }
    const changes = this.#withManager(attributes);
    if (!changes) {
      return this.#unknown();
    }
    Object.assign(entry, changes);
    for (const [name, value] of Object.entries(changes)) {
      if (value === null) {
        delete entry[name];
      }
    }
    return this.#json(this.#show(entry, isUnlocked));
  }

  /** The user can send a name, but the entry has the ID. Null if there is nothing with this name. */
  #withManager(attributes: MockAttributes): MockAttributes | null {
    const manager = attributes["entry_managed_by"];
    if (!manager) {
      return attributes;
    }
    const found = this.#find(manager);
    return found ? { ...attributes, entry_managed_by: found.id } : null;
  }

  #changeTokens(method: string, key: string, token: string | undefined, body: unknown): Handler {
    const entry = this.#find(key);
    if (!entry) {
      return this.#json("nomatchingentries", 404);
    }
    if (method === "POST") {
      this.#tokens += 1;
      const session = { id: id(200 + this.#tokens), issuedBy: CAROL.id };
      return this.#json(createToken(entry, body, session));
    }
    return revokeToken(entry, token) ? this.#json(null) : this.#json("nomatchingentries", 404);
  }

  #changeClient(key: string, method: string, path: string, body: unknown): Handler {
    const entry = this.#find(key);
    const [action, first, second] = path.split("/");
    // The group is always last.
    const isForGroup = second !== undefined || (action?.endsWith("_scopemap") ?? false);
    const found = this.#find(second ?? first);
    if (!entry || !action || (isForGroup && !found)) {
      return this.#json("nomatchingentries", 404);
    }
    changeClient(entry, { method, action, name: first, group: found?.id, body });
    return this.#json(null);
  }

  #changeMembers(method: string, key: string, names: string[]): Handler {
    const target = this.#find(key);
    const members = names.map((name) => this.#find(name)?.id);
    if (!target) {
      return this.#json("nomatchingentries", 404);
    }
    const before = target.member ?? [];
    if (method === "DELETE") {
      target.member = before.filter((member) => !members.includes(member));
      return this.#json(null);
    }
    const known = members.filter((member) => member !== undefined);
    if (known.length < members.length) {
      return this.#unknown();
    }
    target.member = [...before, ...known];
    return this.#json(null);
  }

  #taken = (attribute: string) =>
    this.#json({ error: "Attribute uniqueness error", conflicting_attributes: [attribute] }, 409);
  #unknown = () =>
    this.#json({ plugin: { referentialintegrity: "Uuid referenced not found" } }, 400);
}

type MockAttributes = v.InferOutput<typeof ATTRIBUTES>;

const isOfType = (entry: MockEntry, type: string) =>
  type === "Entry" ||
  Object.entries(TYPES).some(
    ([name, className]) => name === type.toLowerCase() && entry.class.includes(className),
  );

type Matches = (entry: Record<string, unknown>, readable: string[]) => boolean;

/** Supports `eq`, `co`, `and`, `or`, `not` and parentheses. `and` and `or` need parentheses to mix. */
function parseFilter(filter: string): Matches {
  const tokens = filter.match(/"(?:[^"\\]|\\.)*"|[()]|[^\s()"]+/g) ?? [];
  const attributes = tokens.filter((_token, index) => /^(?:eq|co)$/.test(tokens[index + 1] ?? ""));
  const one = (): Matches => {
    const token = tokens.shift() ?? "";
    if (token === "not") {
      const inner = one();
      return (entry, readable) => !inner(entry, readable);
    }
    if (token === "(") {
      const inner = all();
      expectToken(tokens.shift(), ")");
      return inner;
    }
    const operator = tokens.shift();
    const wanted = String(JSON.parse(tokens.shift() ?? "")).toLowerCase();
    return (entry) =>
      [entry[token]].flat().some((value) => {
        const text = typeof value === "string" ? value.toLowerCase() : "";
        return operator === "co" ? text.includes(wanted) : text === wanted;
      });
  };
  const all = (): Matches => {
    let result = one();
    while (tokens[0] === "and" || tokens[0] === "or") {
      const operator = tokens.shift();
      const [left, right] = [result, one()];
      result = (entry, readable) =>
        operator === "and"
          ? left(entry, readable) && right(entry, readable)
          : left(entry, readable) || right(entry, readable);
    }
    return result;
  };
  if (tokens.length === 0) {
    return () => true;
  }
  const matches = all();
  expectToken(tokens.shift(), undefined);
  // An entry never matches if the user can't read everything that the filter uses.
  return (entry, readable) =>
    attributes.every((name) => readable.includes(name)) && matches(entry, readable);
}

function expectToken(token: string | undefined, expected: string | undefined): void {
  if (token !== expected) {
    throw new Error(`Unexpected ${token} in a filter`);
  }
}
