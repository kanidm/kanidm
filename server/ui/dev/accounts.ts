import { createHmac, randomBytes } from "node:crypto";
import { once } from "node:events";
import { readFileSync } from "node:fs";
import { request } from "node:https";
import { json, text } from "node:stream/consumers";
import * as v from "valibot";
import { CA_FILE, CLIENT_ORIGIN, SERVER_ORIGIN, type Login } from "./settings.ts";

const TOTP = v.object({
  secret: v.array(v.number()),
  algo: v.picklist(["sha1", "sha256", "sha512"]),
  step: v.number(),
  digits: v.number(),
});
const LOGIN = v.object({ sessionid: v.string() });
const UPDATE = v.tuple([v.object({ token: v.string() }), v.unknown()]);
// The browser checks these.
const CREATION_OPTIONS = v.custom<PublicKeyCredentialCreationOptionsJSON>(
  (value) => typeof value === "object" && value !== null,
);
const STATUS = v.object({
  can_commit: v.boolean(),
  mfaregstate: v.union([
    v.literal("None"),
    v.object({ TotpCheck: TOTP }),
    v.object({ BackupCodes: v.array(v.string()) }),
    v.object({ Passkey: v.object({ publicKey: CREATION_OPTIONS }) }),
  ]),
});

const FEATURES = v.object({ resources: v.array(v.object({ id: v.string() })) });
const INTENT = v.object({ intent_id: v.string() });
const MESSAGES = v.object({
  resources: v.array(
    v.object({
      message_template: v.union([
        v.pipe(
          v.object({ CredentialResetV1: INTENT }),
          v.transform((message) => message.CredentialResetV1.intent_id),
        ),
        v.pipe(
          v.object({ AccountSignupRequestV1: INTENT }),
          v.transform((message) => message.AccountSignupRequestV1.intent_id),
        ),
      ]),
      mail_destination: v.array(v.object({ value: v.string() })),
    }),
  ),
});

const BRANDING = v.object({ revision: v.string(), theme: v.unknown() });
const DOMAIN_UUID = "00000000-0000-0000-0000-ffffff000025";

const APPLIED = v.object({
  applied: v.object({ destination: v.string(), revision: v.string() }),
});

type Totp = v.InferOutput<typeof TOTP>;
type Status = v.InferOutput<typeof STATUS>;

/** The settings of an external OAuth2 provider that people can sign in with. */
export interface Provider {
  name: string;
  clientId: string;
  secret: string;
  authorisation: string;
  token: string;
  introspection: string;
}

/** An application that people can sign in to with their account here. */
export interface Application {
  name: string;
  displayName: string;
  /** The only address that it can ask to be returned to. */
  address: string;
}

/** The code that an authenticator app shows now, from RFC 6238. */
export function totpCode({ secret, algo, step, digits }: Totp): string {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 1000 / step)));
  const hash = createHmac(algo, Buffer.from(secret)).update(counter).digest();
  const offset = (hash.at(-1) ?? 0) & 0xf;
  const code = (hash.readUInt32BE(offset) & 0x7fffffff) % 10 ** digits;
  return String(code).padStart(digits, "0");
}

/** Creates synthetic accounts in the development kanidmd, as an administrator. */
export class Accounts {
  readonly #ca = readFileSync(CA_FILE);
  readonly #cookies = new Map<string, string>();

  private constructor() {}

  static async signIn({ username, password }: Login): Promise<Accounts> {
    const accounts = new Accounts();
    const init2 = { username, issue: "cookie", privileged: false };
    const login = v.parse(LOGIN, await accounts.#send("POST", "/v1/auth", { step: { init2 } }));
    for (const step of [{ begin: "password" }, { cred: { password } }]) {
      await accounts.#send("POST", `/v1/auth?sessionid=${login.sessionid}`, { step });
    }
    return accounts;
  }

  async #send(method: string, path: string, body?: unknown): Promise<unknown> {
    const data = body === undefined ? "" : JSON.stringify(body);
    const message = request(SERVER_ORIGIN + path, {
      method,
      ca: this.#ca,
      headers: {
        "Content-Type": "application/json",
        // Node.js doesn't send this by itself for DELETE.
        "Content-Length": Buffer.byteLength(data),
        Cookie: Array.from(this.#cookies, (cookie) => cookie.join("=")).join("; "),
        // The request origin check needs this.
        Origin: CLIENT_ORIGIN,
      },
    });
    message.end(data);
    const [response] = await once(message, "response");
    for (const cookie of response.headers["set-cookie"] ?? []) {
      const [, name, value] = /^([^=]+)=([^;]*)/.exec(cookie) ?? [];
      if (name) {
        this.#cookies.set(name, value ?? "");
      }
    }
    if (response.statusCode !== 200) {
      throw new Error(`${method} ${path}: ${response.statusCode} ${await text(response)}`);
    }
    return json(response);
  }

  /** Let people have a password without a second factor. */
  async allowPasswordsAlone(): Promise<void> {
    await this.#send("PUT", "/v1/group/idm_all_persons/_attr/credential_type_minimum", ["any"]);
  }

  /** Let people request accounts and recover their own. Only the domain's administrator can. */
  async enableAccountRequests(): Promise<void> {
    await this.#send("PUT", "/v1/domain/_attr/domain_allow_account_recovery", ["true"]);
    const { resources } = v.parse(FEATURES, await this.#send("GET", "/scim/v1/Feature"));
    for (const { id } of resources) {
      await this.#send("POST", `/scim/v1/Feature/${id}/_enable`, true);
    }
  }

  /** Let an account read the messages that kanidmd would send. */
  async allowReadingMessages({ username }: Login): Promise<void> {
    await this.#send("POST", "/v1/group/idm_message_senders/_attr/member", [username]);
  }

  /** The tokens in the links that kanidmd would email to an address. */
  async linkTokens(address: string): Promise<string[]> {
    const { resources } = v.parse(MESSAGES, await this.#send("GET", "/scim/v1/Message/_ready"));
    return resources
      .filter(({ mail_destination: to }) => to.some(({ value }) => value === address))
      .map((message) => message.message_template);
  }

  /** Create a person without credentials, and choose a password for them. */
  async create(username: string, displayName: string): Promise<Login> {
    await this.#send("POST", "/v1/person", {
      attrs: { name: [username], displayname: [displayName] },
    });
    return { username, password: randomBytes(18).toString("base64url") };
  }

  /** Change the credentials of a person. The function gets one to send each change with. */
  async update<Result>(
    { username }: Login,
    change: (send: (request: unknown) => Promise<Status>) => Promise<Result>,
  ): Promise<Result> {
    const answer = await this.#send("GET", `/v1/person/${username}/_credential/_update`);
    const [session] = v.parse(UPDATE, answer);
    const result = await change(async (update) =>
      v.parse(STATUS, await this.#send("POST", "/v1/credential/_update", [update, session])),
    );
    await this.#send("POST", "/v1/credential/_commit", session);
    return result;
  }

  /** Create a group with these members. */
  async createGroup(name: string, members: string[] = []): Promise<void> {
    await this.#send("POST", "/v1/group", { attrs: { name: [name], member: members } });
  }

  /** Add an account or a group to a group, such as one that lets it administer others. */
  async addToGroup({ username }: Pick<Login, "username">, group: string): Promise<void> {
    await this.#send("POST", `/v1/group/${group}/_attr/member`, [username]);
  }

  /** Take an account or a group out of a group. */
  async removeFromGroup({ username }: Pick<Login, "username">, group: string): Promise<void> {
    await this.#send("DELETE", `/v1/group/${group}/_attr/member`, [username]);
  }

  /** Change outbound SCIM. Only members of `idm_scim_admins` can. */
  async changeProvisioning(mutation: unknown): Promise<{ destination: string; revision: string }> {
    return v.parse(APPLIED, await this.#send("POST", "/v1/scim_outbound", mutation)).applied;
  }

  /** Give a person a POSIX account. */
  async enablePosix({ username }: Login): Promise<void> {
    await this.#send("POST", `/v1/person/${username}/_unix`, {});
  }

  async setMail({ username }: Login, address: string): Promise<void> {
    await this.#send("PUT", `/v1/person/${username}/_attr/mail`, [address]);
  }

  /** Create a person with a password. */
  async createWithPassword(username: string, displayName: string): Promise<Login> {
    const person = await this.create(username, displayName);
    await this.update(person, (send) => send({ password: person.password }));
    return person;
  }

  /** Create a person with a password, an authenticator app and backup codes. */
  async createWithTotp(
    username: string,
    displayName: string,
  ): Promise<Login & { totp: Totp; backupCodes: string[] }> {
    const person = await this.create(username, displayName);
    return this.update(person, async (send) => {
      await send({ password: person.password });
      const { mfaregstate: app } = await send("totpgenerate");
      if (typeof app !== "object" || !("TotpCheck" in app)) {
        throw new Error("kanidmd did not return a secret");
      }
      const totp = app.TotpCheck;
      await send({ totpverify: [Number(totpCode(totp)), "app"] });
      const { mfaregstate: codes } = await send("backupcodegenerate");
      if (typeof codes !== "object" || !("BackupCodes" in codes)) {
        throw new Error("kanidmd did not return backup codes");
      }
      return { ...person, totp, backupCodes: codes.BackupCodes };
    });
  }

  /** Configure an external provider. Only the domain's administrator can. */
  async addProvider(provider: Provider): Promise<void> {
    const attrs = {
      class: ["oauth2_client"],
      name: [provider.name],
      oauth2_client_id: [provider.clientId],
      oauth2_client_secret: [provider.secret],
      oauth2_request_scopes: ["openid"],
      oauth2_authorisation_endpoint: [provider.authorisation],
      oauth2_token_endpoint: [provider.token],
      oauth2_token_introspect_endpoint: [provider.introspection],
    };
    await this.#send("POST", "/v1/raw/create", { entries: [{ attrs }] });
  }

  /** Let a person sign in as a user of an external provider. */
  async linkProvider({ username }: Login, provider: Provider, subject: string): Promise<void> {
    const mods = Object.entries({
      class: "oauth2_account",
      oauth2_account_provider: provider.name,
      oauth2_account_unique_user_id: username,
      oauth2_account_unique_user_sub: subject,
    }).map((present) => ({ present }));
    const filter = { eq: ["name", username] };
    await this.#send("POST", "/v1/raw/modify", { filter, modlist: { mods } });
  }

  /** Add an application, and let one person use it. */
  async addApplication(
    { name, displayName, address }: Application,
    { username }: Login,
    scopes: string[],
    kind: "basic" | "public" = "basic",
  ): Promise<void> {
    const attrs = {
      name: [name],
      displayname: [displayName],
      oauth2_rs_origin_landing: [address],
      oauth2_strict_redirect_uri: ["true"],
    };
    await this.#send("POST", `/v1/oauth2/_${kind}`, { attrs });
    const group = `${name}_users`;
    await this.#send("POST", "/v1/group", { attrs: { name: [group], member: [username] } });
    await this.#send("POST", `/v1/oauth2/${name}/_scopemap/${group}`, scopes);
  }

  /** Also serve a public application on the ADFS endpoints. */
  async enableAdfs({ name }: Application): Promise<void> {
    await this.#send("PATCH", `/v1/oauth2/${name}`, { attrs: { oauth2_rs_adfs_compat: ["true"] } });
  }

  /** Let everybody stay signed in to an application for longer than their login lasts. */
  async keepSignedIn({ name }: Application, seconds: number): Promise<void> {
    const lifetime = [String(seconds)];
    // The application doesn't have to be used in that time either.
    const attrs = { oauth2_grant_lifetime: lifetime, oauth2_refresh_token_expiry: lifetime };
    await this.#send("PATCH", `/v1/oauth2/${name}`, { attrs });
    // This group limits sessions, so it has to allow more for applications.
    const limit = "/v1/group/idm_all_accounts/_attr/oauth2_grant_lifetime_limit";
    await this.#send("PUT", limit, lifetime);
  }

  /** Requires the draft registration schema in the disposable test server. */
  async enableRegistration(
    { name }: Application,
    { username }: Login,
    scopes: string[],
    allowedProfiles: ("interactive" | "background_dpop")[] = ["interactive"],
  ) {
    const result = await this.#send("GET", `/v1/person/${username}`);
    const { attrs } = v.parse(
      v.object({ attrs: v.object({ uuid: v.tuple([v.pipe(v.string(), v.uuid())]) }) }),
      result,
    );
    await this.#send("POST", `/v1/oauth2/${name}/_registration`, {
      enable: { eligible: attrs.uuid, scopes, allowed_profiles: allowedProfiles },
    });
  }

  /** Read the full grant inventory of a small test application, including revoked grants. */
  async dynamicGrants({ name }: Application) {
    const result = await this.#send("POST", `/v1/oauth2/${name}/_registration/_query`, {
      grants: { include_inactive: true, limit: 10 },
    });
    const id = v.pipe(v.string(), v.uuid());
    const grant = v.object({
      grant: id,
      person: id,
      registration: id,
      unverified_label: v.string(),
      scopes: v.array(v.string()),
      state: v.string(),
    });
    const page = v.object({ partial: v.literal(false), next: v.null(), grants: v.array(grant) });
    return v.parse(v.object({ grants: page }), result).grants.grants;
  }

  async revokeDynamicGrant({ name }: Application, person: string, grant: string) {
    return this.#send("POST", `/v1/oauth2/${name}/_registration`, {
      revoke_grant: { person, grant },
    });
  }

  /** Let the sessions of a person make changes only for some seconds after they are unlocked. */
  async limitPrivileges({ username }: Login, seconds: number): Promise<void> {
    const group = `${username}_policy`;
    await this.#send("POST", "/v1/group", { attrs: { name: [group], member: [username] } });
    await this.#send("POST", `/v1/group/${group}/_attr/class`, ["account_policy"]);
    await this.#send("PUT", `/v1/group/${group}/_attr/privilege_expiry`, [String(seconds)]);
  }

  /** What is published on this server. */
  async getBranding() {
    return v.parse(BRANDING, await this.#send("GET", "/v1/domain/_branding"));
  }

  /** Publish branding in place of whatever there is. Null resets it. */
  async publishBranding(theme: object | null): Promise<void> {
    const { revision } = await this.getBranding();
    await this.#send("PUT", "/v1/domain/_branding", { base_revision: revision, theme });
  }

  /** Let a group publish and reset the branding, and change nothing else of the domain. */
  async delegateBranding(group: string): Promise<void> {
    const attrs = {
      class: [
        "access_control_profile",
        "access_control_search",
        "access_control_modify",
        "access_control_receiver_group",
        "access_control_target_scope",
      ],
      name: [`${group}_access`],
      description: ["Publish the branding"],
      acp_receiver_group: [group],
      acp_targetscope: [JSON.stringify({ eq: ["uuid", DOMAIN_UUID] })],
      acp_search_attr: ["class", "uuid", "domain_ui_branding"],
      acp_modify_presentattr: ["domain_ui_branding"],
      acp_modify_removedattr: ["domain_ui_branding"],
    };
    await this.#send("POST", "/v1/raw/create", { entries: [{ attrs }] });
  }
}
