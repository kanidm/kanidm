import { createHash, randomBytes } from "node:crypto";
import { once } from "node:events";
import { readFileSync } from "node:fs";
import { createServer as createHttpServer, type Server } from "node:http";
import { createServer as createHttpsServer } from "node:https";
import type { AddressInfo } from "node:net";
import { text } from "node:stream/consumers";
import type { Accounts, Provider } from "../../dev/accounts.ts";
import { CERT_FILE, KEY_FILE, type Login } from "../../dev/settings.ts";
import { test as base, uniqueName } from "./accounts.ts";

export { expect } from "./accounts.ts";

async function listen(server: Server): Promise<number> {
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  // The type also allows for the address of a pipe.
  // oxlint-disable-next-line no-unsafe-type-assertion
  return (server.address() as AddressInfo).port;
}

/**
 * An external OAuth2 provider with one user. The browser needs HTTPS for its page. kanidmd does not
 * trust the certificate of that, so it gets its answers over HTTP.
 */
class FakeProvider {
  readonly #id = randomBytes(8).toString("hex");
  readonly #secret = randomBytes(8).toString("hex");
  readonly #subject = randomBytes(8).toString("hex");
  /** The parameters with which each code was issued. */
  readonly #codes = new Map<string, URLSearchParams>();
  readonly #tokens = new Set<string>();
  readonly #page = createHttpsServer(
    { cert: readFileSync(CERT_FILE), key: readFileSync(KEY_FILE) },
    (request, response) => {
      const { pathname, searchParams } = new URL(request.url ?? "", "https://localhost");
      // Browsers also ask for an icon.
      if (pathname !== "/authorise") {
        response.statusCode = 404;
        response.end();
        return;
      }
      response.setHeader("Content-Type", "text/html");
      response.end(`<h1>Synthetic provider</h1>${this.#links(searchParams)}`);
    },
  );
  readonly #api = createHttpServer((request, response) => {
    void text(request).then(async (body) => {
      const answer = await this.#answer(request.url, request.headers.authorization, body);
      response.statusCode = answer ? 200 : 400;
      response.setHeader("Content-Type", "application/json");
      response.end(JSON.stringify(answer ?? { error: "invalid_request" }));
    });
  });
  /** What the exchange of a code waits for. */
  exchange: Promise<void> = Promise.resolve();
  /** The number of codes that kanidmd has asked to exchange. */
  exchanges = 0;
  origin = "";

  /** Start, and let a new person sign in with it. */
  async start(accounts: Accounts, administrator: Accounts): Promise<Login> {
    // Another site than the client's, unlike another port of localhost.
    this.origin = `https://127.0.0.1:${await listen(this.#page)}`;
    const api = `http://127.0.0.1:${await listen(this.#api)}`;
    const provider: Provider = {
      name: `provider_${this.#id}`,
      clientId: this.#id,
      secret: this.#secret,
      authorisation: `${this.origin}/authorise`,
      token: `${api}/token`,
      introspection: `${api}/introspect`,
    };
    await administrator.addProvider(provider);
    const person = await accounts.create(uniqueName(), "Synthetic Person");
    await accounts.linkProvider(person, provider, this.#subject);
    return person;
  }

  stop(): void {
    for (const server of [this.#page, this.#api]) {
      server.close();
      server.closeAllConnections();
    }
  }

  #links(request: URLSearchParams): string {
    const code = randomBytes(8).toString("hex");
    this.#codes.set(code, request);
    const link = (name: string, answer: Record<string, string>) => {
      const url = new URL(request.get("redirect_uri") ?? "");
      url.search = String(new URLSearchParams({ ...answer, state: request.get("state") ?? "" }));
      return `<a href="${url.href.replaceAll("&", "&amp;")}">${name}</a> `;
    };
    return link("Allow", { code }) + link("Deny", { error: "access_denied" });
  }

  /** Answer kanidmd as a strict provider does. */
  async #answer(path: string | undefined, authorization: string | undefined, body: string) {
    const credentials = Buffer.from(`${this.#id}:${this.#secret}`).toString("base64");
    if (authorization !== `Basic ${credentials}`) {
      return null;
    }
    const form = new URLSearchParams(body);
    if (path === "/introspect") {
      const active = this.#tokens.has(form.get("token") ?? "");
      const jti = "11111111-0000-4000-8000-000000000001";
      return { active, scope: "openid", sub: this.#subject, jti };
    }
    this.exchanges += 1;
    await this.exchange;
    const code = form.get("code") ?? "";
    const request = this.#codes.get(code);
    this.#codes.delete(code);
    const challenge = createHash("sha256")
      .update(form.get("code_verifier") ?? "")
      .digest("base64url");
    if (
      form.get("redirect_uri") !== request?.get("redirect_uri") ||
      challenge !== request.get("code_challenge")
    ) {
      return null;
    }
    const token = randomBytes(8).toString("hex");
    this.#tokens.add(token);
    return { access_token: token, token_type: "Bearer", expires_in: 300, scope: "openid" };
  }
}

/** Tests with an external provider, and a person who can only sign in with it. */
export const test = base.extend<{ provider: FakeProvider & { person: Login } }>({
  provider: async ({ accounts, administrator, problems }, run) => {
    const provider = new FakeProvider();
    const person = await provider.start(accounts, administrator);
    await run(Object.assign(provider, { person }));
    provider.stop();
    // The client only contacts the provider by going to its page.
    const allowed = `Request to another origin: ${provider.origin}`;
    problems.splice(0, problems.length, ...problems.filter((problem) => problem !== allowed));
  },
});
