# Kanidm web client

The browser client described in the
[web client and HTTP API design](../../book/src/developers/designs/web_client_api.md). It uses only the HTTP API, and
the server makes every security decision.

`kanidmd` serves the built client for every address under `/ui`, unless its role is `WriteReplicaNoUI`.

## Setup

Install [pnpm](https://pnpm.io/installation) 11 or later. `package.json` pins the versions of pnpm and Node.js, and pnpm
downloads both.

```bash
cd server/ui
pnpm install
```

If pnpm lists the "skills" of a package as awaiting approval, ignore it. They are not used here.

## Development

Run each of these in its own terminal:

```bash
pnpm dev:server
```

```bash
pnpm dev
```

`dev:server` builds the client and `kanidmd`, and runs a disposable `kanidmd` at `https://localhost:8453` with an empty
database. It ignores your `KANIDM_*` variables. Everything in `.kanidmd` is deleted when the server stops, so restart
`pnpm dev` whenever you restart the server.

`dev` serves the client at <https://localhost:5173/ui>, reloads it as you edit, and passes API requests to `kanidmd`.
Your browser will warn about the certificate, which is self-signed. Accept the warning instead of trusting the
certificate: `kanidmd` sends `Strict-Transport-Security`, which browsers then apply to every port of `localhost`.

Sign in with one of the synthetic accounts, whose passwords are in `.kanidmd/logins.json`:

- `alice` is a person, who has to unlock editing to make changes.
- `bob` is the same, with a POSIX account. Only such people can have SSH keys and a UNIX password.
- `idm_admin` is the built-in administrator of people, groups, OAuth2 clients and service accounts. Its sessions can
  always make changes.
- `admin` is the built-in administrator of the domain, who configures external providers.

To try other methods, add them on the credentials page. Requesting an account and recovering one are turned on, but the
development `kanidmd` sends no email. To try the page that sets credentials with a link, use "Use another device" on the
credentials page.

### Outbound SCIM

"Provisioning" manages the applications that `kanidmd` sends accounts to. The link is there for sessions that can view or
create destinations, which the server says in `/v1/self/_administration`. The server decides what each session can see
and change, and says what a change would do before anybody confirms it. The requests and replies are in
[the outbound SCIM design](../../book/src/developers/designs/scim_outbound.md#destination-policy-api-handoff).

The development `kanidmd` starts at domain functional level 18 (1.14) with the outbound SCIM schema. Each destination
still needs to be configured and activated before provisioning starts. `pnpm test:browser provisioning` runs every page
with a mock server. `pnpm test:kanidmd` tests who is offered them. Run
`SCIM_OUTBOUND_REHEARSAL=1 pnpm test:kanidmd provisioning` to also set up a destination in the disposable `kanidmd`. In
a fresh development database, `admin` can manage destinations through `idm_scim_admins`, and `idm_admin` can see the people that rules need. The test grants
`idm_admin` both permissions. To do the same with `pnpm dev:server`, sign in as `admin` and add `idm_admins` to
`idm_scim_admins`.

### Applications

To try signing in to an application, register an OAuth2 client in this `kanidmd`. In the application, set the
authorisation endpoint to `https://localhost:5173/oauth2/authorise` and the token endpoint to
`https://localhost:8453/oauth2/token`. `dev` passes only the first to `kanidmd`, which then sends the browser to
`/ui/authorise` in this client. The discovery document has the first address too, because it is made from the origin.

### Request origin check

The development `kanidmd` is configured with `https://localhost:5173` as its origin, and the proxy in `vite.config.ts`
passes the browser's headers on unchanged. The request origin check therefore works as it does in production. Do not
rewrite `Origin`, `Sec-Fetch-Site` or cookies in the proxy.

### Content security policy

Vite adds inline scripts and styles in development, so `pnpm dev` cannot use the policy from the design. The built
client always has it: from `kanidmd`, in all browser tests, and from `pnpm build && pnpm preview`.

## Building for kanidmd

A `kanidmd` with its UI enabled does not start without the built client, and `cargo build` does not build it. Run this
in the root of the repository, and again after a change to the client:

```bash
make build/web-client
```

It installs the packages from the lockfile and runs `pnpm build:server`, which replaces `server/core/static/web-client`.
Git ignores that directory. The targets for the container image of `kanidmd` do this first. Other
[packages](../../book/src/packaging/packaging.md) have to do it before they collect the files.

## Checks

| Command             | Purpose                                                           |
| ------------------- | ----------------------------------------------------------------- |
| `pnpm typecheck`    | Types, including the keys of messages                             |
| `pnpm lint`         | Code, formatting, hard-coded text, and missing or unused messages |
| `pnpm format`       | Fix formatting                                                    |
| `pnpm test`         | Unit tests                                                        |
| `pnpm test:browser` | Build the client, and test it in a browser with a mock API        |
| `pnpm test:kanidmd` | Build both, and test in a browser the pages that `kanidmd` serves |

Install the browser once with `pnpm exec playwright install chromium`. Stop `pnpm dev:server` before
`pnpm test:kanidmd`, because they use the same ports. To test a read-only replica, as CI also does, run
`SERVER_ROLE=ReadOnlyReplica pnpm test:kanidmd`.

## Structure

| Path                 | Contents                                                                                |
| -------------------- | --------------------------------------------------------------------------------------- |
| `src/api`            | Requests, and models that validate every response                                       |
| `src/login`          | Signing in, unlocking editing and verifying, and the addresses to return to afterwards  |
| `src/authorise`      | Signing in to an application, and consent                                               |
| `src/credentials`    | Preparing changes to credentials, and saving them together                              |
| `src/branding`       | The name, colours and pictures of the site, where they show, and changing them          |
| `src/entry`          | The details of a person or group, and changing them                                     |
| `src/administration` | Lists, members, creating and deleting, and credential reset links                       |
| `src/account`        | Requesting and recovering an account, and the links in email                            |
| `src/session`        | The current session, signing out, and removing the data of an account                   |
| `src/layout`         | The sidebar, top bar and messages, and the page used without a session                  |
| `src/pages`          | One component for each page                                                             |
| `src/components/ui`  | [shadcn/ui](https://ui.shadcn.com) components, maintained as part of this repository    |
| `src/messages`       | All text of the interface                                                               |
| `src/styles`         | `tokens.css` has every theme value                                                      |
| `src/assets`         | The Kanidm logo, which has [its own licence](src/assets/README.md)                      |
| `dev`                | The disposable `kanidmd`, its synthetic accounts, and the addresses used in development |
| `e2e`                | Browser tests                                                                           |

`src/components/ui` came from the `base-nova` style of the shadcn/ui registry using `shadcn` 4.24.1, under the
[MIT licence](src/components/ui/LICENSE). The components are restyled to match the design of this client, and have only
the parts that it uses.

## Fonts and licences

IBM Plex Sans and IBM Plex Mono come from the Fontsource packages and are served with the client, because the content
security policy does not allow fonts from another origin. They use the SIL Open Font License 1.1, which requires its
notice to be distributed with the fonts.

`pnpm build:server` puts every notice in the `licenses` directory of the built client. `packages.md` covers the bundled
packages. It does not cover the logo, the components from shadcn/ui, Tailwind CSS or `tw-animate-css`, so each has its
own file. Keep the directory with the client wherever it is packaged. If you add material that is not a bundled package,
add its notice in `dev/build.ts`.

## Dependencies

Read "Dependencies" in the design before adding a package. New versions wait for 7 days, and install scripts do not run
unless `pnpm-workspace.yaml` allows them.
