# Kanidm web client

The browser client described in the
[web client and HTTP API design](../../book/src/developers/designs/web_client_api.md). It uses only the HTTP API, and
the server makes every security decision.

Until cutover it runs only in development and CI. `kanidmd` neither packages nor serves it, and the current UI in
`server/core/src/https/views` is unchanged.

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

`dev:server` builds and runs a disposable `kanidmd` at `https://localhost:8453` with an empty database. It ignores your
`KANIDM_*` variables. Everything in `.kanidmd` is deleted when the server stops, so restart `pnpm dev` whenever you
restart the server.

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

### Experimental outbound SCIM

Open `/ui/scim-outbound` and enter a destination UUID, or link directly to `/ui/scim-outbound/<destination-uuid>`. The
Administration sidebar shows Outbound SCIM when `GET /v1/self/_administration` reports `scim_outbound.view` or
`scim_outbound.create`. The server authorises each destination request. Rule changes require an active editing
session. Review assignment losses before applying changes. A rejected or stale review requires a fresh read.

The typed client in `src/api/scimOutbound.ts` supports the destination catalog, optional destination and rule names,
creation and revision-checked destination rename. It also validates preview additions, enable previews, assignment
details and the `incomplete_addresses` health reason. `previewEnable` and `getDetails` check that returned data
matches the revision supplied by the caller and preserve redacted `null` values.

This build has no release schema or grants for outbound provisioning. A standard disposable server shows the unavailable
state. Use `pnpm test:browser provisioning` to exercise the operator workflows with synthetic HTTP responses. The writer
controls read the committed designation and activation on this replica. Activation requires explicit confirmation of
previous writer isolation. On the guarded rehearsal schema, operators with designation authority can read the responding
replica UUID. An authorised editor can enable the reviewed destination only on the active writer with its matching
revision and generation. This does not change the 1.13 release schema. A local credential test time records a completed
probe on the current process at this revision, including unsuccessful probes.

The destination status shows the login format, domain allowlist, email mode and optional one-primary-per-domain limit
when visible to the caller. The client normalises legacy status from older rehearsal daemons and hides the policy
when the server returns `null`. A legacy managed-alias policy with an empty allowlist is shown as permitting zero
domains. Alias editing requires the `managed_aliases` mode, an active editing session, rule and routing permissions,
applicable source permissions and a live rule. Create a destination through the authenticated HTTP API with its
fixed policy.
[Destination policy API handoff](../../book/src/developers/designs/scim_outbound.md#destination-policy-api-handoff)

Login, display and alias templates can reference published single-valued person strings such as
`{ext_firstname|remove_whitespace|lowercase}.{ext_lastname|lowercase}@example.org`. Fixed values stay literal. Grant the
mapping approver `acp_search_attr` for each field on both the person and the specific destination. The destination grant
controls field use and stores no person data. The approver also needs rule editing and `scimoutboundrouting` for logins
and aliases or `scimoutbounddisplay` for display names. A person who can edit a custom field cannot supply it for their
own login or aliases. Loss of approval holds updates. A missing optional alias input preserves any previously managed
alias. Neither condition prevents confirmed suspension.

### Applications

To try signing in to an application, register an OAuth2 client in this `kanidmd`. In the application, set the
authorisation endpoint to `https://localhost:5173/oauth2/authorise` and the token endpoint to
`https://localhost:8453/oauth2/token`. `dev` passes only the first to `kanidmd`, which then sends the browser to
`/ui/authorise` in this client.

### Request origin check

The development `kanidmd` is configured with `https://localhost:5173` as its origin, and the proxy in `vite.config.ts`
passes the browser's headers on unchanged. The request origin check therefore works as it does in production. Do not
rewrite `Origin`, `Sec-Fetch-Site` or cookies in the proxy.

### Content security policy

Vite adds inline scripts and styles in development, so `pnpm dev` cannot use the policy from the design. The built
client is served with it by `pnpm build && pnpm preview`, and in all browser tests.

## Checks

| Command             | Purpose                                                             |
| ------------------- | ------------------------------------------------------------------- |
| `pnpm typecheck`    | Types, including the keys of messages                               |
| `pnpm lint`         | Code, formatting, hard-coded text, and missing or unused messages   |
| `pnpm format`       | Fix formatting                                                      |
| `pnpm test`         | Unit tests                                                          |
| `pnpm test:browser` | Build the client, and test it in a browser with a mock API          |
| `pnpm test:kanidmd` | Build the client and `kanidmd`, and test them together in a browser |

Install the browser once with `pnpm exec playwright install chromium`. Stop `pnpm dev:server` and `pnpm dev` before
`pnpm test:kanidmd`, because it uses the same ports.

## Structure

| Path                 | Contents                                                                                |
| -------------------- | --------------------------------------------------------------------------------------- |
| `src/api`            | Requests, and models that validate every response                                       |
| `src/login`          | Signing in, unlocking editing and verifying, and the addresses to return to afterwards  |
| `src/authorise`      | Signing in to an application, and consent                                               |
| `src/credentials`    | Preparing changes to credentials, and saving them together                              |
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
notice to be distributed with the fonts. The build writes the notices of every bundled package to
`dist/.vite/license.md`. Keep that file with the client wherever it is packaged. It does not cover the logo, the
components from shadcn/ui, Tailwind CSS or `tw-animate-css`, so their notices must be packaged too.

## Dependencies

Read "Dependencies" in the design before adding a package. New versions wait for 7 days, and install scripts do not run
unless `pnpm-workspace.yaml` allows them.
