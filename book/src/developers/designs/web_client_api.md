# Web Client and HTTP API

Status: implemented. Applies to the `andrewreid/kanidm` downstream fork.

Baseline: fork commit `079f854e`, which includes upstream `41018fad`.

## Summary

Upstream renders Kanidm's web UI inside the server. Its handlers in `server/core/src/https/views` call the server actors
directly and return HTML. This design replaces them with:

- a documented HTTP API that covers every browser interaction, including login, and
- a separate browser client, written in TypeScript and React, that uses only that API.

`kanidmd` serves the built client as static files from its own origin. There is no second service, and Node.js is needed
only at build time.

The client replaced the earlier UI completely, in a single [cutover](#cutover). The fork had very few connected
applications and links to preserve, so addresses are chosen for clarity and not for compatibility. In this document,
"the earlier UI" is the one that upstream has.

The browser security rules and the first three server slices are specified in detail. Slice 4 is an outline. Slice 5
specifies each part of administration when that part is built.

## Goals

- Make every interaction of the earlier UI possible through the HTTP API.
- Keep authentication, authorisation, redirect and freshness decisions on the server.
- Support a modern component-based client for administration and self-service.
- Replace the earlier UI in a single cutover, and delete its templates, handlers and assets.
- Keep the `kanidm` CLI and other bearer-token API clients working.

## Non-goals

- Preserving the web UI or OAuth2 authorisation addresses of the earlier UI.
- Hosting the client on a different origin from the server.
- Changing access controls, schema, credential policy or the replication model.
- Completing the unfinished OAuth2 device flow. Its experimental page was removed with the earlier UI.
- Replacing `/v1` or SCIM with a new general-purpose API.

## Terms

- **Client**: the browser application. OAuth2 clients are always called "OAuth2 clients".
- **Elevated**: a session whose read-write privileges are currently active.
- **Reauthentication**: proving credentials again within an existing session.
- **Ambient credentials**: credentials a browser attaches automatically, meaning cookies and TLS client certificates.

## Architecture

```text
Browser
  |-- GET /ui/*                static client, served by kanidmd
  |-- /v1/*, /scim/v1/*        JSON API, using the session cookie
  |-- GET /oauth2/authorise    OAuth2 authorisation endpoint, handled by the server
  `-- GET /oauth2/callback     return from an external provider, handled by the server
```

The client displays state and submits choices. It must never be the source of a security decision. If the client hides a
button, the server must still reject the operation.

### Addresses

| Purpose                                 | Earlier                                        | Now                            |
| --------------------------------------- | ---------------------------------------------- | ------------------------------ |
| Web client                              | `/ui/*`                                        | `/ui/*`, with new page paths   |
| OAuth2 authorisation                    | `/ui/oauth2`                                   | `/oauth2/authorise`            |
| Return from an external login provider  | `/ui/login/oauth2_landing`                     | `/oauth2/callback`             |
| Site image                              | `/ui/images/domain`                            | `GET /v1/site/image`           |
| OAuth2 client image                     | `/ui/images/oauth2/{name}`                     | `GET /v1/oauth2/{name}/_image` |
| Credential management                   | `/ui/update_credentials`                       | `/ui/credentials`              |
| Reset, revoke and signup links in email | `/ui/reset`, `/ui/revoke`, `/ui/signup/verify` | Unchanged                      |

The email link paths are already clear, and the CLI and mail sender generate them, so changing them has no benefit.

`/` continues to redirect to `/ui`. Keeping the client under one prefix means an unknown API path returns `404` and
never the client's HTML.

`/oauth2/authorise` was only a JSON endpoint for bearer-token callers. Within this repository only the test suite used
it. It is now the browser address for every OAuth2 client, and has only `GET`. The JSON response was removed, together
with `POST /oauth2/authorise`, `/oauth2/authorise/permit` and `/oauth2/authorise/reject`. An `Authorization` header
still identifies the user, but does not change the response.

Discovery documents, `/.well-known/change-password`, `/.well-known/passkey-endpoints` and the integration documentation
have the new addresses. Old addresses are not redirected. Those under `/ui` show that the page does not exist, once the
user has signed in, and the others return `404`.

### Which API to use

| Need                                           | API                                            |
| ---------------------------------------------- | ---------------------------------------------- |
| List, search, view and edit entries            | SCIM, with `extAccessCheck` for permissions    |
| Specific actions, such as resetting a secret   | Existing `/v1` action endpoints                |
| Session, login, site information, OAuth2 steps | Existing `/v1` endpoints plus those added here |

`extAccessCheck` returns the caller's effective access to each entry. The client uses it to decide which controls to
show. It must not infer permissions from membership of built-in groups, because deployments can delegate access in other
ways.

SCIM already supports filtering, sorting and paging. The server currently loads and sorts the full result before taking
a page, so paging limits response size but not server work. This is acceptable to begin with and should be measured with
a large synthetic dataset.

## Current coverage

| Interaction                               | JSON API today               | Work required                                   |
| ----------------------------------------- | ---------------------------- | ----------------------------------------------- |
| Password, TOTP, backup code and key login | `/v1/auth`                   | Fix cookie mode                                 |
| Login through an external provider        | Refused                      | Return a redirect step                          |
| Elevation                                 | `/v1/reauth`                 | None beyond cookie mode                         |
| Reauthentication without elevation        | None                         | Add an endpoint                                 |
| Logout                                    | `/v1/logout`                 | Clear cookies, add `POST`                       |
| Session state                             | Partial, `/v1/self`          | Add an endpoint                                 |
| Site name and enabled public features     | None before login            | Add an endpoint                                 |
| Credential update and reset links         | `/v1/credential/*`           | None required for coverage                      |
| Revoke a reset link                       | None                         | Add an endpoint                                 |
| Profile                                   | SCIM                         | None required for coverage                      |
| Applications list                         | `/v1/self/_applinks`         | None required for coverage                      |
| RADIUS secret, device enrolment           | `/v1/person/{id}/...`        | None; the client draws the QR code              |
| Signup and account recovery               | None                         | Add endpoints                                   |
| OAuth2 sign-in and consent                | Bearer token only, `/oauth2` | Add a flow for browser sessions                 |
| Administration                            | `/v1` and SCIM               | Improve types and error codes, one area at once |

## Browser security rules

These rules apply to every slice.

### Same origin only

The API does not enable CORS for browser sessions. Existing CORS behaviour on OAuth2 protocol endpoints is unchanged.

### Request origin check

Add middleware covering `/v1`, `/scim/v1` and any other state-changing route that accepts a cookie. It applies when a
request relies on ambient credentials, meaning it has no `Authorization` header and carries a Kanidm cookie or a TLS
client certificate.

1. If `Sec-Fetch-Site` is present, allow `same-origin`. Also allow `none` for `GET` and `HEAD` only. Reject other
   values.
2. Otherwise, if `Origin` is present, it must exactly match the configured server origin.
3. Otherwise, allow `GET` and `HEAD`, and reject other methods.

For `/v1` and `/scim/v1` the check covers all methods, because some existing `GET` endpoints change state. These include
`/v1/logout` and the credential update endpoints.

Below `/ui` there are only static pages, so the check does not cover them. They must stay reachable from emailed links,
OAuth2 clients and external login providers. Opening one changes nothing by itself: the client can begin to edit
credentials when `/ui/credentials` opens, but the server only makes changes that the user then saves. The existing
OAuth2 protocol endpoints do not accept cookies and are not covered.

Some routes set or clear the session cookie even when the request carries no credentials, which is what a browser sends
when `SameSite` withholds the cookies. For `/v1/auth` and `/v1/logout`, a browser header that is present must therefore
be valid whether or not the request carries ambient credentials. Another site can then neither log a browser in nor log
it out.

Exceptions:

- Requests using an `Authorization` header are not affected. This covers the CLI and API integrations.
- `/v1/auth` begins without a session, and `kanidm_client` keeps a cookie store. For this endpoint, rule 3 allows
  requests with neither header. A header that is present must still be valid, which prevents another site from logging a
  user in to an account of its choosing.
- `kanidm_client` also keeps the in-progress login cookie after a login ends, and can then make a request without a
  token. When both headers are missing, that cookie alone does not cause a rejection. Only `/v1/auth` uses it. This does
  not apply to the in-progress cookie of cookie mode, which only browsers have.
- Non-browser users of TLS client certificates also send neither header. Requests that carry a certificate but no Kanidm
  cookie are therefore allowed when both headers are missing. A header that is present must still be valid.
- `/oauth2/authorise`, `/adfs/oauth2/authorize`, its `v2.0` form and `/oauth2/callback` are designed for cross-site
  navigation. They must not make a change on arrival unless the request is bound to a valid server-issued transaction.

A header with more than one value is not valid. The comparison uses the configured origin, never the `Host` header. A
rejection returns `403`, makes no change, and logs the operation ID and path without cookies or tokens.

### Session cookie

- The bearer cookie stays `HttpOnly`, `Secure` and `SameSite=Lax`.
- In cookie mode, the token must never appear in a response body.
- The client must not store session, credential update or consent tokens in `localStorage`, `sessionStorage` or URLs.

The bearer cookie is currently scoped to the domain, so browsers also send it to subdomains. It becomes host-only, so
only the server's own host receives it. Servers with different host names will need separate logins. The origin check is
still required, because sibling subdomains count as the same site for `SameSite`.

A browser that used an earlier version can still have the domain-wide cookie. It can keep and send both, and browsers
differ in which they send last, which is the one that the server uses. Every response that sets the bearer cookie
therefore also removes the domain-wide one, so that the browser has only the new session after a login or elevation. The
removal comes first, as a browser that treats the two as one cookie would otherwise lose the new session. This does not
remove a cookie of a former domain name. The server never tries another cookie if the one that it uses is not valid.

### Content security policy

Every response has this policy, unless it has one of its own:

```text
default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:;
font-src 'self'; connect-src 'self'; manifest-src 'self'; base-uri 'none';
form-action 'self'; frame-ancestors 'none'
```

It must not include `unsafe-inline` or `unsafe-eval`. A component that needs either must be configured, replaced or
omitted. The exceptions that the earlier UI needed are removed.

### Dependencies

Client packages run with the authority of an elevated administrator. Direct dependencies are kept few and justified in
review. The lockfile is committed, CI installs from the frozen lockfile, install scripts are disabled unless explicitly
approved, and newly published versions wait for a cooling-off period. All assets are served locally.

## Slice 1: session, site information and logout

This slice gives the client what it needs to start, show the signed-in user and sign out.

Field names use `snake_case`. Timestamps use RFC 3339. Responses must not be cached, except for successful reads of
[published branding images](#get-v1sitebrandingdigest).

### `GET /v1/site`

Public. Returns only what the login page needs.

```json
{
  "display_name": "Example",
  "has_image": true,
  "signup_enabled": false,
  "recovery_enabled": true,
  "email_login_enabled": false
}
```

`email_login_enabled` says whether people can also begin a login with an
[email address](#signing-in-with-an-email-address). The login page only uses it for its texts.

The image is served without authentication from `GET /v1/site/image`. It returns `404` when `has_image` is `false`.

A usable published theme adds an optional `branding` object from the same committed domain snapshot. It contains
`format`, `revision`, the configured presentation settings and the SHA-256 digests of occupied image slots. Format 1
supports `centred` and `split` layouts. The object is omitted for unset or unavailable branding. The
[public JSON contract](ui_branding.md#json-contract) gives the field names and defaults. The legacy image keeps its
existing fallback and caching rules.

### `GET /v1/site/branding/{digest}`

Public. The digest is exactly 64 lowercase hexadecimal characters. The server serves the bytes only if they belong to
its current usable branding snapshot, with `image/png` or `image/webp`, `nosniff` and an image CSP of
`default-src 'none'; sandbox; frame-ancestors 'none'`. Successful reads and matching `304` responses carry a strong ETag
and `Cache-Control: private, max-age=3600, immutable`. The server checks local membership before evaluating
`If-None-Match`. Missing digests return a non-cacheable `404`, including on a lagging replica.

### `GET /v1/session`

Returns `200` for all three normal states, so the client can start without treating an ordinary logged-out visit as an
error.

```json
{
  "state": "authenticated",
  "session_id": "66666666-7777-4888-9999-aaaaaaaaaaaa",
  "uuid": "11111111-2222-4333-8444-555555555555",
  "spn": "alice@example.com",
  "display_name": "Alice",
  "ui_hints": ["credentialupdate"],
  "expires_at": "2026-01-01T12:00:00Z",
  "privilege": {
    "state": "active",
    "expires_at": "2026-01-01T10:10:00Z"
  }
}
```

```json
{ "state": "anonymous" }
```

```json
{ "state": "expired" }
```

- `session_id` identifies this session in the [list of login sessions](#sessions), so that the client can mark it.
- `privilege.state` is `active`, `reauth_required` or `read_only`.
- `privilege.expires_at` is present only when the state is `active`.
- `expires_at` is `null` when the session has no expiry.
- `ui_hints` uses the existing `UiHint` serialisation. The example value is illustrative.

The handler must validate the session against the database, as `/v1/auth/valid` does. The metadata attached during
request extraction is not sufficient by itself. A revoked session must not be reported as authenticated.

`AuthenticatedSessionMetadata` does not currently expose the display name or expiry times. Extend it from the validated
token instead of parsing the token again in the handler.

API tokens are not interactive sessions and receive `401`. A token that is no longer valid, of either type, is reported
as `expired` or `anonymous`. A revoked session is reported as `expired`. A backend failure is an error and must not be
reported as `anonymous`.

### `POST /v1/logout`

Ends the session and clears the bearer, in-progress login and [transaction](#transaction-cookie) cookies. It clears them
even when the session has already expired. It returns `200` with a `null` body and is safe to repeat.

Sessions are recorded shortly after they are issued. Logging out before then also ends the session. The later record
completes the details of the revoked session and does not restore it.

A TLS client certificate is not a session that can end. If a request has both a certificate and a bearer token, logout
ends the session of the bearer token.

The cookies are cleared whether or not the request included them. Token mode and
[cookie mode](#in-progress-login-cookie) have different in-progress login cookies, and both are cleared. The domain-wide
bearer cookie of earlier versions is cleared too, because it is persistent. The other cookies of the earlier UI are not,
because the server no longer reads them.

`GET /v1/logout` remains because `kanidm_client` uses it, and gains the same cookie clearing.

### Cookie mode for `/v1/auth` and `/v1/reauth`

When a login or reauthentication was started with `"issue": "cookie"`:

- `AuthState::Success` contains an empty string instead of the token. This keeps the existing response shape.
- The bearer cookie is persistent and uses the attributes above. One shared function sets it everywhere.
- The in-progress login cookie is cleared with the same domain and path used to set it. Slice 2 gives cookie mode
  [its own cookie](#in-progress-login-cookie). The cookie of token mode is host-only with the path `/v1`, which is now
  stated explicitly and not left to the browser's default.

Token mode is unchanged. No caller in this repository uses cookie mode through the JSON API.

### Errors

Existing endpoints keep their current error bodies. Every response already carries `X-KANIDM-OPID`, and the client shows
that value with unexpected errors.

A `403` does not say whether elevation would help. The client checks `/v1/session`:

- `reauth_required`: offer elevation, then let the user retry.
- `active` or `read_only`: explain that the account cannot perform the action.

The client must not repeat a failed change automatically after elevation. The user confirms it again.

New endpoints use the existing `OperationError` JSON form. Known user errors that currently return `500` should be
mapped to suitable `4xx` codes as each administration area is delivered.

## Slice 2: login and elevation

The client uses `/v1/auth` and `/v1/reauth` in cookie mode. For passkeys and security keys it passes the server's
challenge to the browser's WebAuthn API and returns the result.

The request and response types of `/v1/auth` and `/v1/reauth` do not change, apart from the additional
[state for external providers](#external-providers) of `/v1/auth`. The body of `/v1/reauth` remains `"cookie"` or
`"token"`.

### Signing in with an email address

If `domain_allow_email_login` is `true`, the `username` of `init2` in `POST /v1/auth` can also be an email address of
the account. It is off by default. Only the first step of a login uses it. LDAP, UNIX logins and every API that names an
entry work as before.

- The server first looks for a name, SPN or UUID as always. Only if there is none, it looks for an account with this
  address, ignoring case. An address that belongs to more than one account, a group or a deleted account is not found.
- Not found has the same answer for an address and a username. After that, everything depends on the account that was
  found, and nothing on how it was found.
- No answer before the login succeeds contains the username. The client shows what the user entered. The `login_hint`
  for an external provider is then also what the user entered, and not the name that the account has there.
- The search uses the existing index for parts of an address, which ignores case, and then compares whole addresses. It
  never searches without an index. Uniqueness of addresses still depends on their case.

### `POST /v1/reauth/_verify`

Starts reauthentication using `ReauthRequest::VerifyCredentials`. It confirms the user's credentials without granting
elevation. The request and response otherwise match `/v1/reauth`, and `/v1/auth` continues it in the same way.

Success issues a session token that is not elevated. In cookie mode it replaces the token of the browser, so an elevated
browser has to elevate again. As with every replaced token, the server still accepts an earlier token. An elevated one
keeps its elevation until that expires, or the session ends.

### In-progress login cookie

Cookie-mode logins use a new cookie, `__Host-login`. `kanidm_client` relies on the existing name, which remains for
token mode. The new cookie is signed, `HttpOnly` and `SameSite=Lax`. It contains only the session ID, creation time and
return destination, and never a password or TOTP. A signature does not hide the content, so nothing secret can be added.

- The `__Host-` prefix makes browsers require `Secure`, the path `/` and no domain. A compromised sibling subdomain can
  then not set this cookie, with which it could log a browser in to an account of its choosing.
- `/` is also the only path that covers both `/v1` and `/oauth2/callback`.
- `SameSite=Lax` is needed because the cookie must be available when a user returns from an external provider.
- The browser removes it after 5 minutes, which is how long the server keeps an in-progress login. The server also
  checks the creation time.

These cookies are signed with a key generated when the server process starts. An in-progress login therefore does not
survive a restart or move between servers. This is an existing limitation, and load balancers need session affinity
during login.

This cookie alone continues a cookie-mode login. The client never reads or sends `X-KANIDM-AUTH-SESSION-ID`, and the
server does not return it in cookie mode. `/v1/auth` selects the login that a step belongs to as follows:

1. `init` and `init2` begin a new login. `init2` with `"issue": "cookie"` is cookie mode, and everything else is token
   mode.
2. Any other step with the `X-KANIDM-AUTH-SESSION-ID` header continues that token mode login.
3. Otherwise, a valid `__Host-login` cookie continues that cookie-mode login. The step must name it with the query
   parameter `sessionid`, which has the value of `sessionid` in the response that began the login.
4. Otherwise, the existing cookie continues a token mode login, if the step has no `sessionid` parameter.

Tabs share the cookie, so a login that begins in one tab replaces that of another. The parameter then prevents a
credential from reaching the wrong login. If it is missing or different, the server answers `invalidsessionstate` and
changes neither the login nor the cookies. The parameter does not identify a login without the cookie.

The new cookie is cleared when its login succeeds or is denied, on `/v1/logout`, and when the browser uses token mode
instead.

### External providers

External providers are only for logging in. The resulting session is `read_only`, and `/v1/reauth` and
`/v1/reauth/_verify` refuse it.

When a login that began with `init2` in cookie mode reaches an external provider step, the API returns a new state
containing only the provider URL. A reauthentication never returns this state.

```json
{ "sessionid": "...", "state": { "external": { "location": "https://provider.example/authorise?..." } } }
```

The client navigates to it. The server refuses a location that is not `http` or `https`. The client accepts only
`https`, so the authorisation endpoint of a provider must use it. Token mode continues to return `denied`, so the CLI
and API clients never receive an unknown state.

The provider returns the browser to `/oauth2/callback`. The server validates the response and exchanges the code and any
secrets. Provider secrets, codes and access tokens are never sent to the client. A request to a provider ends after 30
seconds.

- **Success** sets the bearer cookie, clears the in-progress cookie and redirects to the return destination.
- **Every failure** clears the in-progress cookie, leaves an existing session as it was, and redirects to
  `/ui/login/external-failed?opid=<operation ID>`. This includes an error from the provider, a denied login, a missing
  or invalid cookie, a state that does not match, and a failed exchange. The address contains nothing from the provider,
  no reason and no destination. The reason is logged without codes, secrets or tokens.

The callback is a navigation from another site, so the request origin check does not apply to it. Instead, it can
complete a login only when both of these are true:

- The browser has the signed cookie of the login. Someone who begins a login and sends its callback address to another
  person can then not log that person in to their own account.
- The `state` value matches the one that the server created for that login. Another site can then not add a code of its
  own to a login that the browser began.

The `state` is checked before the code is used. A login accepts one code, so a repeated callback fails, without ending
an exchange that is in progress. Requests to the provider do not follow redirects, because they contain the code and
tokens.

Any site can cause a callback that fails. This clears the cookie, so the user has to begin again. During a login of
another type it does not count as a failed credential.

#### Address registered with the provider

A provider returns users only to registered addresses, and the authorisation request and code exchange must contain the
same one. This is always `/oauth2/callback` at the origin of the server. The earlier UI used `/ui/login/oauth2_landing`,
which is no longer served, so an operator must register the new address before upgrading.

### Return destinations

After login or elevation, the client may return only to a path within `/ui`. After an external provider, the server
redirects there itself. The optional query parameter `return_to` of `/v1/auth` sets this destination when `init2` begins
a cookie-mode login. Without it, the destination is `/ui/`. The reauthentication endpoints do not have this parameter,
because the browser stays in the client.

The server stores the destination in the in-progress cookie, and validates it both then and when it is used. An invalid
value is refused with `400` and starts nothing. The value must:

- be `/ui`, or begin with `/ui/` or `/ui?`
- have at most 2048 bytes, all of them printable ASCII without spaces, backslashes, double quotes or `#`
- contain no encoded control character or backslash
- have no `.` or `..` segment and no encoded `.`, `/` or `%` in its path

This excludes absolute and scheme-relative URLs, and paths that a browser or proxy could resolve to somewhere outside of
`/ui`. The client percent-encodes other characters.

`/ui/authorise?tx=<id>` is a valid destination, so a login can return to an OAuth2 authorisation request.

## Slice 3: OAuth2 sign-in and consent

This is the highest-risk slice, because it issues authorisation codes.

### Flow

1. An OAuth2 client sends the browser to `/oauth2/authorise`. Discovery documents contain this address.
2. The server validates the request. If it can complete or reject it immediately, it redirects to the OAuth2 client.
3. Otherwise, the server stores the validated request in a signed transaction and redirects to `/ui/authorise?tx=<id>`.
   No OAuth2 parameters are placed in this URL.
4. The client asks the server for the next step, displays it, and repeats until the server returns a destination.

| Endpoint                          | Purpose                                    |
| --------------------------------- | ------------------------------------------ |
| `GET /oauth2/authorise`           | Begin, from an OAuth2 client               |
| `POST /v1/authorise/{tx}/_next`   | Evaluate the transaction and return a step |
| `POST /v1/authorise/{tx}/_permit` | Submit the consent token and complete      |
| `POST /v1/authorise/{tx}/_reject` | Decline, and return the rejection location |

`_next` is a `POST` because evaluating a request can issue an authorisation code.

### `GET /oauth2/authorise`

This accepts the parameters of an OAuth2 or OpenID Connect authorisation request. The response is always `303`:

| Destination                                | When                                                               |
| ------------------------------------------ | ------------------------------------------------------------------ |
| The OAuth2 client, with a code             | The user has already consented, or this OAuth2 client does not ask |
| The OAuth2 client, with an error           | `prompt=none`, and it can't complete                               |
| `/ui/authorise?tx=<id>`, and sets a cookie | The user has to do something, or is denied                         |
| `/ui/authorise/failed?opid=<operation ID>` | The request is not valid, does not fit in the cookie, or fails     |

A request that is not valid never returns to the OAuth2 client, because its redirect address can't be trusted. The
address of the failed page contains nothing else. The reason is in the log with the operation ID. The syntax of the
scopes is also checked at this point. Whether the user may have them is only known after the login.

`GET` and `POST /adfs/oauth2/authorize` and `/adfs/oauth2/v2.0/authorize` have the same responses, for OAuth2 clients
with [ADFS compatibility](../../integrations/oauth2.md#adfs-compatibility). Only the validation of the request differs,
and the transaction records that it began at one of these addresses. The other steps are the same. If the resource is
missing or is not one of the client, but the redirect address is valid, the application gets the error `invalid_target`,
even without `prompt=none`.

Such a client can ask for `response_mode=form_post`. The address that the browser goes to is then always
`/adfs/oauth2/response`, and the cookie `__Host-authorise-response` has the response. That page is the only one that is
not part of the client. It is a form of the protocol, in which applications look for the name `hiddenform`, and it needs
a policy of its own: no script other than the one that submits it, and no form to another scheme than that of the
registered redirect address. The cookie is signed, `HttpOnly`, `Secure` and `SameSite=Lax`, has a maximum age of one
minute, and is removed by the page and on logout. The address has the ID of the transaction, which must match that of
the cookie. As with the transaction cookie, a later response in another tab replaces it. The code is never in an
address. The standard endpoints don't have this mode.

Otherwise, only the third of these changes the cookies. In particular, a request with `prompt=none` or an invalid
request does not affect a transaction that is in progress in another tab.

With `prompt=none`, the errors are `login_required` if there is no session or it is not recent enough,
`interaction_required` if the user has not consented, and `access_denied` if the user may not use the OAuth2 client.

An error returns the `state` of the request, as a code does. Both keep the query of the registered address. Earlier
versions left out the `state` of an error, and the query of an error or a fragment.

### Transaction cookie

The transaction is only in the cookie `__Host-authorise`. The server stores nothing until the transaction ends. The
cookie is signed with the same key as the [in-progress login cookie](#in-progress-login-cookie), so it also needs
session affinity and does not survive a restart.

- It is `HttpOnly`, `Secure` and `SameSite=Strict`, with the path `/`, no domain and a maximum age of 15 minutes.
  `Strict` is possible because only requests of the client to `/v1` need it. The browser keeps the cookie while the user
  is at an external provider.
- It contains a random ID, the time of creation, and the parameters of the request that the server uses. The browser can
  read these, so nothing secret can be added. The server ignores other parameters and does not store them.
- Browsers silently ignore a cookie that is too large. A request whose cookie, with its name and attributes, has more
  than 4096 bytes is therefore refused with the failed page. An OAuth2 client can use about 2 KB for `state`, `nonce`
  and its other parameters.
- It is removed when the transaction ends and on logout. An error does not remove it.

The ID in the address must match that of the cookie. The server also checks the time of creation.

A transaction **ends** when `_permit` or `_reject` succeeds. The server then refuses it, even if a browser still sends
the cookie. Of several decisions that are made at the same time, only one succeeds. The server keeps the IDs of these
transactions in memory until their cookies have expired. A restart discards them together with the signing key.

### Steps

`_next` has no request body. `_permit` and `_reject` accept only:

```json
{ "consent_token": "..." }
```

Each returns `200` and a step. The client must refuse a step that it does not know. `_permit` and `_reject` always
return a `redirect` step.

`account` is the one that the server decided the step for. The session can change at any time, for example in another
tab, so the client must display this account, and ask again if the session belongs to another one.

`login`: the user has to log in, even if there is a session. `login_hint` is the username to begin with, or `null`. If
there is no session, it is a suggestion of the OAuth2 client, which can be anything. The client logs in with
`return_to=/ui/authorise?tx=<id>`, and then asks for the next step.

```json
{ "step": "login", "client_name": "Grafana", "login_hint": "alice" }
```

`verify`: the user has to confirm their credentials with [`/v1/reauth/_verify`](#post-v1reauth_verify). The client then
asks for the next step.

```json
{
  "step": "verify",
  "client_name": "Grafana",
  "account": { "uuid": "...", "spn": "alice@idm.example.com" }
}
```

`consent`: the user decides whether the OAuth2 client may have access. `scopes` has every scope that would be granted,
including those that the server adds. `pii_scopes` names the personal data that these give access to. `email` is the
address that the client will receive, or `null` if it receives none. `resources` has the audiences of the access token
that the client asked for with [RFC 8707](../../integrations/oauth2.md#resource-indicators), and is empty if it didn't
name any. An ID token is still for the client itself. The page shows the resources on their own, apart from the name of
the application. A `dynamic_consent` step has the same field. The older consent page and API show it after the name
instead. The consent token is valid for 5 minutes, and only for this transaction, user, session and OAuth2 client. Each
`consent` step has a new token. If any of the resources is removed meanwhile, `_permit` refuses the consent token, and
the next step returns to the application with `invalid_target`.

```json
{
  "step": "consent",
  "client_name": "Grafana",
  "account": { "uuid": "...", "spn": "alice@idm.example.com" },
  "scopes": ["email", "openid"],
  "pii_scopes": ["email", "email_verified"],
  "email": "alice@example.com",
  "resources": [],
  "consent_token": "..."
}
```

`redirect`: the client navigates to the location, which can have the scheme of an application.

```json
{ "step": "redirect", "location": "https://grafana.example/callback?code=..." }
```

`denied`: the user may not use this OAuth2 client. This also applies to `anonymous`.

```json
{
  "step": "denied",
  "client_name": "Grafana",
  "account": { "uuid": "...", "spn": "alice@idm.example.com" }
}
```

At any step, the user can continue with another account. The client begins a new cookie-mode login without logging out,
and then asks for the next step. The transaction remains, and the new session decides the step. A consent token of the
earlier session is then refused with `invalidsessionstate`. Logging out instead ends the transaction in this browser.

`_next` has no effect on the transaction. It can be repeated after a network failure, also when it returned a code: it
then issues another one, and an unused code expires after a minute. `_permit` and `_reject` can't be repeated after they
succeed. If the response is lost, the user has to begin again from the OAuth2 client, which does not ask for the consent
again.

### Errors of the steps

The body is an `OperationError`. No error changes the cookies or the consent of the user.

| Status | Error                       | Endpoints            | Meaning and action of the client                                   |
| ------ | --------------------------- | -------------------- | ------------------------------------------------------------------ |
| `400`  | `ui0003invalidoauth2resume` | All                  | The transaction can't continue. Begin again from the OAuth2 client |
| `400`  | `invalidsessionstate`       | `_permit`, `_reject` | The consent token is not valid for this. Ask for the next step     |
| `401`  | `notauthenticated`          | `_permit`, `_reject` | There is no session. Ask for the next step                         |
| `401`  | `sessionexpired`            | `_permit`, `_reject` | The session has ended. Ask for the next step                       |
| `403`  | `sessionmaynotreauth`       | `_next`              | A new login is required, but the user has a TLS client certificate |
| `403`  | `accessdenied`              | All                  | The [origin check](#request-origin-check) refused the request      |

A transaction can't continue if the browser has none, it is altered or has expired, another tab replaced it, the address
contains another ID, or it has ended. This also applies if the request is no longer valid, for example because the
OAuth2 client was removed, or its address is no longer registered. `_permit` and `_reject` check this again. The log
contains which of these it was.

`invalidsessionstate` means that the consent token has expired or is altered, or belongs to another user, session or
transaction. `_permit` also returns it if the access of the user has changed since they were asked, or if the request
requires a recent login and the session is not the one that was verified. Nothing is recorded in these cases.

A body that is not valid JSON of this form receives a `4xx` response in plain text.

### Recent logins

`prompt=login` and `max_age` require that the user logged in recently. The server decides this from two times: when it
created the transaction, and when the credentials of the session were verified. The latter is only known in whole
seconds. A session is recent enough if:

```text
second of the verification > second of the request - max_age
```

`prompt=login` is the same as `max_age=0`, and the limit for `max_age` is one day.

- Returning from the login page is not evidence, so the client can't claim that the user logged in.
- With `max_age=0`, a login in the same second as the request is refused, because it could be an earlier one. A user who
  logs in very quickly would then have to do it twice. `_next` therefore waits until that second has passed before it
  asks for a login, or denies access. This is less than a second, and does not apply to a larger `max_age`.
- The age is that at the time of the request. It does not increase while the user reads the page.
- `_permit` checks this again. Reauthentication does not change the session ID, so the consent token alone does not show
  that the session is still the verified one.

Only a session that can be elevated can be verified. The server asks all others for a `login`, with the name of the user
as the `login_hint`. These are sessions of external providers, sessions that always have privileges, API tokens, and a
session in the first moments before it is recorded. A new login with an external provider satisfies the request. Whether
that provider asks the user again is its own decision.

A TLS client certificate identifies the user in every request, without any action of the user. It never satisfies
`max_age=0`. It also has precedence over a session, so another login would have no effect. The server refuses such a
request.

### Requirements

- **Freshness is decided by the server.** When an OAuth2 client requires a recent login, the request proceeds only if
  the credentials of the session were verified [recently enough](#recent-logins). Returning from the login page, or
  claiming to have done so, is not evidence of a fresh login. Whole-second timestamps must not let an earlier login
  pass.
- **Transactions are bound and short-lived.** A transaction is signed, tied to the browser by an `HttpOnly` cookie, and
  expires after 15 minutes. The ID in the URL must match the cookie. It is an identifier, not a secret.
- **Transactions are used once.** A transaction can't be used after it issued a code through `_permit` or was declined.
- **Tabs do not interfere.** If a second request replaces the first, the first tab receives an error. It must never
  approve the second application, so the consent token also belongs to one transaction.
- **Consent stays bound to the session.** The existing checks on user, session ID and expiry are preserved. Consent
  tokens are held in memory only.
- **Redirect locations come from the server.** The client navigates only to a `location` from the API. The server
  returns only a location that passed the existing redirect URI checks. It refuses the schemes `javascript`, `vbscript`,
  `data`, `blob`, `filesystem`, `about`, `view-source` and `file`, even if they are registered. Registered application
  schemes continue to work.
- **Invalid requests never redirect.** The existing protection against malicious OAuth2 client configuration remains.
- **`prompt=none` never shows a page.** It completes or rejects before the client is loaded.
- **Codes are not logged.** Responses use `no-store`, and locations and tokens are excluded from logs.

## Slice 4: self-service and public account pages

| Endpoint                                | Purpose                                             |
| --------------------------------------- | --------------------------------------------------- |
| `POST /v1/account_request/_challenge`   | Create an anti-spam challenge and set its cookie    |
| `POST /v1/account_request/_signup`      | Request an account                                  |
| `POST /v1/account_request/_recover`     | Request a recovery email                            |
| `POST /v1/account_request/_verify_info` | Show the username and display name for confirmation |
| `POST /v1/account_request/_verify`      | Confirm signup and return a credential reset token  |
| `POST /v1/credential/_revoke_intent`    | Revoke a credential reset link                      |
| `GET /v1/oauth2/{name}/_image`          | The image of an application that the caller can see |

- Signup and recovery keep the proof-of-work challenge, the fixed response deadline and the same success response
  whether or not the account exists. Rejected challenges also receive that response.
- Disabled features return `403`, and are still enforced on the server.
- Tokens are sent in request bodies, not URLs.
- Opening an emailed link must not verify an account or use a token. The user must confirm on the page.
- When a page opens with a token in its URL, the client reads it and immediately removes it from the address bar. The
  page has a referrer policy that keeps the URL out of all requests before that. Only the page itself keeps the token,
  so leaving the page forgets it.

None of the endpoints for account requests, nor `_revoke_intent`, needs a session. Their responses must not be cached.
The endpoints for account requests are not served with the `WriteReplicaNoUI` role, as today.

### Requesting an account or a recovery email

`_challenge` has no request body. It sets the existing `csrf-nonce` cookie, which is signed and `SameSite=Strict`, and
returns:

```json
{ "nonce_hex": "…", "mask_hex": "0003ffff", "timestamp_hex": "…" }
```

It returns `403` if both signup and recovery are disabled.

The client finds a 4 byte `solution` for which the first 4 bytes of
`HMAC-SHA256(key = nonce, email ‖ solution ‖ timestamp)`, masked with `mask`, are zero. The email address is the exact
UTF-8 text of the request. The timestamp is the server's time in milliseconds as 8 bytes, and all numbers are
big-endian. The client returns the timestamp as it was given, so an incorrect clock on the user's device has no effect.
The server accepts it for 30 seconds, as today.

```json
{
  "username": "lena.fischer",
  "display_name": "Lena Fischer",
  "email": "lena@example.com",
  "solution": { "timestamp_hex": "…", "solution_hex": "…" }
}
```

`_signup` takes this body, and `_recover` the same without the names. Both return `200` with `null` after the fixed
deadline of 500 milliseconds, for every outcome except a disabled feature or a body that is not valid JSON of this form.
The client therefore says that an email arrives _if_ the details can be used. It checks the form of the username and
address itself, as the server's answer never says that they are wrong.

A solution takes about a second on a phone, during which the page must stay responsive. The client requests a challenge
when the user submits the form, and a new one if it could not solve it within 20 seconds.

### Confirming an account and revoking a link

The request body of `_verify_info`, `_verify` and `_revoke_intent` is the token as a JSON string, as it already is for
`/v1/credential/_exchange_intent`.

- A token can't be used after the time that the email states, even if the request has not been purged yet.
- `_verify_info` returns `{"username": "…", "display_name": "…"}` and changes nothing.
- `_verify` creates the account and returns the existing `CUIntentToken`, which the client exchanges to let the user set
  their credentials. The request has reserved the username and email address until then, so nobody else can have taken
  them. It works once. If its response is lost, the client explains that the account can exist already, and that the
  user can recover it.
- `_revoke_intent` returns `null`. It is refused if the link was used or revoked before, because reporting success would
  tell somebody whose link was misused that nothing happened.

All of them return `404` for a token that is unknown to this server.

### Changing credentials

The client uses the existing endpoints. It begins with `GET /v1/person/{id}/_credential/_update` for the user's own
account, which needs an elevated session, or with `/v1/credential/_exchange_intent` for a reset link, which needs none.
Both return a credential session, whose token is only kept in the memory of the page:

- Reloading the page of one's own account begins a new credential session, as long as the session is elevated. Reloading
  the page of a reset link asks for the code again. The link continues to work until its credentials are saved.
- The page asks before unsaved changes are lost, and cancels the credential session when the user leaves.
- Nothing changes until the user saves. A credential session ends after 15 minutes, which the server enforces. It
  outlasts the elevation that began it, as it does today.
- Saving is refused if the credentials of the account changed after the credential session began, for example in another
  tab, with a command line tool or by using a backup code. Otherwise it would undo that change, and could restore a
  credential that was removed because it was compromised. This applies to every client, but not to credentials that the
  session has no access to, as saving does not write these.
- The user can only save changes that they have seen. If the answer to a change was lost, the client asks the server
  what was prepared, and shows it. New backup codes have to be shown before they can be saved.

The client shows what the server reports in `CUStatus`, and never predicts policy. It creates QR codes and the
fingerprints of SSH keys itself.

"Use another device" creates a reset link for the user's own account that is valid for 15 minutes, with
`GET /v1/person/{id}/_credential/_update_intent/900`. The network password is the existing RADIUS secret.

These errors currently return `500`, except for `cu0011credentialschanged`, which is new. Their JSON form does not
change:

| Error                                                                            | New status | Meaning                                                  |
| -------------------------------------------------------------------------------- | ---------- | -------------------------------------------------------- |
| `wait`                                                                           | `404`      | The reset link is unknown to this server, or new         |
| `invalidstate`, `invalidrequeststate` for a credential session                   | `409`      | The credential session has ended, or is not at that step |
| `cu0004sessioninconsistent`                                                      | `409`      | The credentials don't satisfy the account policy         |
| `cu0005intenttokenconflict`, `cu0006intenttokeninvalidated`                      | `409`      | The link was opened again, or revoked                    |
| `cu0011credentialschanged`                                                       | `409`      | The credentials were changed since the session began     |
| `duplicatelabel`, `duplicatekey`                                                 | `409`      | The name or SSH key is already in use                    |
| `invalidlabel`                                                                   | `400`      | The name of an SSH key is not valid                      |
| `cu0001webauthnattestationnottrusted`, `cu0002webauthnregistrationerror`         | `400`      | The passkey can't be accepted                            |
| `sc0003mailsyntaxinvalid`, `sc0016inamesyntaxinvalid`, `sc0026utf8syntaxinvalid` | `400`      | A value of an entry is not valid                         |
| `as0001featuredisabled` to `as0003featuredisabled`                               | `403`      | Signup is disabled                                       |

`_exchange_intent` continues to return `401` for a link that has expired or was used, and so do the other endpoints
after the 15 minutes of a credential session. The client must not treat this as the end of the user's own session.

### Profile and applications

- The profile uses `GET /scim/v1/Person/{id}?extAccessCheck=true`, and saves with `PUT /scim/v1/Entry`. The client only
  sends attributes that the user changed, and shows a field as editable only if the caller can both set and remove it.
- [Custom person fields](#custom-person-fields) are shown with their labels, or with the name of a field without one.
- The list of applications uses `/v1/self/_applinks`. `GET /v1/oauth2/{name}/_image` returns the same as the current
  address of the image, and requires the same access.
- The `consent` step of [OAuth2 sign-in](#steps) gains `email`, so that the client can show the address itself.

### Sessions

| Endpoint                                            | Purpose                                   | New |
| --------------------------------------------------- | ----------------------------------------- | --- |
| `GET /v1/person/{id}/_oauth2_sessions`              | The OAuth2 clients that have access       |     |
| `DELETE /v1/person/{id}/_oauth2_sessions/{session}` | End the access of one of them             | Yes |
| `GET /v1/account/{id}/_user_auth_token`             | The login sessions, also those that ended |     |
| `DELETE /v1/account/{id}/_user_auth_token/{token}`  | End a login session, and access from it   |     |

- People can end their own sessions without elevation, because somebody who has lost a device should not be stopped by
  it. Ending those of others needs elevation and the permission to remove `oauth2_session` of that person.
- An OAuth2 session has `oauth_client_display_name` if the caller can see the client, and `authorised_at` if the
  client had a lifetime for grants when the person approved it. It then outlives its login session if the account policy
  allows it. `expires` moves each time that the client renews its tokens. It is the time at which access
  ends if the client doesn't do so again.
- An expired login session can still be in the list, because a client needs it. It can't be used to log in. `expired` says
  so, by the clock of the server.
- `POST /v1/logout` also ends the access that outlives the session if that session has expired in the meantime.
- `{session}` is the `id` of one session. The UUID of a client matches nothing.

## Slice 5: administration

Administration is delivered in four parts. Each has its own contract, and its server half comes first:

1. people and groups
2. OAuth2 clients
3. service accounts and their API tokens
4. adding and labelling [custom person fields](#custom-person-fields)

### What the user can administer

`GET /v1/self/_administration` tells the client which areas to offer:

```json
{
  "person": { "view": true, "create": true },
  "group": { "view": true, "create": false },
  "oauth2_client": { "view": false, "create": false },
  "service_account": { "view": false, "create": false },
  "custom_field": { "view": false, "create": false },
  "domain": { "view": false, "create": false }
}
```

- `view` is `true` if the user can see the name of at least one such entry other than their own.
  [Custom fields](#custom-person-fields) are not entries, and have their own rule. For `domain`, it is `true` if the
  user can see either the email login setting or the [branding setting](#settings).
- `create` is `true` if the user can create such an entry when editing is unlocked. It does not depend on the current
  [privilege](#get-v1session) of the session, which the client already knows. A `read_only` session can't create
  anything whatever the value is. It is always `false` for `domain`, which can't be created.

The server derives both from the access controls of the user, and never from the names of their groups. They only decide
what the client offers. Every request is checked by itself, so a wrong value can't permit anything.

A custom access control profile can permit creating only entries with certain names. The server can't tell this before
there is a name, so `create` is `false` for such a user. They can create the entry with the API instead.

An API token can use the endpoint, and the answer applies to its account.

### Lost access

The server decides what the user can see and change, and checks it again for every request. The client therefore has
only one rule for a user who loses access while a page is open, which is the same for all of administration:

- If the server refuses to give an answer again with `403` or `404`, the earlier one is removed. The query client does
  this in one place (`createQueryClient` in `src/session/queries.ts`), and the page shows the error. After any other
  failure, the earlier answer stays.
- An open dialog keeps what it was opened with, and always shows its result. What it lists from the server is the same
  answer that the page has, so both lose it together. A form that is part of what the server refuses, such as the one
  for the details of a person, closes with it.
- Nothing checks the access just before a change. The server refuses the change, and the dialog says so. If it matters
  what the user saw, the request names it, with a revision or the exact set, and the server compares that when it makes
  the change.
- The [branding](#settings) page is the exception to the last two rules. It loads the access again when the user returns
  or unlocks editing, and confirms nothing until that has succeeded. If the user can't change the branding, an open
  dialog stays and says so. If they can't view it, the page closes its dialogs, and ends unlocking that it has asked for.
  It never drops the draft because of that, and shows it again once they can.

This does not hide everything at once. Another answer about the same thing stays until it is loaded again, which happens
after each change and when the user returns to the page. They have seen it already, so hiding it earlier would add code
to every page and protect little.

Another account never sees any of this. Everything is removed when the account changes.

### People and groups

| Endpoint                                               | Purpose                                       | New |
| ------------------------------------------------------ | --------------------------------------------- | --- |
| `GET /scim/v1/Person`, `GET /scim/v1/Group`            | List or search the entries that the user sees | Yes |
| `POST /scim/v1/Person`, `POST /scim/v1/Group`          | Create an entry, and return it                | Yes |
| `GET /scim/v1/Person/{id}`                             | One person                                    |     |
| `GET /scim/v1/Group/{id}`                              | One group                                     | Yes |
| `PUT /scim/v1/Entry`                                   | Change attributes of an entry                 |     |
| `DELETE /scim/v1/Entry/{id}`                           | Move an entry to the recycle bin              |     |
| `POST`, `DELETE /v1/group/{id}/_attr/member`           | Add or remove direct members                  |     |
| `GET /v1/person/{id}/_credential/_update_intent/{ttl}` | Create a credential reset link                |     |

- `{id}` is a UUID, name or SPN. `/scim/v1/Person/{id}` and `/scim/v1/Group/{id}` return `404` for an entry of another
  type, or one that the user can't see.
- The lists accept the query parameters of `/scim/v1/Entry`.
- Creating an entry sets its classes, whatever the body says about them. The body contains the attributes, as in
  `{"name": "lena.fischer", "displayname": "Lena Fischer"}`. The generic `POST /scim/v1/Entry` has always failed,
  because nothing says which classes to use. It now returns `400`.
- Creating an entry returns it, so it fails for a user who could create the entry but not see it.
- Adding and removing single members means that two administrators can change a group at the same time without undoing
  each other's change. The client therefore never sends the full list of members.
- A reset link gives access to the account. The client shows it once, keeps it only in the memory of the page, and does
  not log it or put it in an address.

#### Searching

The server refuses to tell a user whether an entry matches a filter with an attribute that they can't read, so that
entry is missing from the result. The client therefore searches only the attributes that the user can read. It knows
these from `extAccessCheck` on the entries of an unfiltered list.

The filter parser accepted only a single comparison to the left of `and` and `or`. It now also accepts a group in
parentheses and `not (…)` there, as [RFC 7644](https://www.rfc-editor.org/rfc/rfc7644#section-3.4.2.2) requires. This
allows a search for groups without the built-in ones:

```text
(name co "ops" or description co "ops") and not (class eq "builtin")
```

`and` and `or` continue to have no precedence over each other, which departs from the standard. Mixed terms need
parentheses.

An interactive session can by default not list more than 1024 entries, which
[account policy](../../accounts/account_policy.md) can raise. The client then asks the user to search instead of showing
a part of the list as if it were everything.

Email addresses can't be searched for a part of an address, so the search of the client covers names, and the
description of groups. It includes the display name or the description only if the user can read it on every entry of
the first page. If access differs between entries, the search can miss some.

#### Pages

`/ui/people` and `/ui/groups` are lists, and `/ui/people/{uuid}` and `/ui/groups/{uuid}` show one entry.

- The search, page and tab that the user chose are in the history of the browser and not in the address. They return
  when the user goes back, and are not visible to others.
- The server states that nothing can be changed until editing is unlocked. Until then, the client offers what could be
  possible. Afterwards it offers only what `extAccessCheck` allows.
- The details of a group name every direct member, also those that the user can't see. The client shows these without a
  link.
- A dynamic group is a group whose members the server decides. The client never offers to change them, although access
  controls can allow it, because someone who is added by hand stays even if the filter excludes them. Changing such a
  group could also add members that are in the recycle bin, and restoring an entry added it as a permanent member. Now
  the filter only adds entries that are not deleted, and restoring an entry only adds it to groups that somebody had
  added it to.
- The client asks for an entry again each time that editing is unlocked, and acts on that answer.
- Responses of `/scim/v1` must not be cached. They now use `no-store`, as those of `/v1` do.
- Saving replaces the whole value of each attribute that the user changed. If two administrators change the same
  attribute at the same time, such as the email addresses, the later change wins, as in the earlier UI.

#### Errors

These currently return `500`. Their JSON form does not change:

| Error                                | New status | Meaning                                              |
| ------------------------------------ | ---------- | ---------------------------------------------------- |
| `sc0010datetimesyntaxinvalid`        | `400`      | A date is not valid                                  |
| `sc0027classsetinvalid`              | `400`      | The generic endpoint can't create entries            |
| `sc0029paginationoutofbounds`        | `400`      | The page begins after the end of the list            |
| `resourcelimit`                      | `400`      | Too many entries match, or the filter is too complex |
| `plugin` with `referentialintegrity` | `400`      | A member or manager doesn't exist                    |
| `notauthorised`                      | `403`      | The user can't reset the credentials of this account |

A date with a time zone other than UTC is now stored in UTC, as dates from other sources are.

### OAuth2 clients

| Endpoint                                                             | Purpose                                                | New |
| -------------------------------------------------------------------- | ------------------------------------------------------ | --- |
| `GET /scim/v1/OAuth2Service`                                         | List or search the clients that the user sees          |     |
| `GET /scim/v1/OAuth2Service/{id}`                                    | One client                                             | Yes |
| `POST /scim/v1/OAuth2Service/_basic`, `/_public`                     | Create a confidential or public client                 | Yes |
| `PUT /scim/v1/Entry`                                                 | Change the details and settings                        |     |
| `DELETE /scim/v1/Entry/{id}`                                         | Move a client to the recycle bin                       |     |
| `POST`, `DELETE /v1/oauth2/{id}/_attr/oauth2_rs_origin`              | Add or remove redirect addresses                       |     |
| `POST`, `DELETE /v1/oauth2/{id}/_attr/oauth2_rs_resource_indicators` | Add or remove resources (RFC 8707)                     |     |
| `POST`, `DELETE /v1/oauth2/{id}/_attr/oauth2_rs_adfs_client_id`      | Add or remove fixed client IDs                         |     |
| `GET /v1/oauth2/{id}/_basic_secret`                                  | Show the client secret                                 |     |
| `DELETE /v1/oauth2/{id}/_attr/oauth2_rs_basic_secret`                | Replace the client secret                              |     |
| `GET`, `POST`, `DELETE /v1/oauth2/{id}/_image`                       | Show, set or remove the image                          |     |
| `POST`, `DELETE /v1/oauth2/{id}/_scopemap/{group}`                   | Choose who can sign in, and with which scopes          |     |
| `POST`, `DELETE /v1/oauth2/{id}/_sup_scopemap/{group}`               | Give members of a group extra scopes                   |     |
| `POST /v1/oauth2/{id}/_claimmap/{claim}`                             | Set the format of an extra claim                       |     |
| `POST`, `DELETE /v1/oauth2/{id}/_claimmap/{claim}/{group}`           | Give members of a group values of an extra claim       |     |
| `POST /v1/oauth2/{id}/_attr/key_action_rotate`, `key_action_revoke`  | Replace the keys at a time, or revoke one              |     |
| `POST /v1/oauth2/{id}/_registration/_query`                          | Read dynamic registration policy or grant observations |     |
| `POST /v1/oauth2/{id}/_registration`                                 | Change dynamic policy or revoke reviewed grants        |     |

- `{id}` is a UUID or name. The `/v1/oauth2` endpoints only accepted a name, which could belong to another client by the
  time that a request arrives. The web client always uses the UUID.
- `GET /scim/v1/OAuth2Service/{id}` returns `404` for an entry of another type, or one that the user can't see.
- Creating a client works as for [people and groups](#people-and-groups). The body has `name`, `displayname` and
  `oauth2_rs_origin_landing`. The type is chosen once and can't change, because the server treats the two differently
  from the start.
- `create` of `oauth2_client` is `true` if the user can create either type. `view` does not count clients that the user
  can see only because they can sign in to them.
- The endpoints that give scopes and claims accept only a group. For any other entry, they return `404` as for a name
  that doesn't exist, if the user can change the client. Before, they accepted it, and it had no effect.
- Adding and removing one address, group or claim at a time does not undo what another administrator changes meanwhile.
- The client sets the format of a claim before it adds the first group. If the second request fails, the claim has no
  values, so that no application receives it and no page shows it. If another administrator removes a claim from the
  same client between the two, the new claim is a list. The page then shows this.

#### Pages

`/ui/oauth2-clients` lists the clients, and `/ui/oauth2-clients/{uuid}` shows one. They follow the rules for
[people and groups](#pages), and in addition:

- The search covers the name and the display name. The server can't search in addresses.
- The client secret is only requested when the user asks for it. It is kept in the memory of the page while it is shown,
  and never logged or put in an address. Showing it does not need editing to be unlocked, because the server lets every
  user who may read the secret do so with any session. Replacing it does.
- After replacing the secret, the client requests the new one. If only that fails, the old secret no longer works, and
  the client says so. If the answer to replacing it is lost, the client says that the secret can have changed.
- The setting for the token signature is `oauth2_id_token_algorithm`, with `ES256` or `RS256`. The server ignores the
  older `oauth2_jwt_legacy_crypto_enable`.
- Redirect addresses always have to match exactly. The home page is one of them. If any address uses `https`, the server
  refuses to redirect to `http` ones except on the same device. The client does not add those, and marks any that the
  server now refuses. It does not add addresses with a fragment either, because the server ignores that part. The home
  page can have either, because people also open it from their applications page. The list shows addresses without their
  fragment.
- The resources that an application can ask for are under **Advanced**, because most applications don't use them. The
  server compares them character by character, so the client doesn't treat two addresses as equal, and shows them as
  they are. An entry can also be the [host name](../../integrations/oauth2.md#mail-servers) of a mail server, in the one
  form that the server accepts. The client does not add `mail.example.com:993`, which the server accepts, but takes the
  host for a scheme. The command line tool can add such an address. A server below domain level 1.14 has no such
  setting. That looks the same as not having permission to see it, so the page leaves the card out in both cases.
- [ADFS compatibility mode](../../integrations/oauth2.md#adfs-compatibility) of a public client is under **Advanced**
  too. It is off unless somebody turns it on, and the dialog for that says what becomes less secure. The fixed client
  IDs stay visible while the mode is off, because no other client can have them. While it is on, a resource can also be
  the UUID of an application, and the server signs with an `RS256` key as well as the usual one. A server below patch
  level 5 has none of this, so the page leaves the cards out, as it does for a user who can't see them.
- A user can open the page of a client that they can sign in to. It says which parts they don't have permission to see.
- A user who can't see groups can still give access to one by its exact name. The server names the groups that a client
  already has.
- The server gives a replaced key the same status as the one in use, since it chooses by the time from which they are
  valid. The client works out which one is in use, for each purpose. To replace keys now, it sends a time in the past,
  for which the server uses its own clock.
- The addresses for connecting an application use the origin of the page, which has to be the configured origin of the
  server.
- The server writes some claims itself, such as `name`. The client does not add claims with these names, because the
  token would contain them twice. The server gives the scopes `groups` and `ssh_publickeys` precedence over a claim with
  the same name.
- A refresh token has to work for some time, so the client does not offer `0`. The same applies to the time for which a
  client [keeps people signed in](../../integrations/oauth2.md#keeping-people-signed-in). The time for
  [old refresh tokens](../../integrations/oauth2.md#applications-that-use-old-refresh-tokens) can be empty, but not `0`,
  and the server refuses more than 7 days.
- These stay in the command line tool: tags, which the web client does not use, RFC 9068 tokens, which are deprecated,
  and the device flow, which is only in development builds. The setting for strict redirect addresses has no effect.

#### Dynamic registration administration

The OAuth2 client page has a **Connected apps** tab when the authenticated `GET /v1/self/_administration`
response has `dynamic_registration_available: true`. This reports whether the installation exposes the
administration API. A missing field is false. At level 18 the compiled schema makes this API available.
Each resource server still needs explicit enablement.

The tab uses the resource UUID and the typed [dynamic registration API](oauth2_dynamic_registration.md). It says
"apps" for registrations, "approved" for grants and "who can connect apps" for eligibility, and only names the
protocol once. The status query is `"status"`. A successful status with no current policy and no conflicting
generations means that this is off for the resource. HTTP `403` hides everything about it. HTTP `404` means that the
resource or API is unavailable to the caller. A current policy can record a historical generation with unknown profiles.

Turning it on takes explicit scopes and profiles, and starts with nobody allowed. Profiles are fixed for the
generation. Allowing and removing people and groups changes only visible UUIDs. A parent administrator needs search,
modify-present and modify-remove access to `oauth2_rs_scope_map` for each of these changes. Disable names one generation
and revokes its open grants. If two replicas turned it on at the same time, the tab says so and turns off each listed
generation in turn. It stops at the first one that the server does not confirm.

Changes of the scopes and of who is allowed send the `revision` of the policy that the user saw. The server returns
`409` if its policy is another one by then. If that happens or an answer was lost, the dialog can only be closed, and
the page behind it shows what the server says by then. No change is repeated automatically. The generation is under
**Technical details**, which is closed at first, because only the command line tool asks for it.

The list of apps is an observation from one replica and excludes unused anonymous registrations. The default shows
active and pending grants. **Show blocked and ended** includes retained blocked, expired and revoked grants. The server
filters by one person or registration. Counts reflect the whole filtered result visible to the caller. If these differ
between pages, the browser asks to load the list again. Each app has a page at
`/ui/oauth2-clients/{id}/apps/{registration}` with everybody who approved it, as far as the caller can see them. The
replica that answered is under **Technical details**.

An approval can be for specific resources, which the page of the app shows. If the approval is blocked and the client no
longer lists any of them, the page says so, and where to add them again. It only does so if the caller can see the
resources of the client. Other things can block an approval too, and the server does not say which one did.

`can_revoke` reflects the current write scope and complete authority over the registration's open grants, regardless of
paging and person or state filters. A missing `can_revoke` is false. Authority is checked again in the write transaction.

To disconnect an app, the browser collects every page for one registration with the person filter cleared and history
included. The dialog reads this again when it opens, and shares the answer with the page behind it. It lists each
pending, active and blocked grant, and sends exactly these UUIDs once. Replica or count drift requires another review,
and so does a newer answer that differs. The list is discarded when editing locks. The server compares the current open
set against the submitted UUIDs and returns `409` if a different nonempty set is present. A count of zero is reported as
nothing left to disconnect, because this replica can lag behind the one that was reviewed. Whatever the failure, that
dialog can only be closed. Another attempt begins with another review. The result of an attempt stays, even if the user
can no longer see the app.

Before each of these changes, the client checks that the session is still the one on the page, because somebody else can
have signed in with another tab. See [Lost access](#lost-access) for everything else.

#### Errors

These currently return `500`. Their JSON form does not change unless stated:

| Error                              | New status | Meaning                                                     |
| ---------------------------------- | ---------- | ----------------------------------------------------------- |
| `sc0005boolsyntaxinvalid`          | `400`      | A setting is neither on nor off                             |
| `sc0006uint32syntaxinvalid`        | `400`      | A number is out of range                                    |
| `sc0007urlsyntaxinvalid`           | `400`      | An address is not valid                                     |
| `sc0035asymmetricalgsyntaxinvalid` | `400`      | An algorithm is not known                                   |
| `invalidattribute` of `image`      | `400`      | The image is not acceptable. This was `invalidrequeststate` |

The error for an image also applies to the content of the image of the site, at `/v1/domain/_image`.

### Service accounts

A service account is for software and not for a person. Software signs in as one with an API token.

| Endpoint                                                | Purpose                                              | New |
| ------------------------------------------------------- | ---------------------------------------------------- | --- |
| `GET /scim/v1/ServiceAccount`                           | List or search the service accounts that a user sees | Yes |
| `GET /scim/v1/ServiceAccount/{id}`                      | One service account, with a summary of its tokens    | Yes |
| `POST /scim/v1/ServiceAccount`                          | Create a service account, and return it              | Yes |
| `PUT /scim/v1/Entry`                                    | Change the details                                   |     |
| `DELETE /scim/v1/Entry/{id}`                            | Move a service account to the recycle bin            |     |
| `POST /v1/service_account/{id}/_api_token`              | Create a token, and return it                        |     |
| `DELETE /v1/service_account/{id}/_api_token/{token_id}` | Revoke a token                                       |     |

- These endpoints follow the rules for [people and groups](#people-and-groups). The body for creating a service account
  has `name`, `displayname` and `entry_managed_by`. `create` of `service_account` is `true` if the user can create one
  with these three.
- `api_token_session` has the tokens of an account. Each has an `id`, `label`, `issuedBy`, `issuedAt`, `scope`, which is
  `read_only` or `read_write`, and `expires` unless it never expires. It never contains the token itself.
- The body for creating a token has `label`, `expiry` in seconds since 1970 or `null`, `read_write`, and `compact` for a
  token of at most 128 characters.
- The default access controls separate two tasks. Administrators of service accounts create and delete them, change who
  manages them, and revoke tokens. Only whoever manages an account, which is one person or the members of one group, can
  create tokens and set when the account is valid. An administrator can still get there by making themself the manager.
  Applications are service accounts too, and their administrators can create tokens for them.

#### Pages

`/ui/service-accounts` lists the accounts, and `/ui/service-accounts/{uuid}` shows one. They follow the rules for
[people and groups](#pages), and in addition:

- The client requires a manager for a new account, and does not remove one, because nobody could create tokens
  otherwise.
- If a user who can't create tokens unlocks editing, the page names who manages the account.
- A new token is shown once, and kept only in the memory of the page while it is shown. The client never logs it or puts
  it in an address.
- If the answer to creating a token is lost, the client says that the token can exist, and that it then has to be
  revoked because nobody has seen it. It does not send the request again by itself. The user can't leave the page while
  they wait for the answer.
- The client asks for a label and does not offer a time in the past. The server accepts an empty label and a past time.
  It also accepts any kind of entry as the manager, although only a person, a service account or the members of a group
  can use this.
- An expired token stays in the list until somebody revokes it.
- The server accepts a token for five minutes after creating it, even if it has been revoked, because other servers may
  not know it yet. This does not apply to short tokens. The client says so when the user revokes a new token.
- A short token only has the ID of the token. Other servers accept it once they have received the change, for which the
  client allows five minutes.
- The accounts that came with the server are in the list if the user can see them. Their names can't change, and they
  can't be deleted.
- These stay in the command line tool: generated passwords, SSH keys, the UNIX account and sessions.

### Settings

`/ui/settings` has the settings of the domain entry (`00000000-0000-0000-0000-ffffff000025`). The client reads each
setting's access with `GET /scim/v1/Entry/{id}?extAccessCheck=true`. It reads and writes `domain_allow_email_login` as
before, using `PUT /scim/v1/Entry` to change its value.

The branding setting uses `GET /v1/domain/_branding` for the current `state`, `revision` and editable `theme`. The
response includes a theme when `state` is `ready`, with padded standard base64 for each image. The theme is null in
`unset` and `unavailable` states. The revision is the content digest or the literal `unset`. The server withholds
invalid bytes.

`PUT /v1/domain/_branding` requires both `base_revision` and `theme`. Send the complete theme or null to reset it.
Replacement requires search, modify-present and modify-remove. Reset requires search and modify-remove. The existing
`DELETE /v1/domain/_attr/domain_ui_branding` with a JSON null body is an unconditional reset for recovery.
For PUT, the server checks access and the local revision in the write transaction. After a successful change, reload
`GET /v1/site`.

The branding endpoints require authentication and use non-cacheable responses. A stale local base revision returns `409`
with `"invalidstate"`. Malformed requests return `400` with `"invalidvaluestate"`. A field error returns `400` with an
`invalidbranding` object carrying a fixed `field` and `reason` code. The format is checked before theme fields.
A theme can also be JSON null for a reset. Arrays cannot stand in for objects. The request cap is 1100 KiB. Oversized
requests return `413` and unsupported request media types return `415`. Publishing before the required patch and schema
are installed returns `503` with `"temporarilyunavailable"`. See the
[branding JSON contract](ui_branding.md#json-contract) for the shapes and field validation rules.

## Custom person fields

An operator can extend every person with text fields, whose names begin with `ext_`. See
[People Accounts](../../accounts/people_accounts.md#operator-defined-person-fields-in-the-downstream-fork). The client
shows and edits these fields with the other details of a person, and adds new ones.

- On a person and on the user's own profile, the client shows the fields that the caller can read, and offers to edit
  those that the caller can change. The server decides both, as for every other attribute.
- A value is plain text. The client never interprets it as HTML, a link or a format.
- A separate administration page lists the fields and adds new ones. The client states before adding a field that it can
  never be removed or renamed, because the server does not support either.
- The command line tools keep working. An operator who prefers them does not need the page.

### API

The existing API already reads, changes and clears values. With `extAccessCheck`, `GET /scim/v1/Person/{id}` also names
the fields that the caller can read or change, including those without a value. The rest is new:

| Endpoint                            | Purpose                                                      |
| ----------------------------------- | ------------------------------------------------------------ |
| `GET /scim/v1/PersonField`          | The fields that the user can see, with their labels          |
| `POST /scim/v1/PersonField`         | Add a field with its label and access                        |
| `PATCH /scim/v1/PersonField/{name}` | Change the label, the access or both. What is left out stays |
| `GET /v1/self/_administration`      | Also has `custom_field`, with `view` and `create`            |

`GET` returns:

```json
{
  "fields": [
    {
      "name": "ext_job_title",
      "uuid": "5f0c2b1e-6a1d-4c0b-9a43-0d1e8f7a2b3c",
      "label": "Job title",
      "access": {
        "group": { "uuid": "0a7d6a52-1f0e-4a55-8c3b-7f1f3f1f9f10", "value": "people_team@idm.example.com" },
        "own": "shown",
        "others": ["example_person_eye_colour"]
      }
    }
  ],
  "publication": {
    "state": "ready",
    "publisher": "idm-primary.example.com",
    "firstLabel": false,
    "canPublish": true,
    "canGrant": true
  }
}
```

- `fields` is in the order of the names. A user who can read the manifest gets every field. Everybody else gets those
  that an access control profile lets them read on at least one person, which can be themself. A field is left out if
  finding that out exceeds the resource limits of the user. They need the labels, but neither `access` nor
  `publication`, which are `null` for them.
- `label` is `null` for a field without one, and the client then shows the name.
- `access` is `null` unless the user can create access control profiles and can see each one that mentions the field.
  `group` is `null` if the page gave access to nobody. `own` is `hidden`, `shown` or `changeable`. `others` has the
  names of enabled profiles for the field that this API did not create.
- `state` is `ready` if this server can publish, `elsewhere` if only `publisher` can, `paused` after a restore, or
  `unset` if the configuration names no publisher.
- `firstLabel` is `true` until something publishes the first label. The client then asks to upgrade every server first.
- `canPublish` and `canGrant` state whether the user has the permission to change the manifest and to create access
  control profiles, once their session has privileges. `view` of `custom_field` is `true` if they can read the manifest,
  and `create` is `true` if they can also do both of these.

The body of `POST` has `name`, `label` and `access`, and each is required. `access` has `group`, a UUID or `null`, and
`own`. The body of `PATCH` has `label`, `access` or both. Both return `null`.

- Publishing a field and granting access to it is one transaction, so a failure leaves neither. The server makes each
  change as the user, so each part requires the permission that it requires today: `idm_schema_admins` for the name and
  label, and `idm_access_control_admins` for the access. Setting the access needs the second even if it gives access to
  nobody. By default the administrators of the system have both. Both requests also require permission to read the
  manifest, so nobody else learns from an error which fields there are.
- Adding and labelling fields only works on the publisher. Access can be changed on every server that accepts changes.
  If two servers change it at the same time, replication keeps the profiles that only one of them changed, and removes
  those that both created. The page shows the result.
- A label has 1 to 64 characters on one line, without control characters or space around it.

| Error                                               | Status | Meaning                                                                                 |
| --------------------------------------------------- | ------ | --------------------------------------------------------------------------------------- |
| `attributeuniqueness` with `domain_schema_manifest` | `409`  | A field already has this name                                                           |
| `nomatchingentries`                                 | `404`  | `POST`: the group is gone. `PATCH`: the field or the group is gone                      |
| `accessdenied`                                      | `403`  | No permission, no privileges, or another server publishes                               |
| `schemaviolation`                                   | `400`  | The name, the label or the number of fields is not acceptable, or publication is paused |

### Access

The server keeps the access of a field in up to three access control profiles, which are ordinary entries:

| Profile                      | Receives it | Applies to                           | Permits                                  |
| ---------------------------- | ----------- | ------------------------------------ | ---------------------------------------- |
| `custom_field_read_{uuid}`   | The group   | Every person                         | Read                                     |
| `custom_field_change_{uuid}` | The group   | Every person without high privileges | Set and remove                           |
| `custom_field_own_{uuid}`    | All persons | Themself                             | Read, and set and remove if `changeable` |

- `{uuid}` is the UUID of the field, and the description has its name. The limit for people with high privileges is the
  one of `idm_people_admins` for other details.
- A profile that is not needed is deleted. If the user can't see each of these profiles, or can't delete one that a
  change replaces, the server refuses the change. So no access stays by mistake, and the answer tells nothing about a
  hidden profile. If somebody changed one of these by hand, the API lists it in `others`, and the next change of the
  access replaces it. One that they renamed counts as their own, and stays.
- To look up people, the members of the group also need permission to see them. The client says so. Without it, they can
  still find the values with a search. The group's access includes their own value, whatever `own` is.
- The server refuses to delete a group while an access control profile gives access to it alone, with `400` and
  `schemaviolation`. The client then says that something such as a custom field still uses the group.

### Labels

- A label is part of the manifest, so that every replica shows the same one, and the hash covers it. The manifest has
  format 2 from the first label on. In the canonical document, `label` follows `name` and is left out if there is none.
- An edit with the command line tool can have `formatVersion` 1 or 2. Only 2 can have a `label` for a field. A field for
  which an edit has no label keeps the one that it has, so existing files keep working.
- Servers that only know format 1 refuse format 2. A replica with such a version stops applying changes, reports the
  error, and catches up after its upgrade. It never applies a part of the batch. A server that has format 2 in its
  database can't go back to such a version, and has to be restored from an older backup for that. Such a version also
  doesn't start with a restored backup that has format 2.
- The name, type and UUID of a field stay fixed. A newer revision can change labels.

### Pages

`/ui/custom-fields` lists the fields and `/ui/custom-fields/{name}` shows one. The client offers them to users who can
read the manifest.

- The user chooses the group from a list of those that they can see. A new field needs one, and it can be removed later.
  If there are more than the user can list at once (`resourcelimit`), a search by name fills the list.
- The dialog for a new field derives the name from the label until the user changes the name.
- Without `canPublish` the client offers no new field and no new label. The same applies to a `state` other than
  `ready`, and then the client says why. Without `access` it does not show who has access.
- If the answer to adding a field is lost, the client says that the field can exist. It does not send the request again
  by itself.
- The access that the page shows does not include `others`. The page names them, and they are changed with the command
  line tool.

## Client

### Stack

React, TypeScript and Vite, with Tailwind and shadcn/ui components on Base UI. TanStack Router, Query and Table handle
routing, server state and tables. Vitest covers logic and Playwright covers browser workflows. shadcn/ui component
source is copied into the repository and maintained as part of it.

Source lives in `server/ui`, separate from the Rust code. Reuse of
[kanidm-admin](https://github.com/zyrakq/kanidm-admin) code or assets is permitted under its MIT licence. The notice
must be kept, and the source commit and files recorded.

### Types

The OpenAPI document describes most entries as generic attribute maps, so types generated from it would add little.
Define explicit client models for sessions, people, groups, OAuth2 clients and service accounts, and validate responses
where they enter the client. An unexpected response is an error and must not become an empty value. OpenAPI definitions
are improved with each area, and generation can be reconsidered later.

### Serving and builds

- The client lives under `/ui`. Every path there returns `index.html`, and the client shows that an unknown page does
  not exist. Missing assets return `404`.
- `index.html` uses `no-store`. Assets have content-hashed names and can be cached as immutable.
- `cargo build` does not run Node.js. `make build/web-client` produces the client, and packaging and CI run it
  explicitly. It installs the packages from the frozen lockfile and runs `pnpm run build:server` in `server/ui`.
- The built client is the directory `web-client` in the existing UI package path, and is never committed. It has
  `index.html`, the directory `assets`, and the directory `licenses` with the notices that must accompany it.

  | Installation | Built client                           |
  | ------------ | -------------------------------------- |
  | Source tree  | `server/core/static/web-client`        |
  | Container    | `/hpkg/web-client`                     |
  | Debian       | `/usr/share/kanidmd/static/web-client` |

  Nothing else in the package path is used. `/pkg` is no longer served, so `override.css` has no effect. The site name
  and image can still be changed.

- If `index.html` or `assets` is missing, a server with the UI enabled refuses to start. The error has the missing path
  and the build target. The container build and the default `scripts/run_insecure_dev_server.sh` launch check both paths
  early. With a custom configuration or build options, the script leaves the check to the daemon. The tests in
  `server/testkit` use a small synthetic client, so `cargo test` needs no Node.js.
- With the `WriteReplicaNoUI` role, the client, `/v1/authorise`, `/oauth2/authorise`, `/oauth2/callback` and the pages
  of `/adfs` are not served.
- With the `ReadOnlyReplica` role, the client is served as with `WriteReplica`. The server does not refuse changes in
  this role, so the client has nothing to explain. If the role begins to refuse them, the client must state that changes
  are unavailable.

### Quality requirements

- Every view has its own URL, and refresh, back and links in new tabs work.
- All actions work with a keyboard. Dialogs manage focus, and errors are associated with their fields.
- Pages meet WCAG 2.2 AA in light and dark themes and work at phone widths.
- Success is shown only after the server confirms it. A failed deletion keeps the entry visible.
- Lists have distinct loading, empty, no-match, denied and failed states.
- Destructive actions name the item and state whether it can be recovered.

## Delivery

| Stage | Server                                               | Client                                      |
| ----- | ---------------------------------------------------- | ------------------------------------------- |
| 1     | Origin check and slice 1                             | Project setup, shell and session handling   |
| 2     | Slice 2                                              | Login and elevation                         |
| 3     | Slice 3, after detailed review                       | OAuth2 sign-in and consent                  |
| 4     | Slice 4                                              | Self-service and public pages               |
| 5     | Types and errors for each area, adding custom fields | People, groups, OAuth2 clients and accounts |
| 6     | Cutover: new addresses, all pages, delete old UI     | Full test pass against the server           |

Stages 3 to 5 can overlap. Stage 1 also proves that the chosen components work under the strict content security policy.

Each stage merged to the main branch in reviewable pieces. All stages are complete. For development, a Vite server
proxies API requests to a disposable `kanidmd` that is configured with the origin of the Vite server. The browser tests
that need `kanidmd` use the pages that it serves itself.

### Cutover

Cutover required the client to cover every login method, elevation, OAuth2 sign-in, credential management, public
account pages, and every administration task that worked in the earlier UI. Further administration areas can follow
later.

Some small conveniences of the earlier UI have no equivalent. The sign-in page does not offer to remember the username,
the password form does not rate a password before it is submitted, and a denied login shows no operation ID.

[Server updates](../../server_updates.md#replacement-of-the-web-ui) has the steps for operators.

The cutover change removed the view handlers, Askama templates, htmx, Bootstrap, their static assets, the content
security policy exceptions and the UI-only cookies.

Removing upstream's UI means that later upstream changes to those files will conflict. Resolve these by keeping the
deletion, and review each such change for security fixes or behaviour that the client or API also needs.

There are no schema or data migrations in this design, except that the first [label](#labels) of a custom field changes
the format of the manifest. Rolling back the UI means running the previous server version, subject to the usual version
downgrade rules if upstream changes were also merged.

## Security review summary

- **Actors**: anonymous visitors, users, delegated and full administrators, OAuth2 clients, external providers, and
  hostile sites, including compromised sites on a sibling subdomain.
- **Assets**: session and credential update tokens, credentials, authorisation codes, elevated access and audit
  attribution.
- **Trust boundary**: everything in the browser is untrusted. The server API and existing access controls are the
  enforcement point.

| Threat                                   | Control                                                     |
| ---------------------------------------- | ----------------------------------------------------------- |
| Another site submits a change            | Origin check, `SameSite`, JSON bodies                       |
| Another site or person chooses the login | Origin check, `__Host-` cookie, provider `state`            |
| Script injection                         | Strict CSP, React escaping, no raw HTML, few dependencies   |
| Token theft through script               | `HttpOnly` cookie, no token in responses                    |
| Client bypasses permissions or freshness | Server enforces both                                        |
| Consent granted to the wrong application | Transaction, session and user binding                       |
| Another site begins an authorisation     | No effect without consent or a login of the user            |
| Open redirect                            | Server-validated locations and restricted return paths      |
| Discovering whether an account exists    | Identical responses and fixed deadline                      |
| Compromised npm package                  | Lockfile, delayed updates, no install scripts, local assets |

An `HttpOnly` cookie prevents token theft but does not stop injected script from acting while the page is open. Short
elevation periods and dependency control remain important.

Most of this work affects authentication, sessions, browser trust boundaries or privileged actions. Each such change
follows the approval and evidence requirements for security-sensitive changes in `CONTRIBUTING.md`.

## Verification

Server tests use `server/testkit`. Browser tests use a disposable server with synthetic accounts.

Slice 1 requires tests for:

- each session state, including a session revoked before its expiry
- `active`, `reauth_required` and `read_only` privileges, and the change when elevation expires
- API tokens being refused by `/v1/session`
- public site information containing only the documented fields
- logout with a valid, expired and missing session, confirming that all cookies are cleared
- the bearer cookie being host-only
- cookie mode omitting the token, and token mode remaining unchanged
- the origin check for same-origin, sibling subdomain, cross-site and missing headers, confirming that rejected requests
  change nothing
- bearer-token and TLS client certificate requests continuing to work without browser headers

Slice 2 requires tests for:

- every login method in cookie mode, including failures, and an external provider that returns an error
- the attributes and content of the in-progress login cookie, and keeping it separate from token mode
- elevation, and `/v1/reauth/_verify` not granting it
- a session from an external provider being `read_only`, and reauthentication refusing it
- token mode remaining unchanged, including an external provider being denied
- the validation of return destinations
- a callback that is repeated, or used in a browser that did not begin the login, or that has an invalid cookie or state
- a failed callback leaving an existing session unchanged
- the same address in the authorisation request and code exchange
- logout during a login
- a step of a login that another tab has replaced

Slice 3 requires tests for:

- each step, and repeating it
- `prompt=login`, `prompt=none` and `max_age`, including resuming without logging in again
- an earlier login in the same second as the request, and a user who logs in very quickly
- missing, altered, expired, mismatched, replaced and ended transactions, and the attributes of the cookie
- consent submitted by another session, another user or for another transaction, after it expired, twice, and several
  times at once
- declining, a user without access and `anonymous`, confirming that no consent is recorded
- an external provider, both for the first login and where its session has to be replaced
- redirect addresses that are not registered, executable schemes and registered application schemes
- a request that does not fit in the cookie
- the origin check of each endpoint, and logout during a transaction
- each way of authorising an OAuth2 client that the JSON API and the earlier UI had tests for

Slice 5 requires tests for:

- what the user can administer: for no access, access to people only, and access to groups only, with editing locked and
  unlocked
- the settings: without access, with editing locked and with it unlocked, confirming that a refused request changes
  nothing
- each new endpoint without a session, without access and with it, confirming that a refused request changes nothing
- an entry of another type, one that the user can't see, and the classes of a new entry
- filters that begin with a group or `not`, and deeply nested filters
- the errors that no longer return `500`, and dates with another time zone
- ending an OAuth2 session as its owner with editing locked, as an administrator, and as another person, confirming that
  only the chosen one ends
- creating a reset link with editing locked, and for an account whose credentials the user can't reset
- API tokens: creating one as an administrator who doesn't manage the account and as a manager, using it, revoking it,
  and using it outside of the time in which the account is valid

Later slices require tests for:

- signup and recovery responses matching for existing and unknown accounts
- custom person fields that the caller can change, only read, or not see, and a new field whose access is refused
- a permitted change, a denied change with unchanged state, and an elevation that expires while a form is open

Tests of what is served confirm:

- `index.html` for every address under `/ui`, in both roles that have a UI, and a missing asset returning `404`
- the content security policy and caching of the pages and assets
- the new addresses in discovery documents and the well-known addresses
- unknown API paths returning `404` without HTML, and no route of the earlier UI remaining
- no pages and no authorisation flow with the `WriteReplicaNoUI` role

Browser tests also cover keyboard use, automated accessibility checks and an absence of CSP violations.

## Decisions

1. **JavaScript requirement.** Every way of signing in requires JavaScript, permanently. There is no page for browsers
   without it.
2. **Languages.** The client is available in English only for now. Its text is in message files, so that other languages
   can be added without changing the pages.
