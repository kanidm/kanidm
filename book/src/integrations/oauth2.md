# OAuth2

OAuth is a web authorisation protocol that allows "single sign on". It's key to note OAuth only provides authorisation,
as the protocol in its default forms do not provide identity or authentication information. All that OAuth can provide
is information that an entity is authorised for the requested resources.

OAuth can tie into extensions allowing an identity provider to reveal information about authorised sessions. This
extends OAuth from an authorisation only system to a system capable of identity and authorisation. Two primary methods
of this exist today: RFC7662 token introspection, and OpenID connect.

## Resource Server and Clients

This is the resource that a user wants to access. Common [examples](oauth2/examples.md) could be Nextcloud, a Wiki, or a
chat service. In these cases the service is both the _client_ and the _resource server_ within the OAuth2 workflow. We
will refer to the combination of both client and resource server as a service.

It's important for you to know _how_ your service will interact with OAuth2. For example, does it rely on OpenID connect
for identity information, or does it support RFC7662 token introspection?

In general, Kanidm **requires** that your service supports three things:

- HTTP basic authentication to the authorisation server (Kanidm)

- PKCE `S256` code verification (`code_challenge_methods_supported`)

- If it uses OIDC, `ES256` for token signatures (`id_token_signing_alg_values_supported`)

If your service doesn't support PKCE or only supports certain token signatures, see
[extended options for legacy clients](#extended-options-for-legacy-clients).

Kanidm issues tokens which are [RFC 9068 JWTs](https://datatracker.ietf.org/doc/html/rfc9068), allowing service
introspection.

> [!NOTE]
>
> Previous versions of this document incorrectly described "clients" as "resource servers" due to clarity issues in the
> OAuth2 RFC.

## Kanidm's OAuth2 URLs

Kanidm will expose its OAuth2 APIs at the following URLs, substituting `:client_id:` with an OAuth2 client ID.

<!-- markdownlint-disable MD033 -->

<dl>
<dt>

[OpenID Connect Discovery 1.0](https://openid.net/specs/openid-connect-discovery-1_0.html) URL **(recommended)**

</dt>

`https://idm.example.com/oauth2/openid/:client_id:/.well-known/openid-configuration`

This document includes all the URLs and attributes an app needs to be able to authenticate using OIDC with Kanidm,
_except_ for the `client_id` and `client_secret`.

Use this document wherever possible, as it will allow you to easily build and/or configure an interoperable OIDC client
without needing to code or configure anything special for Kanidm (or another provider).

**Note:** some apps automatically append `/.well-known/openid-configuration` to the end of an OIDC Discovery URL, so you
may need to omit that.

<dt>

[RFC 8414 OAuth 2.0 Authorisation Server Metadata](https://datatracker.ietf.org/doc/html/rfc8414) URL **(recommended)**

</dt>

<dd>

`https://idm.example.com/oauth2/openid/:client_id:/.well-known/oauth-authorization-server`

</dd>

<dt>

[WebFinger URL](#webfinger) **(discouraged)**

</dt>

<dd>

`https://idm.example.com/oauth2/openid/:client_id:/.well-known/webfinger`

See [the WebFinger section](#webfinger) for more details, as there a number of caveats for WebFinger clients.

</dd>

<dt>

User auth

</dt>

<dd>

`https://idm.example.com/oauth2/authorise`

**Note:** "authorise" is spelled the British English (non-OED) way.

</dd>

<dt>

Token endpoint

</dt>

<dd>

`https://idm.example.com/oauth2/token`

</dd>

<dt>

[RFC 7662 Token Introspection](https://datatracker.ietf.org/doc/html/rfc7662) URL

</dt>

<dd>

`https://idm.example.com/oauth2/token/introspect`

</dd>

<dt>

[RFC 7662 token revocation](https://datatracker.ietf.org/doc/html/rfc7009) URL

</dt>

<dd>

`https://idm.example.com/oauth2/token/revoke`

</dd>

<dt>

OpenID Connect Issuer URL

</dt>

<dd>

`https://idm.example.com/oauth2/openid/:client_id:`

</dd>

<dt>

OpenID Connect user info

</dt>

<dd>

`https://idm.example.com/oauth2/openid/:client_id:/userinfo`

</dd>

<dt>

Token signing public key

</dt>

<dd>

`https://idm.example.com/oauth2/openid/:client_id:/public_key.jwk`

</dd>

</dl>

<!-- markdownlint-enable MD037 -->

## Configuration

### Create the Kanidm Configuration

By default, members of the `idm_admins` or `idm_oauth2_admins` groups are able to create or manage OAuth2 client
integrations.

You can create a new client by specifying its client name, application display name and the landing page (home page) of
the client. The landing page is where users will be redirected to from the Kanidm application portal.

```bash
kanidm system oauth2 create <name> <displayname> <landing page url>
kanidm system oauth2 create nextcloud "Nextcloud Production" https://nextcloud.example.com
```

You must now configure the redirect URL where the application expects OAuth2 requests to be sent.

```bash
kanidm system oauth2 add-redirect-url <name> <redirect url>
kanidm system oauth2 add-redirect-url nextcloud https://nextcloud.example.com/oauth2/handler
```

You can create a scope map with:

```bash
kanidm system oauth2 update-scope-map <name> <kanidm_group_name> [scopes]...
kanidm system oauth2 update-scope-map nextcloud nextcloud_users email profile openid
```

> [!TIP]
>
> OpenID connect allows a number of scopes that affect the content of the resulting authorisation token. If one of the
> following scopes are requested by the OpenID client, then the associated claims may be added to the authorisation
> token. It is not guaranteed that all of the associated claims will be added.
>
> - **profile** - name, family_name, given_name, middle_name, nickname, preferred_username, profile, picture, website,
>   gender, birthdate, zoneinfo, locale, and updated_at
> - **email** - email, email_verified
> - **address** - address
> - **phone** - phone_number, phone_number_verified
> - **groups** - groups (uuid and spn)
> - **groups_name** - groups (name only)
> - **groups_spn** - groups (spn only)
>
> In addition Kanidm supports some vendor specific scopes that can include additional claims.
>
> - **ssh_publickeys** - ssh_publickeys (an array of the user's keys)

<!-- this is just to split the templates up -->

> [!WARNING]
>
> If you are creating an OpenID Connect (OIDC) client you **MUST** provide a scope map containing `openid`. Without
> this, OpenID Connect clients **WILL NOT WORK**!
>
> ```bash
> kanidm system oauth2 update-scope-map nextcloud nextcloud_users openid
> ```

You can create a supplemental scope map with:

```bash
kanidm system oauth2 update-sup-scope-map <name> <kanidm_group_name> [scopes]...
kanidm system oauth2 update-sup-scope-map nextcloud nextcloud_admins admin
```

Once created you can view the details of the client.

```bash
kanidm system oauth2 get nextcloud
---
name: nextcloud
class: oauth2_resource_server
class: oauth2_resource_server_basic
class: object
displayname: Nextcloud Production
oauth2_rs_basic_secret: hidden
oauth2_rs_origin_landing: https://nextcloud.example.com
oauth2_rs_token_key: hidden
```

You can see the value of `oauth2_rs_basic_secret` with:

```bash
kanidm system oauth2 show-basic-secret nextcloud
---
<secret>
```

### Configure the Client/Resource Server

On your client, you should configure the client ID as the `name` from Kanidm, and the password to be the value shown in
`oauth2_rs_basic_secret`. Ensure that the code challenge/verification method is set to S256.

You should now be able to test authorisation to the client.

## Scope Relationships

For an authorisation to proceed, the client will request a list of scopes. For example, when a user wishes to login to
the admin panel of the resource server, it may request the "admin" scope from Kanidm for authorisation. But when a user
wants to login, it may only request "access" as a scope from Kanidm.

As each service may have its own scopes and understanding of these, Kanidm isolates scopes to each service connected to
Kanidm. Kanidm has two methods of granting scopes to accounts (users).

The first is scope mappings. These provide a set of scopes if a user is a member of a specific group within Kanidm. This
allows you to create a relationship between the scopes of a service, and the groups/roles in Kanidm which can be
specific to that service.

For an authorisation to proceed, all scopes requested by the client must be available in the final scope set that is
granted to the account.

The second part is supplemental scope mappings. These function the same as scope maps where membership of a group
provides a set of scopes to the account. However these scopes are NOT consulted during authorisation decisions made by
Kanidm. These scopes exist to allow optional properties to be provided (such as personal information about a subset of
accounts to be revealed) or so that the service may make its own authorisation decisions based on the provided scopes.

This use of scopes is the primary means to control who can access what resources. These access decisions can take place
either on Kanidm or the service.

For example, if you have a client that always requests a scope of "read", then users with scope maps that supply the
read scope will be allowed by Kanidm to proceed to the service. Kanidm can then provide the supplementary scopes into
provided tokens, so that the service can use these to choose if it wishes to display UI elements. If a user has a
supplemental "admin" scope, then that user may be able to access an administration panel of the service. In this way
Kanidm is still providing the authorisation information, but the control is then exercised by the service.

## Public Client Configuration

Some applications are unable to provide client authentication. A common example is single page web applications that act
as the OAuth2 client and its corresponding webserver is the resource server. In this case, the SPA is unable to act as a
confidential client since the basic secret would need to be embedded in every client.

For this reason, public clients require PKCE to bind a specific browser session to its OAuth2 exchange. PKCE can not be
disabled for public clients for this reason.

To create an OAuth2 public client:

```bash
kanidm system oauth2 create-public <name> <displayname> <origin>
kanidm system oauth2 create-public mywebapp "My Web App" https://webapp.example.com
```

## Native Applications

Some applications will run a local web server on the user's device which directs users to the IDP for authentication,
then back to the local server. [BCP212](https://www.rfc-editor.org/info/bcp212) "OAuth 2.0 for Native Apps" specifies
the rules for this.

First allow localhost redirects:

```bash
kanidm system oauth2 enable-localhost-redirects <name>
kanidm system oauth2 disable-localhost-redirects <name>
kanidm system oauth2 enable-localhost-redirects mywebapp
```

> [!WARNING]
>
> Kanidm only allows these to be enabled on public clients where PKCE is enforced.

## Alternate Redirect URLs

Some services may have a website URL as well as native applications with opaque origins. These native applications
require alternate redirection URLs to be configured so that after an OAuth2 exchange, the system can redirect to the
native application.

To support this Kanidm allows supplemental opaque origins to be configured on clients.

```bash
kanidm system oauth2 add-redirect-url <name> <url>
kanidm system oauth2 remove-redirect-url <name> <url>

kanidm system oauth2 add-redirect-url nextcloud app://ios-nextcloud
```

Supplemental URLs are shown in the OAuth2 client configuration in the `oauth2_rs_origin` attribute.

> [!WARNING]
>
> Security Risk!
>
> You **MUST NOT** share a single OAuth2 client definition between multiple applications.
>
> The ability to configure multiple redirect URLs is **NOT** intended to allow you to share a single Kanidm client
> definition between multiple OAuth2 clients.
>
> Sharing OAuth2 client configurations between applications **FUNDAMENTALLY BREAKS** the OAuth2 security model and is
> **NOT SUPPORTED** as a configuration. The Kanidm Project **WILL NOT** support you if you attempt this.
>
> Multiple origins are **ONLY** to allow supplemental redirects within the _same_ client application.

## Resource indicators

On domain level 1.14, an OAuth2 administrator can allow a service to request an access token for specific resources
using [RFC 8707](https://www.rfc-editor.org/rfc/rfc8707.html). Configure each resource identifier the clients of this
service will request. For example, for a service named `mail` that provides both JMAP and IMAP, run the commands for the
endpoints it serves.

```shell
kanidm system oauth2 add-resource mail https://mail.example.com/jmap
kanidm system oauth2 add-resource mail imaps://mail.example.com:993
kanidm system oauth2 get mail
```

In the web interface, these are under **Advanced** on the page of the OAuth2 client.

Each requested `resource` must match one configured identifier character for character, including its path, port, case,
and any trailing slash. Most are absolute URIs. For a network endpoint, include the scheme and double slash. For
example, use `imaps://mail.example.com:993`. The string `mail.example.com:993` is a different, opaque URI whose scheme
is `mail.example.com`. It has no host and will never match the IMAPS endpoint. Use fragment-free URIs without user
information. A query is permitted when part of the resource identifier. Configure each additional endpoint identifier
explicitly, including separate submission or other mail services when the client requests them. The setting is
independent of redirect URLs and scope mappings. For protocols such as IMAP, some mail clients ask for a
[host name](#mail-servers) instead of a URI.

An explicit resource indicator that a manually configured client previously sent without effect now requires an
allowlist entry. Follow the [1.14 pilot upgrade steps](../server_updates.md#114-pilot-patch-level-4) before reopening
client traffic.

For the authorization-code flow, send one or more `resource` parameters in the authorization request. Kanidm refuses the
whole request with `invalid_target` if any of them is not configured. The code and refresh token retain all of the
approved resources. A token request can name some of these, and the access token is then only for those. This doesn't
change the grant, so a later refresh can name others that were approved. A token request without `resource` gives an
access token for all of them. A resource that was not approved is refused with `invalid_target`, even if it is
configured. Adding a resource to an existing grant, or switching one from its default audience to a specific resource,
requires fresh authorization. Kanidm [remembers consent](#remembered-consent) for the resources that a person approved.
When the person has to be asked, `prompt=none` returns `interaction_required`.

For client credentials, an authenticated client can send one or more configured resource indicators in the token
request. The existing service-account token exchange continues to use its legacy audience rules.

Access tokens issued for an explicit resource report it as their audience during introspection and in JWT access tokens.
For one resource, `aud` is a string, and for several it is an array of strings. In a JWT access token, a host name is
always in an array. A service has to accept both forms, and check that its own identifier is one of the values. Any
service in the audience can use the token at the others. If the services don't trust each other, the client should ask
for a separate access token for each of them. Configure each receiving service to verify its intended audience. A grant
without a resource indicator keeps its default audience. OpenID Connect UserInfo rejects access tokens with an explicit
audience for a different service.

Authorization server and OpenID Connect discovery advertise configured HTTPS resource identifiers and host names in
`protected_resources`. These metadata documents are public. Absolute URIs for other schemes can be configured for
clients that already know the URI, but are not advertised. See
[RFC 9728](https://www.rfc-editor.org/rfc/rfc9728.html#section-4) for the discovery field.

Remove a resource using its configured spelling.

```shell
kanidm system oauth2 remove-resource mail imaps://mail.example.com:993
```

After the change reaches an issuing replica, that replica rejects code redemption and refresh for the removed resource,
and introspection no longer reports it as an audience. If a grant or access token also has other resources that are
still configured, it continues to work for those. If none is left, the replica refuses the grant and reports the access
token as inactive. It never falls back to the default audience. A resource server that validates a JWT access token
offline can still accept it until expiry. Re-adding the same URI can make unexpired grants usable again. A grant that
was exchanged or renewed for its other resources meanwhile doesn't get the removed one back, unless it is bound to a key
with DPoP. Its refresh token isn't renewed, and ends at a fixed time after the approval. Access tokens from before the
removal can also be valid for the resource again until they expire.

To revoke a manually configured client's OAuth2 session, send an unexpired access or refresh token from that session as
a form field named `token` in a `POST` to the discovery document's `revocation_endpoint` (`/oauth2/token/revoke`). Send
the request to a replica known to hold that session. Repeat for each affected session. With permission to read the
person's OAuth2 sessions, use `GET /v1/person/{id}/_oauth2_sessions?include_inactive=true` and check the matching
session's `revoked` timestamp. Let the change replicate before re-adding the URI. Manual sessions do not list the
resource URI, so use the session ID to identify the record. Neither a successful HTTP response nor inactive
introspection while the URI is absent proves that the revocation was recorded.

If you cannot verify revocation, keep the URI removed until all affected tokens expire, including refresh tokens with
client-specific lifetimes. Start the wait once all issuing replicas have applied the removal. Also let any pending
consent requests and authorization codes for that resource expire before re-adding the URI.

The equivalent administrative API appends or removes a JSON array of strings using `POST` or `DELETE` on
`/v1/oauth2/{name}/_attr/oauth2_rs_resource_indicators`.

An explicit remigration that reapplies the built-in OAuth2 administration profiles restores their resource indicator
permissions.

### Mail servers

The
[draft OAuth profile for mail](https://datatracker.ietf.org/doc/html/draft-ietf-mailmaint-oauth-public-08#section-3.3.1)
identifies JMAP, CalDAV and CardDAV servers by an HTTPS address, and servers for IMAP, POP3, ManageSieve and SMTP
submission by their host name alone. A host name is not a URI, so RFC 8707 doesn't have this form. Kanidm only accepts
one that an administrator has configured. For a server that has all of these protocols on `mail.example.com`:

```shell
kanidm system oauth2 add-resource mail https://mail.example.com/jmap
kanidm system oauth2 add-resource mail https://mail.example.com/dav/cal
kanidm system oauth2 add-resource mail https://mail.example.com/dav/card
kanidm system oauth2 add-resource mail mail.example.com
```

> [!IMPORTANT]
>
> [Upgrade every replica](../server_updates.md#host-names-and-several-resources) before you add a host name.

Enter a host name in lowercase and without a scheme, port or final dot. For an internationalised name, use the form with
`xn--`. IP addresses, wildcards and names with a single label are not accepted. The host name covers every non-HTTP
protocol and port on that server. If these are on different hosts, add each host name.

An OAuth2 client can't have its own name as a resource. Tokens without a resource have the name of the client as their
audience, and the mail server couldn't tell the two apart. If the client is called `mail.example.com`, rename it first.

`mail.example.com` and `https://mail.example.com` are different resources, and configuring one doesn't allow the other.
A path isn't implied either. The profile describes how a client finds the entry in `protected_resources` that covers the
address of a server, for example `https://mail.example.com/jmap` for `https://mail.example.com/jmap/session`. The client
then sends that entry as `resource`. Kanidm compares what it receives with the configured entries character for
character, so `https://mail.example.com/jmap/session` is refused unless it is configured too.

A mail server has to accept the audiences that you configure. See [Stalwart](oauth2/examples.md#stalwart) for an
example.

## Short names

By default Kanidm will use SPN as a display username for users. In some cases you may want to use the user's `name`
instead. To change this setting:

```
kanidm system oauth2 prefer-short-username <client name>
kanidm system oauth2 prefer-spn-username <client name>
```

## Extended Options for Legacy Clients

Not all clients support modern standards like PKCE or ECDSA. In these situations it may be necessary to disable or alter
these settings on a per-client basis. Changing these on one client will not affect others. These settings are explained
in detail in [our FAQ](../frequently_asked_questions.html#oauth2)

> [!WARNING]
>
> Changing these settings MAY have serious consequences on the security of your services. You should avoid changing
> these if at all possible!

To disable PKCE for a confidential client:

```bash
kanidm system oauth2 warning-insecure-client-disable-pkce <client name>
```

To use the legacy RSA PKCS1-5 SHA256 cryptographic algorithm (`id_token_signing_alg_values_supported` = `RS256`):

```bash
kanidm system oauth2 set-asymmetric-algorithm <client name> RS256
```

In this mode, Kanidm will not offer `ES256` support for the client at all.

### ADFS compatibility

Some applications only work with Active Directory Federation Services (AD FS), and can't meet the requirements of Kanidm
for OAuth2 clients. On domain level 1.14, an OAuth2 administrator can serve a public client on separate endpoints for
them, under `/adfs`. This covers public clients that sign people in with an authorisation code. Clients with a secret or
certificate, and other AD FS protocols such as WS-Federation and SAML, are not supported.

> [!WARNING]
>
> This weakens the security of the client that has it enabled. Only use it for applications that work in no other way.
>
> - PKCE is optional. If an application doesn't use it, somebody who intercepts an authorisation code can exchange it.
>   Another application on the same device can do that by registering the same redirect scheme.
> - If somebody removes the PKCE challenge from the request of an application, Kanidm doesn't detect it. The standard
>   endpoints do, as [RFC 9700](https://datatracker.ietf.org/doc/html/rfc9700#section-4.8.2) requires.
> - The client IDs of these applications are public, and there is no client secret. The page that asks for consent can't
>   prove which application is asking.
> - When a refresh token is replaced, the previous one stays valid for 30 seconds, or until the next replacement. During
>   this time, a stolen one isn't detected. You can [allow more time](#applications-that-use-old-refresh-tokens).
> - Access tokens are always JWTs. A service that validates these itself accepts them until they expire, even if you
>   revoke the session or disable this.

Create an OAuth2 client only for this purpose. The standard endpoints and all other clients keep their requirements, and
neither kind of endpoint accepts codes or refresh tokens from the other.

Outlook and Apple Mail are an example. They expect AD FS or a Microsoft account when they use OAuth2 with a mail server
that has the Exchange protocols EWS or EAS, see [Exchange protocols](#exchange-protocols).

| Endpoint                                 | Purpose                                                                      |
| ---------------------------------------- | ---------------------------------------------------------------------------- |
| `/adfs/.well-known/openid-configuration` | Discovery, also below `/adfs/oauth2` and `/adfs/v2.0`, and in `/common/v2.0` |
| `/adfs/oauth2/authorize`                 | Authorisation, with `GET` or `POST`. Also at `/adfs/oauth2/v2.0/authorize`   |
| `/adfs/oauth2/token`                     | Exchange of a code or a refresh token. Also at `/adfs/oauth2/v2.0/token`     |
| `/adfs/discovery/keys`                   | Keys that sign the tokens, with certificates                                 |

All addresses for one purpose do the same. If a reverse proxy only forwards some paths, add `/adfs/` and
`/common/v2.0/`.

They differ from the standard endpoints as follows:

- **Client ID**: The name or UUID of the OAuth2 client, or an ID from `adfs add-client-id`. An ID can only belong to one
  client, and can't be the UUID of any.
- **Redirect address**: As on the standard endpoints, except that the case of the host doesn't matter.
- **Resource**: Every authorisation request must have exactly one, in `resource` or in the scopes. The scope
  `https://mail.example.com/EAS.AccessAsUser.All` asks for `EAS.AccessAsUser.All` at `https://mail.example.com`. This
  form works for a resource that is an `https` address or a GUID, and a scope that has no slash. It has to be a
  [resource](#resource-indicators) of the client, or the origin of its landing URL if that is `https`. That origin stays
  available here even if you remove it with `remove-resource`, until you change the landing URL or disable ADFS
  compatibility. A resource can also be the GUID of an application in lowercase, such as
  `00000002-0000-0ff1-ce00-000000000000` for Exchange. The standard endpoints don't accept a GUID.
- **Slash after a host**: `https://mail.example.com` and `https://mail.example.com/` are the same resource here. Tokens
  have the one that you added, and the one without the slash if you added both or neither.
- **Scopes**: An application gets what it asks for if the scope maps of the client have all of it. If it asks for no
  scope other than `openid`, `profile`, `email` and `offline_access`, or for any that no scope map has (supplementary
  ones don't count), it gets every scope that the person has from the scope maps. The scopes `openid`, `profile` and
  `email` are always added. An application always gets a refresh token, with or without `offline_access`. A refresh with
  such scopes keeps those that the application has. If a token request has scopes that contain the resource, the answer
  repeats those that were granted, next to the plain names. The tokens only have the plain names.
- **Consent**: People are asked every time that they connect an application, and see the scopes and the resource. Kanidm
  never [remembers](#remembered-consent) this, and an approval on the standard endpoints doesn't count here.
- **PKCE**: The method can be `S256`, `plain` or absent. If a request has a challenge, the verifier is required. It can
  be shorter than the 43 characters of the standard, as that of macOS is. If a request has no challenge, a verifier is
  ignored and logged, because iOS sends one. A redirect to the device itself, such as to `localhost`, always needs a
  challenge.
- **Response mode**: An application can also ask for `form_post`. Kanidm then sends the browser to
  `/adfs/oauth2/response`, which posts the code to the redirect address. The `state` can then have about 1000 bytes, and
  the `nonce` about 250, or fewer if they contain quotes or backslashes. This is for a redirect address that is a
  website, or for an application that reads the page itself, as Outlook on Windows does. Other applications don't get
  what a form contains.
- **Several replicas**: If an application refreshes the same grant on two replicas before the first refresh has
  replicated, it can lose its access. People then have to sign in again. Send the requests of one application to the
  same replica. If the clocks of replicas differ, the time for which the previous refresh token stays valid can be
  longer by that difference.
- **Tokens**: The issuer is `https://idm.example.com/adfs`, and the signature is always `RS256`, whatever algorithm the
  client has otherwise. The audience of the access token is the resource, which is always a string here. The audience of
  the ID token is the client ID from the request. The access tokens can instead be
  [those of another client](#access-tokens-of-another-client).
- **Claims**: The claim `upn` is the primary mail address of the person, or the SPN if there is none. A person whose
  primary mail address is the SPN of another account gets no tokens. The ID token also has `unique_name`, which is the
  same as `upn`, `oid` and `uid`, which are the UUID of the person, `sid`, which is a Windows security identifier that
  Kanidm makes from the UUID, and `tid`, which is the same for everybody. They replace custom claims of these names. The
  `sid` starts with `S-1-12-1`, and isn't the identifier that the person has in a Windows domain.
- **Certificates**: Each key that can sign has a self-signed certificate in `x5c`, because some applications refuse a
  key without one. It proves nothing about the key. Applications trust it because it comes from this server.

All OAuth2 clients that have this enabled share the issuer and the list of keys. A service must therefore check the
audience of an access token, and accept only its own resource.

To stop serving the client on these endpoints:

```bash
kanidm system oauth2 adfs disable exchange
```

Kanidm then refuses its codes and refresh tokens, and reports its access tokens as inactive. If you enable it again,
those that have not expired become valid again.

#### Access tokens of another client

Some services only accept one issuer. If yours already trusts the issuer of another OAuth2 client, it can't also trust
`https://idm.example.com/adfs`. For example, a mail server serves webmail with the client `mail`, and should serve
Outlook with the client `exchange`. You can then let `exchange` issue access tokens of `mail`, which is its _token
client_. This needs patch level 10 of domain level 1.14.

> [!WARNING]
>
> The service then also accepts access that was approved on the ADFS endpoints, with the weaker checks that are listed
> above. Upgrade every replica before you use this, see [the notes](../server_updates.md#114-pilot-patch-level-10).

Both clients need the resource that the applications ask for, and both have to give people at least one scope in common,
other than `openid`, `profile` and `email`. That one can be a supplementary scope, but the person also needs any scope
from the scope map of each client. Here, both scope maps already have `mail_users`, and that of `mail` has `mail:read`:

```bash
kanidm system oauth2 add-resource mail https://mail.example.com
kanidm system oauth2 add-resource exchange https://mail.example.com
kanidm system oauth2 update-sup-scope-map exchange mail_users mail:read
kanidm system oauth2 adfs set-token-client exchange mail
```

The access tokens of `exchange` then have the issuer, key and algorithm of `mail`. They differ from the other tokens of
`mail` as follows:

- They are always signed JWTs, also if `mail` has encrypted access tokens.
- `client_id` is the client ID that the application sent, and `adfs_client` is the UUID of `exchange`.
- They only have the scopes that the person has from both clients, including supplementary ones. This also applies to
  `openid`, `profile` and `email`. If no other scope is left, the person can't connect the application. The answer to
  the application still has the scopes of `exchange`.
- They have no `upn` or `email`. The service finds the person as it does for `mail`, such as by `sub`.
- The audience is the resource, and has to be in the list of `mail` in the same spelling. The origin of the landing URL
  of `mail` doesn't count. As in other tokens of `mail`, a host name or GUID is an array with one value.

The ID token and refresh token stay as they are. Applications still use the metadata of `/adfs`, and services that of
`mail`. A service that introspects these tokens uses the credential of `mail`. The userinfo endpoint refuses them.

A person loses the access as soon as one of the clients doesn't give it any more, for example when they leave the group
in the scope map of `mail`. Supplementary scopes alone don't keep it. Kanidm then reports the access tokens as inactive,
and refuses the refresh token. The application can continue once the person is added again, except where
[the grant has ended](#keeping-people-signed-in). A service that doesn't introspect accepts an access token until it
expires, after at most 15 minutes.

If you delete `mail`, the applications of `exchange` get no tokens until you choose another client, remove the setting,
or restore `mail`. They never get tokens of `/adfs` instead. To return to those, remove the setting. The access tokens
from before are then inactive:

```bash
kanidm system oauth2 adfs clear-token-client exchange
```

#### Exchange protocols

This is what Outlook and Apple Mail need to sign in to a mail server, or to a gateway in front of one, that has EWS or
EAS. Kanidm only issues the tokens.

> [!WARNING]
>
> Outlook for iOS and Android sends the refresh token to the cloud service of Microsoft, which then reads the mail for
> the application. Only allow its redirect address if you accept that.

Create the client. The group `mail_users` has to exist, and to contain the people who use the mail server. Each scope
here lets them use one of the protocols:

```bash
kanidm system oauth2 create-public exchange "Mail (Exchange)" https://mail.example.com
kanidm system oauth2 update-scope-map exchange mail_users EAS.AccessAsUser.All EWS.AccessAsUser.All
kanidm system oauth2 add-resource exchange https://mail.example.com
```

Applications can also ask for the address that they found the server at. If that is another one, add it too, such as
`https://autodiscover.example.com`.

Add the applications that you want to allow:

```bash
# Apple Mail, on iPhone and on Mac
kanidm system oauth2 adfs add-client-id exchange f8d98a96-0999-43f5-8af3-69971c7bb423
kanidm system oauth2 add-redirect-url exchange com.apple.Preferences://oauth-redirect
kanidm system oauth2 add-redirect-url exchange com.apple.Preferences://oauth-redirect/
kanidm system oauth2 add-redirect-url exchange com.apple.mobilemail://oauth-redirect
kanidm system oauth2 add-redirect-url exchange com.apple.preferences.internetaccounts://oauth-redirect/

# Outlook, on Windows and on other systems
kanidm system oauth2 adfs add-client-id exchange d3590ed6-52b3-4102-aeff-aad2292ab01c
kanidm system oauth2 add-redirect-url exchange \
  ms-appx-web://Microsoft.AAD.BrokerPlugin/d3590ed6-52b3-4102-aeff-aad2292ab01c
kanidm system oauth2 add-redirect-url exchange msauth.com.microsoft.Outlook://auth
# Outlook for Mac
kanidm system oauth2 add-redirect-url exchange urn:ietf:wg:oauth:2.0:oob

kanidm system oauth2 adfs enable exchange
```

Applications can change their client IDs and redirect addresses. If one is refused, compare the values that it sends to
the server with those of the client. Only add a redirect address that you know belongs to the application.

The mail server has to send applications to Kanidm. They first make a request without a token, or with the header
`Authorization: Bearer` and nothing after it. Answer both with the status `401`, without an `error`, and with this
header on one line:

```text
WWW-Authenticate: Bearer client_id="00000002-0000-0ff1-ce00-000000000000",
  token_types="app_asserted_user_v1 service_asserted_app_v1",
  authorization_uri="https://idm.example.com/adfs/oauth2/authorize"
```

- `client_id` is the ID of Exchange, not that of the application.
- `token_types` is for EAS.
- Outlook from Microsoft 365 also needs `issuer_kind="ADFS"`.
- If the server also offers `Basic`, an application can ask for a password instead. If it has to offer that, put
  `Bearer` first.
- Use the same `authorization_uri` for every host and protocol, including Autodiscover.

For each access token, the server has to check the signature, the issuer `https://idm.example.com/adfs` (or that of the
[token client](#access-tokens-of-another-client)), the expiry, that the audience is its own resource, and that the scope
has the permission for the protocol. It should also [introspect](https://datatracker.ietf.org/doc/html/rfc7662) the
token at `/oauth2/token/introspect`, so that access ends when you revoke it. `upn` is the name of the mailbox. A token
of a token client doesn't have it.

People have to sign in again when their login session ends, which is after a day by default, or if the application
hasn't connected for 16 hours. You can [keep them signed in](#keeping-people-signed-in) for longer. The sign-in window
of macOS may not offer a saved passkey. People who add an account there may need a password and TOTP.

On a Mac, several processes use the same sign-in, and one can still have the old refresh token minutes or days after
another replaced it. People then have to sign in again. To prevent that,
[let old refresh tokens work](#applications-that-use-old-refresh-tokens) for 24 hours of use.

Outlook for Mac only opens the sign-in page of Kanidm if the host, such as `idm.example.com`, is in its managed
preference `ADFSAuthorizedURLs`. This needs the version for Microsoft 365, 16.106 or later, see
[the instructions of Microsoft](https://learn.microsoft.com/en-us/exchange/plan-and-deploy/post-installation-tasks/enable-modern-auth-in-exchange-server-on-premises).
It may still show its own form with a password first. Enter the mail address there, but not the real password, as Kanidm
only asks for it after that.

The Mail application of iOS 27.3, the accounts of macOS 27.3 and Outlook 16.118 for Mac have signed in through these
endpoints and read mail, with access tokens of `/adfs` and with those of a token client. The Apple applications can send
no challenge, but then a verifier. Outlook on Windows, iOS and Android has not been tested. What it needs is from
published reports. For a mail server, see [the example for Stalwart](oauth2/examples.md#stalwart).

## Keeping People Signed In

A client loses access when the login session ends with which the person signed in to it, which is after a day by
default. People then have to sign in again. On domain level 1.14, you can let some clients keep access for longer, such
as mail on a phone or a desktop, without longer sessions in the browser. This needs three settings:

```bash
# How long people stay signed in to this client, here 90 days.
kanidm system oauth2 set-grant-lifetime <client name> 7776000
# After how long without use the client loses access, here 30 days. The default is 16 hours.
kanidm system oauth2 set-refresh-token-expiry <client name> 2592000
# How long the account policy allows this for.
kanidm group account-policy oauth2-grant-lifetime idm_all_accounts 7776000
```

In the web interface, the first two are on the Advanced tab of the client.

- The lifetime counts from when the person signs in to the client. Renewing tokens doesn't extend it. If it is shorter
  than the session, access ends earlier than the session, whatever the account policy allows.
- Each new sign-in gives new access with the full lifetime. While the person is logged in to Kanidm, that can happen
  without a question if Kanidm [remembers their consent](#remembered-consent) or doesn't ask for it. The access from the
  sign-in before stays until it ends too. So don't set this for a web application that signs people in on every visit.
- The smallest value of all [account policies](../accounts/account_policy.md#policy-resolution) of a person counts. A
  policy that sets `auth-expiry` but not `oauth2-grant-lifetime` allows nothing beyond the session. The server logs when
  a grant has reached its end, and the limits for it.
- A changed value also applies to grants that already have a lifetime, from the next time that the client renews its
  tokens. A grant from before the client had this setting ends with its session.
- Without a value, `set-grant-lifetime` binds the client to the session again.
- Dynamically registered clients, client credentials and exchanged API tokens don't use this setting.

These still end access before that time:

- The person logs out in the browser with which they signed in to the client, or somebody ends that session. This also
  works after the session has expired.
- The password, TOTP or passkey that the person used for that session is changed or removed.
- The account expires or is deleted.
- An old refresh token is used again, which can mean that somebody has stolen it. You can
  [allow this for some time](#applications-that-use-old-refresh-tokens).
- The scope maps give the person none of the scopes any more. If only some are left, the client keeps those. This is
  checked each time that the client renews its tokens, and only for clients with a grant lifetime.
- The account has had more than 48 login sessions since then. The server keeps the newest 48, including those that ended
  in the last 7 days.

A service that validates access tokens itself, and doesn't introspect them, can accept one for up to 15 minutes after
access has ended.

> [!WARNING]
>
> A stolen refresh token is also useful for longer. If neither the client nor a thief uses it, access ends after the
> time without use, so don't make that longer than people need.

### Applications That Use Old Refresh Tokens

Each time that a client renews its tokens, it gets a new refresh token that replaces the one before. If the replaced one
is used again, Kanidm can't tell whether the client or a thief does that, so it ends the access. But some applications
have several processes that share a sign-in and don't always tell each other about the new token. People then have to
sign in again, although nothing is wrong. Mail on a laptop is an example, as its processes can be asleep for a night or
a weekend between two renewals.

On domain level 1.14, you can let replaced refresh tokens work for some time:

```bash
# For how long, here 24 hours of use. The most is 604800, which is 7 days.
kanidm system oauth2 set-refresh-token-reuse <client name> 86400
# Allow nothing again, which is the default.
kanidm system oauth2 set-refresh-token-reuse <client name>
```

In the web interface, this is "Old refresh tokens keep working for" on the Advanced tab of the client. It is available
for public clients and for clients with a secret, also on the [ADFS endpoints](#adfs-compatibility). Only set it for an
application that needs it. 24 hours suit most of them.

A client that presents an old token within this time gets the current refresh token, and a new access token.

- The time is in hours of use, so that a laptop can sleep. The time between two renewals counts as one hour at most,
  however long it is. An old token works for at least the time that you set after it was replaced, and for less than one
  hour of use more. After the last renewal, one hour counts at most.
- Every old token has its own time, however many newer ones there are.
- Old tokens extend nothing. Access still ends as described above, and when the client hasn't renewed its tokens with
  the current one for the time in `set-refresh-token-expiry`.
- That time also applies to each old token, from when it was issued and in real time. The default of 16 hours is too
  short for a laptop that sleeps over a weekend, so set both.
- If the client asked for fewer scopes since, the person lost some, or you removed a resource, an old token doesn't
  bring them back.
- After this time, using an old token ends the access, as without this setting.
- A changed value applies from the next renewal. Tokens from before the client had this setting don't get any time.
- Access that has no end always ends when an old token is used. That is the case if the login session of the person
  never expires and the client has no grant lifetime.
- Dynamically registered clients, client credentials and exchanged API tokens don't use this setting.
- If two replicas can't replicate and the client uses both, the use on one of them can be missed. An old token can then
  work for longer or for less time, by up to the time that they were apart.

The server logs each old token that it accepts because of this setting, with the person, the client, the session and how
old the token is.

> [!WARNING]
>
> This makes theft harder to detect. Somebody who steals a refresh token and uses it within this time gets the current
> tokens, and can stay unnoticed for as long as they keep doing so, until the access ends for another reason. Without
> this setting, access ends as soon as both of them have used the token.
>
> [RFC 9700](https://datatracker.ietf.org/doc/html/rfc9700#section-2.2.2) requires that a refresh token of a public
> client either is replaced each time that it is used or is bound to a key. A public client with this setting has
> neither in full, so this is an exception that you choose. For a client with a secret, the secret also protects its
> refresh tokens.

### Lost Devices

People can see which clients have access, and end it, on the Sessions page of the web interface or with these commands:

```bash
kanidm person oauth2-session status <username>
kanidm person oauth2-session destroy <username> <session id>
```

This also withdraws the [remembered consent](#remembered-consent) for that client. The person's other devices keep their
access to it.

Members of `idm_people_admins` can do this for others, except for high-privilege accounts. If the person also signed in
to Kanidm on the lost device, then they should end that login session too, on the same page or with
`kanidm person session`. Administrators can't do that for them by default. The person should also remove passkeys that
were on the device.

## Resetting a Basic Client Secret

In the case of disclosure of the basic secret or some other security event where you may wish to invalidate the basic
secret, you can reset it with.

```bash
kanidm system oauth2 reset-basic-secret
```

Each client has unique access secrets, so this is limited to each oauth2 client.

## Cryptographic Key Management

Each client has unique cryptographic keys for signing and encryption. These keys are uniquely identifier by a key
identifier. You can view the keys of an OAuth2 client when you show that client.

```
kanidm system oauth2 get <client name>

---
class: oauth2_resource_server
class: oauth2_resource_server_public
...
key_internal_data: 56f8e5344e08: retained jws_es256 1745462028
key_internal_data: 5c80e8470d91: valid jwe_a128gcm 0
key_internal_data: 8ba2fba530a3: valid jws_es256 0
```

The `key_internal_data` fields list the available keys of the client. Here we see that there is a valid `jwe_a128gcm`
and `jws_es256` key, and a rotated `jws_es256` which has be retained for signature validation.

All active keys can be scheduled for rotation if your security requirements necesitate this.

```
kanidm system oauth2 rotate-cryptographic-keys <client name> <rotation time>
kanidm system oauth2 rotate-cryptographic-keys my_client "2020-09-25T11:22:02+10:00"
```

When a key is rotated it will be retained and considered valid for signature validation and decryption, but will not be
used for new operations.

If you believe a key has been compromised you can revoke it.

```
kanidm system oauth2 revoke-cryptographic-key <client name> <key id>
kanidm system oauth2 revoke-cryptographic-key my_client 56f8e5344e08
```

```
kanidm system oauth2 get <client name>

---
class: oauth2_resource_server
class: oauth2_resource_server_public
...
key_internal_data: 56f8e5344e08: revoked jws_es256 1745462028
```

## WebFinger

[WebFinger][webfinger] provides a mechanism for discovering information about entities at a well-known URL
(`https://{hostname}/.well-known/webfinger`).

It can be used by a WebFinger client to [discover the OIDC Issuer URL][webfinger-oidc] of an identity provider from the
hostname alone, and seems to be intended to support dynamic client registration flows for large public identity
providers.

Kanidm v1.5.1 and later can respond to WebFinger requests, using a user's SPN as part of [an `acct` URI][rfc7565] (eg:
`acct:user@idm.example.com`). While SPNs and `acct` URIs look like email addresses, [as per RFC 7565][rfc7565s4], there
is no guarantee that it is valid for any particular application protocol, unless an administrator explicitly provides
for it.

When setting up an application to authenticate with Kanidm, WebFinger **does not add any security** over configuring an
OIDC Discovery URL directly. In an OIDC context, the specification makes a number of flawed assumptions which make it
difficult to use with Kanidm:

- WebFinger assumes that an identity provider will use the same Issuer URL and OIDC Discovery document (which contains
  endpoint URLs and token signing keys) for _all_ OAuth 2.0/OIDC clients.

  Kanidm uses _client-specific_ Issuer URLs, endpoint URLs and token signing keys. This ensures that tokens can only be
  used with their intended service.

- WebFinger endpoints must be served at the _root_ of the domain of a user's SPN (ie: information about the user with
  SPN `user@idm.example.com` is at
  `https://idm.example.com/.well-known/webfinger?resource=acct%3Auser%40idm.example.com`).

  Unlike OIDC Discovery, WebFinger clients do not report their OAuth 2.0/OIDC client ID in the request, so there is no
  way to tell them apart.

  As a result, Kanidm _does not_ provide a WebFinger endpoint at its root URL, because it could report an incorrect
  Issuer URL and lead the client to an incorrect OIDC Discovery document.

  You will need a load balancer in front of Kanidm's HTTPS server to send a HTTP 307 redirect to the appropriate
  `/oauth2/openid/:client_id:/.well-known/webfinger` URL, _while preserving all query parameters_. For example, with
  Caddy:

  ```caddy
  # Match on a prefix, and use {uri} to preserve all query parameters.
  # This only supports *one* client.
  example.com {
    redir /.well-known/webfinger https://idm.example.com/oauth2/openid/:client_id:{uri} 307
  }
  ```

  If you have _multiple_ WebFinger clients, it will need to map some other property of the request (such as a source IP
  address or `User-Agent` header) to a client ID, and redirect to the appropriate WebFinger URL for that client.

- Kanidm responds to _all_ WebFinger queries with [an Identity Provider Discovery for OIDC URL][webfinger-oidc],
  **ignoring** [`rel` parameter(s)][webfinger-rel].

  If you want to use WebFinger in any _other_ context on Kanidm's hostname, you'll need a load balancer in front of
  Kanidm which matches on some property of the request.

  WebFinger clients _may_ omit the `rel=` parameter, so if you host another service with relations for a Kanidm
  [`acct:` entity][rfc7565s4] and a client _does not_ supply the `rel=` parameter, your load balancer will need to merge
  JSON responses from Kanidm and the other service(s).

Because of these issues, we recommend that applications support _directly_ configuring OIDC using a Discovery URL or
OAuth 2.0 Authorisation Server Metadata URL instead of WebFinger.

If a WebFinger client only checks WebFinger once during setup, you may wish to temporarily serve an appropriate static
WebFinger document for that client instead.

[rfc7565]: https://datatracker.ietf.org/doc/html/rfc7565
[rfc7565s4]: https://datatracker.ietf.org/doc/html/rfc7565#section-4
[webfinger]: https://datatracker.ietf.org/doc/html/rfc7033
[webfinger-oidc]: https://datatracker.ietf.org/doc/html/rfc7033#section-3.1
[webfinger-rel]: https://datatracker.ietf.org/doc/html/rfc7033#section-4.3

## Remembered consent

Kanidm asks for consent when a person first authorises an application. It doesn't ask again if one earlier approval of
that person for the same client covers the whole request:

- The redirect address is the same.
- Every scope that the application would get was approved.
- Every [resource](#resource-indicators) in the request was approved. An approval without a resource is only for
  requests without one, because their tokens are for another audience.

A request can be for less than was approved. Several approvals are never added together. With `prompt=consent`, Kanidm
asks even if everything was approved, unless you
[disabled the prompt](#disabling-the-consent-prompt-in-enterprise-environments) of the client. With `prompt=none`, it
returns `interaction_required` instead of asking.

Kanidm can only skip the question if the redirect address or a secret proves which application it is:

| Client                                                     | Consent is remembered                                   |
| ---------------------------------------------------------- | ------------------------------------------------------- |
| Confidential                                               | At every redirect address                               |
| Public, registered `https` address of a server             | Yes                                                     |
| Public, own URI scheme, `http`, `localhost` or loopback IP | No, any application on a device can use such an address |
| Registered by the application itself                       | No                                                      |
| Any, on the [ADFS endpoints](#adfs-compatibility)          | No                                                      |

Kanidm keeps a person's approvals of the last eight different requests for each client, in the attribute
`oauth2_consent` of the account. They are withdrawn when:

- somebody ends an OAuth2 session of the person with that client by hand, while the session is still valid. People can
  always do this for their own account, also in a session that isn't unlocked
- the client is deleted. Restoring it doesn't bring them back
- the person, a member of `idm_people_admins`, or for a service account somebody who manages it, withdraws them for all
  clients, with a `DELETE` to `/v1/person/{id}/_attr/oauth2_consent` in a session that is unlocked for changes. This
  also works when the application has no session. As for other changes, `idm_people_admins` can't do this for members of
  `idm_high_privilege`. The address for a service account is `/v1/service_account/{id}/_attr/oauth2_consent`.

Consent stays when the person logs out, when somebody ends a login session, when a session expires, and when the
application revokes its own token. Removing a scope, resource or redirect address from the client makes its requests
smaller or refuses them. If you add the same one again, the earlier approval counts again.

Withdrawing consent through `oauth2_consent` doesn't end the access that an application already has, which can
[last longer than the login session](#keeping-people-signed-in). End its OAuth2 sessions for that.

## Disabling the consent prompt in enterprise environments

By default Kanidm will present the user with a consent prompt when they first authorize an app or when a request
[asks for something that they haven't approved](#remembered-consent) - this is a required part of the OIDC spec
([Section 3.1.2.4][oidc-consent]).

In some cases, such as an enterprise deployment, this consent can be gathered by other means (e.g. employee contract)
and the interactive prompt is not necessary. To disable it:

```bash
kanidm system oauth2 disable-consent-prompt <name>
```

It should **not** be disabled if consent isn't granted non-interactively.

The prompt cannot be disabled for public clients to secure against impersonating the application (as per [RFC-6819
5.2.3.2]).

[oidc-consent]: https://openid.net/specs/openid-connect-core-1_0.html#rfc.section.3.1.2.4
[rfc6819s5232]: https://www.rfc-editor.org/rfc/rfc6819#section-5.2.3.2
