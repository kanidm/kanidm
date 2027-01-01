# Access tokens of another client on the ADFS endpoints

Status: implemented in patch level 10 of domain level 1.14, except for the web client. Apple Mail on iOS and macOS, and
Outlook for Mac, have used it with [Stalwart](../../integrations/oauth2/examples.md#stalwart).

## Problem

Clients with [ADFS compatibility](../../integrations/oauth2.md#adfs-compatibility) get tokens with the issuer
`https://idm.example.com/adfs`. Other clients each have an issuer of their own, such as
`https://idm.example.com/oauth2/openid/mail`.

Some services only accept one issuer for an account. A mail server that serves webmail and IMAP through the client
`mail` can't also accept Outlook and Apple Mail through the ADFS endpoints. The two groups of applications can't use the
same mailbox.

## Proposal

An administrator can choose another OAuth2 client, the _token client_, for a client that has ADFS compatibility. The
access tokens then look like those of the token client. Everything else stays on the ADFS endpoints.

| Token         | Read by         | Without a token client     | With a token client                |
| ------------- | --------------- | -------------------------- | ---------------------------------- |
| ID token      | The application | Issuer `/adfs`, `RS256`    | No change                          |
| Refresh token | Kanidm          | Belongs to the ADFS client | No change                          |
| Access token  | The service     | Issuer `/adfs`, `RS256`    | Issuer and key of the token client |

Dynamically registered clients already work like this: they use the issuer and keys of their resource server.

In this document, `exchange` is the ADFS client and `mail` is its token client. These are only examples. Mail is the
case that needs this now, but the server knows nothing about mail, Exchange or any scope of theirs. It works for any
service that trusts the issuer of one OAuth2 client, and has applications that need the ADFS endpoints.

### Goals

- A service that trusts `mail` accepts these access tokens without a change to its issuer.
- `mail` and its other applications keep all of their requirements, including PKCE.
- `exchange` can never give access that the person couldn't get through `mail`.
- Without the setting, nothing changes.

### Not included

- ID tokens or refresh tokens of the token client.
- Several token clients for one ADFS client. A fixed client ID, such as that of Outlook, can only belong to one ADFS
  client. Outlook can then only use services that share a token client. If somebody needs more, the reference can get
  several values later, and the resource of the request then selects one. Existing settings stay valid.
- The standard endpoints. Applications that can use them can already share an issuer, with one client or with dynamic
  registration.
- Service accounts and dynamic clients.

## The access token

It is always a signed JWT (`typ: at+jwt`), also if `mail` otherwise has encrypted access tokens. A service can then tell
that a token has expired without asking Kanidm.

| Claim          | Value                                           |
| -------------- | ----------------------------------------------- |
| `iss`          | The issuer of `mail`                            |
| Signature      | The key and algorithm of `mail`                 |
| `sub`          | The UUID of the person, as for every client     |
| `aud`          | The one resource of the request, see below      |
| `client_id`    | The client ID that the application sent, as now |
| `scope`        | See [scopes](#scopes)                           |
| `adfs_client`  | New: the UUID of `exchange`                     |
| `upn`, `email` | Absent, as in the other tokens of `mail`        |

`aud` has the same format as in the other tokens of `mail`: a string for an address, and an array with one value for a
host name or GUID.

`adfs_client` is necessary for the checks below. The signature is that of `mail`, so nothing else in the token tells
Kanidm that `exchange` issued it. The stored session has the same information, but may not have reached the replica that
is asked. Only Kanidm has the key, so nobody else can add or remove the claim.

## Rules

One function decides if a grant can have an access token of the token client. It is used at each of these moments:

| Moment                | If a rule fails                                                  |
| --------------------- | ---------------------------------------------------------------- |
| Authorisation request | Refused before consent, with `access_denied` or `invalid_target` |
| Exchange of a code    | Refused with `invalid_grant`                                     |
| Refresh               | Refused with `invalid_grant`, see below                          |
| Introspection         | `active: false`                                                  |

The rules are:

1. `exchange` exists, still has ADFS compatibility, and still has `mail` as its token client.
2. `mail` exists and has a key that can sign.
3. The resource is allowed for **both** clients. For `mail`, it must be in the list of resources exactly as it is in the
   token. The origin of a landing URL doesn't count there.
4. The person can still use **both** clients: the scope map of each gives them at least one scope, not counting
   supplementary ones.
5. The scope maps of **both** clients still give the person every scope of the token.

The existing checks also apply: the account is valid, and neither the login session nor the grant was revoked. Those of
the ADFS endpoints are first, and keep their own errors: `invalid_target` for a code or refresh token if `exchange` lost
the resource, and the status `401` if it has no ADFS compatibility any more. They don't end the grant either.

A refused refresh doesn't end the grant or use up the refresh token, because a replica can be behind. One exception
exists today and stays: a client with a [grant lifetime](../../integrations/oauth2.md#keeping-people-signed-in) ends the
grant if its own scope maps give the person nothing any more, not counting supplementary ones.

If a rule fails, Kanidm never falls back to an access token with the issuer `/adfs`. If the reference can't be resolved,
the client gets no tokens until an administrator corrects it.

Kanidm normally removes a reference when its target is deleted or in conflict. That would remove the setting, and the
next refresh would give a token with the issuer `/adfs`. This attribute is therefore excluded from referential
integrity. The reference stays, and works again if `mail` is restored.

### Scopes

The access token has only the scopes that the person has from both `exchange` and `mail`. Supplementary scope maps count
for both, but only decide what is in the token. As for every client, they don't decide who can use it, so the person
also needs a scope from the scope map of each client. The request is refused if the token would have no scope, not
counting `openid`, `profile` and `email`. The ADFS endpoints add those three to every grant, but the access token only
has them if both scope maps give them to the person.

For example, `exchange` has `EAS.AccessAsUser.All` in its scope map and `mail:read` in its supplementary one. `mail`
only knows `mail:read`. The access token has `mail:read`. The answer to the application still repeats
`EAS.AccessAsUser.All`, because Outlook refuses the tokens without it.

An administrator limits these applications with the scope maps of `exchange`. If `mail` has a scope for administration,
don't add it to `exchange`.

### Ending access

| Action                                                             | Effect                                                         |
| ------------------------------------------------------------------ | -------------------------------------------------------------- |
| Remove the person from the group in the scope map of either client | No new tokens, and existing ones are inactive                  |
| Revoke the grant, or the login session                             | The same, as now                                               |
| Disable ADFS compatibility for `exchange`                          | The same, for everybody who uses it                            |
| Remove the setting                                                 | Existing tokens are inactive. New ones have the issuer `/adfs` |
| Delete `mail`                                                      | No new tokens. Kanidm doesn't accept existing ones any more    |

"Inactive" is the answer to introspection. A service that only checks the signature accepts a token until it expires,
after at most 15 minutes. A service can also remember an earlier answer. Once `mail` is deleted, its credential is gone
too. Introspection without a valid credential then answers with the status `401`, as for every token whose key Kanidm
doesn't know.

## Other endpoints

- **Introspection.** The key of a token decides which introspection credential is necessary, so a service uses the one
  that it already has for `mail`. The answer has the `client_id` from the token, not `mail`.
- **Userinfo.** Refused for tokens with `adfs_client`, as for all tokens of the ADFS endpoints.
- **Revocation.** Works without a change.
- **Discovery and keys.** No change. Applications use the metadata of `/adfs`, and services that of `mail`.
- **Consent and sessions.** The page for consent and the list of connected applications still show `exchange`.

## Setting

A new attribute `oauth2_rs_adfs_token_client`, a reference with one value, next to the existing ADFS attributes. It
needs patch level 10 of domain level 1.14, and is absent by default.

- Members of `idm_oauth2_admins` can read, set and remove it. They already manage every OAuth2 client, so this gives
  nobody a client that they couldn't change before.
- The server refuses a reference to something that isn't an OAuth2 client, or to the client itself. It only checks a
  change, so that a conflict between replicas doesn't stop a client from storing its sessions.
- There is no new endpoint. The existing calls for an OAuth2 client read and change it. SCIM shows the name and UUID of
  `mail`. The earlier API below `/v1`, and so the command line, only shows the UUID, as for every single reference.

On the command line:

```bash
kanidm system oauth2 adfs set-token-client exchange mail
kanidm system oauth2 adfs clear-token-client exchange
```

In the web client, the card "ADFS compatibility mode" gets a row "Access tokens". It shows the chosen client, with
actions to choose it from a lookup and to remove it. The dialog names what changes for the service, and says if the two
clients have no resource in common. The design is drawn and approved before it is built.

## Security

The setting extends what an ADFS client can reach, so it needs the security review from
[CONTRIBUTING](https://github.com/andrewreid/kanidm/blob/master/CONTRIBUTING.md).

**What becomes weaker.** A service that trusts `mail` now also accepts access that was approved on the ADFS endpoints.
PKCE is optional there, and the client IDs are public. The
[known limits](../../integrations/oauth2.md#adfs-compatibility) of these endpoints then apply to accounts in that
service.

**What limits it.**

| Concern                                                  | Limit                                                                        |
| -------------------------------------------------------- | ---------------------------------------------------------------------------- |
| `exchange` is used to get more than `mail` allows        | Rules 3 to 5                                                                 |
| A token of `exchange` is treated as one of `mail` itself | `adfs_client`, checked in every place that reads access tokens               |
| Access continues after `exchange` was disabled           | Rule 1 on introspection and refresh                                          |
| The relaxed checks reach the standard endpoints          | Neither kind of endpoint accepts the other's codes or refresh tokens, as now |
| A token is used at another service of `mail`             | One resource in `aud`. Each service has to check it                          |

**Audit.** The log has the person, both clients and the resource when a token is issued, and the rule that failed when
one is refused. It never has a token or a code.

## Upgrade and rollback

Upgrade every replica before you use the setting. An older one doesn't know `adfs_client`, and would answer for these
tokens as if they belonged to `mail`.

To go back, remove the setting. Grants continue, but the service refuses their access tokens. Before a return to an
earlier build, also wait until the access tokens of `mail` have expired, which takes 15 minutes.

## Tests

- **Tokens.** The issuer, key, algorithm and claims of all three tokens, with and without the setting. The tokens of
  `mail` don't change.
- **Each rule, at each moment.** Including a person in only one of the groups, one who only has supplementary scopes of
  a client, a resource in only one of the lists, and a scope that only one client has.
- **After a change.** Each row of [ending access](#ending-access), then introspection and refresh. A person who is added
  again can continue with the same grant, except where the grant was ended.
- **Readers of tokens.** Introspection with the credential of `mail`, with that of another client and without one.
  Userinfo refuses the token, and revocation accepts it.
- **References.** The client itself, a group, a deleted client, and a setting that a conflict left without a target.
- **Refresh.** Rotation, the 30 seconds of grace, reuse of old refresh tokens, and lasting grants.
- **Migration.** Patch level 9 to 10, and the permissions of the built-in profile.
- **Real applications.** One service that trusts only `mail`: a standard client and an ADFS client open the same
  account. Apple Mail and Outlook for Mac accept an access token whose issuer differs from that of the ID token. Outlook
  on other systems hasn't been tested.

## Alternatives

- **Trust `/adfs` in the service instead.** The applications of `mail` stop working there.
- **Enable ADFS compatibility for `mail`.** It weakens the client that all the other applications use, which must also
  become public.
- **Accept several issuers in the service.** This depends on the service. Some select the issuer by the domain of the
  account, which doesn't help if both kinds of application open the same account.
- **Exchange the tokens in a proxy.** It would need a key that services trust, or decide who has access outside Kanidm.
