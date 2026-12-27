# OAuth2 dynamic client registration

**Component scope.** This downstream design accompanies a dormant generic backend and HTTP API cut for `1.13.0-dev`.
Ordinary constructors cannot enable DCR: installation still requires an immutable synthetic fixture capability and the
exact draft schema. No production domain level or migration installs it. The current code supports trusted interactive
(no refresh) and DPoP background profiles, stateless registration, typed administrative actors, signed browser consent,
replicated grants, an explicit authenticated relay and local restore containment. Browser consent and administration
use `server/ui`. The **Connected apps** tab appears on an OAuth2 client when the installation exposes the DCR API.

**Separate release work.** Production installation/migration, independent host and load-balancer recovery rehearsals,
real native/mail client compatibility, resource/audience policy and maximum-observed last-use
telemetry remain required follow-ups. Historical fixture evidence below is not production or client compatibility
proof. Generic DCR requires no SCIM destination or mailbox. Mailbox selection, address ownership and reuse protection
belong to the separate mail/provisioning program; registration cannot select an inbox or establish account ownership.
The mailbox requirements retained later in this design are future program contracts, not capabilities of this cut.

**Decision.** Dynamic client registration (DCR) is a generic Kanidm capability whose policy an administrator controls per
OAuth2 resource server. Decisions apply to the downstream fork. The original design baseline was `616dea99`;
the [availability design](oauth2_dynamic_availability.md) records the later dormant relay and recovery checkpoints.

**Decision.** Authorising a dynamically registered client requires [explicit eligibility](#explicit-eligibility) on that
resource server. Administrators may assign individual users, groups or both.

## What registration means

An administrator defines a resource server and the access it may offer. A public application registers to receive a
client ID. The ID lets Kanidm associate a request with registration settings. It proves neither the publisher's identity
nor the identity of the device. Only an authenticated user with the necessary permissions can grant access.

For example, Sam has Staff and Consulting mailboxes. Sam consents to a mail application using Staff. Another
installation with the same name must ask independently. The first installation must also obtain separate consent for
Consulting. Neither registration can create a mailbox, change an assignment or use the provisioning API key.

## Stateless registration

**Decision.** Return a self-contained `client_id` as described in
[RFC 7591, appendix A.5.2](https://www.rfc-editor.org/rfc/rfc7591.html#appendix-A.5.2). The server records a grant only
after a user authorises access. Retain the registration UUID on every grant and support bulk revocation of associated
grants. Defer individual registration blocking. Anonymous registration generates no directory write or replication
event.

| State                                           | Where it lives                                   | When it changes                               |
| ----------------------------------------------- | ------------------------------------------------ | --------------------------------------------- |
| DCR policy, generation and dedicated key object | Replicated configuration for the resource server | Administrative changes and key management     |
| Signed registration                             | Client application                               | Registration or re-registration               |
| User grant and session                          | Replicated OAuth2 session state                  | Authorisation, refresh, expiry and revocation |

### Identity and token audiences

**Decision.** Keep the parent issuer stable across registrations. Distinguish the OAuth2 client that requested access
from the service that accepts an access token. The dormant dynamic path carries the exact requesting client ID
separately from the resource server audience; manual clients retain their existing identity handling.

| Context                                  | Required identity                                                                                                                                  |
| ---------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------- |
| Discovery and issuer (`iss`)             | The configured parent issuer, available before registration.                                                                                       |
| Authorisation, code exchange and refresh | The exact client ID returned to this installation.                                                                                                 |
| OIDC ID token, when issued               | The requesting client ID in `aud` and in `azp` if present. [OpenID Connect Core §2](https://openid.net/specs/openid-connect-core-1_0.html#IDToken) |
| Access token and introspection           | The intended resource in `aud` and the actual requesting client in `client_id`. For Stalwart, validate the configured service audience.            |
| Introspection caller                     | The service's dedicated credential, independent of the requesting client ID.                                                                       |
| Mailbox grant                            | The person's subject and the selected assignment UUID. Only a confirmed primary address can supply the mailbox `username`.                         |

Keep ordinary manual integrations compatible. A manually configured mailbox client still needs an assignment binding and
authenticated introspection. DCR eligibility, registration expiry and DCR key rotation apply only to dynamic clients. A
generic client outside the mail integration has no mailbox requirement.

### Shared issuer callbacks

In the experiment, enabling registration for a valid HTTPS issuer advertises
[RFC 9207](https://www.rfc-editor.org/rfc/rfc9207.html#section-2) in both discovery documents. Every client sharing that
issuer receives the same `iss` value alongside the code or error, including silent responses. Before enabling, remove
any `iss` parameter from the manual client's registered callback query. A conflicting callback cannot start
authorisation or complete a pending decision while the issuer advertises support. Percent-encoded names count too.

Disabling registration removes the advertisement and restores the previous format for new manual requests. A manual
consent issued while registration was enabled retains its issuer through the decision. Dynamic consent still requires a
live registration and the same parent issuer. A parent rename requires a fresh authorisation.

On the legacy bearer API, explicit rejection with an issuer returns HTTP 302. Manual-only rejection keeps the legacy
HTTP 200 with a `Location` header. The browser transaction API continues to return a JSON redirect step.

### Proposed registration and exchange

1. A dedicated registration handler reads the enabled parent and its policy in a query transaction. Validate and bound
   the metadata before signing. Generate a fresh registration UUID even for identical requests.
2. Return a versioned, purpose-specific compact JWS using Kanidm's existing ES256 key provider. Include the parent UUID,
   DCR generation, registration UUID, issue time, deadline for starting authorisation, approved callback URIs and scope
   ceiling. Include the bounded, unverified text label if supplied so consent and inventory can display it. The
   protected header identifies the signing key. Omit remote branding, user identifiers, mailbox addresses and
   credentials. A signature gives integrity. The contents are public and can appear in URLs. Bound the encoded length
   and test client and proxy limits.
3. For a new authorisation, resolve dynamic IDs before the case-insensitive lookup in `Oauth2RSInner::rs_set_get`.
   Reserve a disjoint namespace after checking existing names. Preserve the exact bytes. Use unverified routing fields
   only to locate a local candidate key. Require the expected type, algorithm, signature, parent, generation, key
   status, time window and current policy. For an existing grant, follow the [refresh rules](#two-lifetimes). Reject
   malformed dynamic IDs without falling back to a manual client. Never fetch a key from a client-supplied URL.
4. At authorisation, bind the exact client ID by digest and the registration UUID to the approved resource, redirect
   URI, PKCE challenge and user session. Carry that binding through consent and code exchange. Today's
   `TokenExchangeCode` in `server/lib/src/idm/oauth2.rs` assumes the resource server key identifies the client. Several
   clients sharing a parent invalidate that assumption.
5. Persist a pending dynamic grant at approval. The draft `DbValueOauth2Session::V4` records the exact client ID digest,
   registration, generation, key, scopes and approving replica. On exchange, consume the pending grant and carry the
   exact client ID in the protected access token. Introspection checks the digest before returning that ID. Test token
   size at the mail protocol boundary. Keep unrelated manual sessions in their existing format. Adding a mailbox binding
   to a manual client needs a separate schema review and new authorisation. All replicas must understand the grant
   format before activation.

### Two lifetimes

For the pilot, allow a new registration to start an authorisation for 24 hours. This is a proposed operational default.
Allow an already started flow to finish within its bounded consent and code lifetimes. Independently, the
[open public client draft, section 3.12](https://www.ietf.org/archive/id/draft-ietf-mailmaint-oauth-public-06.html#section-3.12)
requires a client ID to remain usable with a valid refresh token.

For refresh, validate the refresh token and load the matching live grant. Compare the exact presented client ID with its
stored digest and enforce all current revocation and policy checks. The grant supplies the trusted binding. Never use an
expired registration alone to start a new grant. Avoid a universal client expiry check ahead of grant-type dispatch.
After the start window, a client adding another account registers again. Keep the first account's refresh token paired
with its original client ID. Exercise that case independently of two grants under a single registration.

### Rotation and replication

Give each enabled resource server a dedicated DCR key object. The current `rotate_keys` in
`server/lib/src/server/keys/internal.rs` rotates the enabled key types on an object together. A separate object lets
operators rotate registration keys independently of OAuth token keys and manually configured clients.

1. Schedule a successor key with a future activation time through the existing key-object machinery. Use one coordinated
   rotation per parent. Confirm each serving replica has loaded the successor before cutover. Drain lagging replicas if
   necessary. A future timestamp alone cannot prove delivery.
2. The newest eligible signer issues new IDs. Keep the previous public key available for verification through the last
   permitted start time plus outstanding consent and code lifetimes and clock skew. Remove the old signing capability
   once issuance switches. In the experimental implementation `RotateKey` schedules the successor. An authorised
   operator runs `RetireReplacedKeys` separately after cutover. The `keys_rotate_and_can_be_revoked` test confirms that
   retirement before cutover leaves both keys valid. After cutover the old key is verification-only and previously
   issued registrations and grants still work.
3. Existing grants survive normal rotation using the stored binding. Retire obsolete verification material after the
   overlap. Keep routine retirement distinct from emergency revocation. For suspected compromise, revoke the key and
   block grants issued under it, including refresh and introspection. Keep the compromised key ID blocked for the
   generation even after key records are trimmed.

Kanidm's `ValueSetKeyInternal::repl_merge_valueset` gives revocation precedence over valid or retained state. OAuth2
session merging likewise favours revoked sessions. A disable and re-enable cycle must allocate a fresh generation and
permanently invalidate the previous generation. Key revocation and generation changes remain independent of bulk grant
revocation.

Replication is eventually consistent. A replica missing required configuration, key material for a new flow or a dynamic
grant must fail closed. Do not use the missing-session grace period in `check_oauth2_account_uuid_valid` as proof of a
dynamic binding. A lagging replica can still have an apparently valid old view. Remove isolated replicas from service
for emergency revocation, verify convergence before returning them and measure the normal delay. The
[node-local restore serving hold](oauth2_dynamic_availability.md#local-restore-serving-hold) now vetoes dynamic serving
after full content replacement, including a fresh full-refresh join. The
[offline recovery interface](#local-restore-recovery) records operator attestations but cannot certify reconciliation.
Keep restored copies isolated until revocations are reconciled; an intact physical copy can roll back the hold itself.
Roll back to older binaries only after disabling DCR and checking schema compatibility.

**Ordering evidence.** In `grant_inventory_converges_after_exchange`, both replicas saw a pending approval created on A.
The test submitted the code concurrently to A and B. Only A issued tokens. B kept its pending record until replication
and then saw the active grant. A later submission on B left the active grant unchanged. In `grants_work_across_replicas`
the roles reversed. B approved the grant and alone issued a refresh when both peers received the request. These checks
use distinct server identities.

**Earlier routing rehearsal.** In `dynamic/tests/routing.rs`, the receiving server validates the request and derives the
grant writer from stored state. A test harness delivers the original request once. The owner revalidates it in a fresh
transaction. Only the owner checks refresh scope after checking for reuse. A superseded refresh token with excessive
scope must produce the same revocation as direct submission. Missing, ambiguous or unavailable owners prevent issuance.

**Three-writer rehearsal.** The test declares the three writers independently of the connections it can open. It
excludes competing writes in one process, compares the domain, upper replication bounds and stored grant on all three,
then commits only on the owner. A revocation on C after B prepares a request for A prevents issuance even when A and B
still see an active grant. An unrelated outstanding write also blocks this conservative check until replication. These
local test transactions must never span network calls. Matching ranges do not prove complete membership, identical
directory contents or the absence of restored copies.

**Remaining gap.** In the direct server path B could still refresh after A recorded a revocation that had yet to reach
B. Once synchronised, both servers rejected further refresh and reported the token inactive. Measure this propagation
delay and test that no terminal decision is undone at convergence. The current token reuse rule also lacks a stored
successor for the [mail profile's lost-response retry](#mail-profile-compatibility).

### Local restore recovery

Logical restore and full content replacement, including first join, atomically hold DCR. Held and Invalid are local
serving vetoes; neither ordinary startup nor a replication RUV proves freshness. Offline recovery uses
`kanidmd database dcr-recovery status`, `mark-copy --attest-isolated`, and exact-UUID `release` with explicit isolation
and recovery-complete attestations, a nonsecret evidence reference, and resolution `reconciled` or `invalidated`. Follow
the [operator recovery procedure](../../backup_and_restore.md#dcr-recovery-after-restore-or-a-physical-copy).

The existing database owner must externally isolate every restored installation and physical copy before any service
starts. Copies of Held databases also require a new UUID before boot. Marking neither resets server identity/keys nor
certifies them; never replicate a copied identity beside its original. Controlled recovery replication requires unique
identities and continued isolation; stop again before offline release. Release records the operator's assertion that
surviving evidence and revocations were reconciled or every uncertain grant/generation invalidated. It cannot perform or
certify those external operations and removes only the local veto. SCIM, profile recovery, normal authorisation,
containment and production activation remain separate.

Inspection reads recovery metadata only. All modes hold the persistent exclusive daemon lock and require an existing
regular database owned by the effective user; they start no actors, listeners, TLS or telemetry exporters. A bounded
Released receipt occupies the existing local singleton, with process UID attribution and an informational backend
timestamp. It is neither a person identity nor a global freshness or audit-history claim. Lost stdout or a nonzero exit
can follow a committed mutation: inspect first and match the released UUID/current hold; never automatically retry.

Version-1 holds are read-only compatibility. Every valid write emits v2 and updates marker/record atomically. After any
older write-capable binary opens the database, require isolation and v2 marking before v2 service: old replacement may
preserve a receipt or stale hold UUID. Invalid metadata is preserved, never overridden or deleted. Preserve the isolated
original and rebuild a fresh isolated database from a trustworthy compatible logical backup; restoring over Invalid
intentionally retains it. Physical rollback also rolls back receipts, so external isolation remains necessary.

### Multi-master release requirements

**Decision.** Support replicated deployments from the first DCR release. Registration and inventory can run on different
replicas. The issuer stays stable when a client reaches another replica. A standalone demonstration does not satisfy
this requirement. The 1.14 target for outbound provisioning and private profile storage does not activate DCR.

**Availability requirement.** An established grant replicated to a ready server must survive the loss of its approving
replica. Routine refresh must not require agreement from every directory writer. Continue to accept authorised local
revocations and distinguish local enforcement from propagation. Preserve manual clients.

**Implemented experimental boundary.** Unbound dynamic grants still bind code exchange and refresh to the approving
replica. The dormant key-bound path restricts that owner dependency to the pending code, including its approving process
lifetime. Once the active bound session arrives, another replica without a restore serving hold can refresh with the
same client key without rotating the refresh token or extending its approval-time deadline. A replica created by full
refresh starts held. Fixtures use a synthetic reset; operator recovery uses the separately attested
[offline procedure](#local-restore-recovery). A missing or retired writer leaves grants available for review and
revocation. Neither a restored copy, a new server UUID nor a SCIM writer designation authorises consumption of an
outstanding code.

The [HTTP and pinned relay checkpoint](oauth2_dynamic_availability.md#dormant-http-and-pinned-relay-checkpoint) now
exercises code delivery to its owner and refresh delivery to the authenticated nonce issuer. It includes three-node
refresh with the approving node configured but unreachable, duplicate signed proofs on separate HTTP ingresses,
preflight denials without dispatch, and lost-response handling without ambiguous fallback. The explicit
`oauth2_relay.peers` directory is independent of entry replication and profile coordination; omission or an empty list
disables relay with no fallback to replication roles. TLS trust, relay requests and entry reads retain separate exact
leaf checks. Use sparse or one-way directed entry propagation with independent direct reachability from an ingress to
each possible approval or nonce owner, with reciprocal relay permission. The relay does not forward and its candidates
are not a quorum or complete writer roster. Final startup validation captures the peer snapshot; SIGHUP reuses it, so
peer and remote pin changes require restart. Follow the
[deployment guide](../../repl/deployment.md#explicit-public-oauth-relay-peers-downstream-development).

**Remaining release work.** Keep activation closed. Review and rehearse the implemented offline restore recovery
procedure with external isolation and reconciliation, and resolve mixed-version storage and client interoperability,
including clients requiring rotating bearer refresh tokens. No Apple Mail, Outlook or physical-client test establishes
uninterrupted background access. The [availability comparison and manual-client control](oauth2_dynamic_availability.md)
distinguishes the earlier all-writer and fixed-owner rehearsals from the implemented dormant bound path.

## Grant inventory

**Decision.** Users can review their own connections. Authorised operators can see which registrations have grants, who
approved them and what resources they cover. Build the inventory from replicated OAuth2 sessions. An unused registration
has no owner or grant to list. A registration UUID identifies a registration, not a verified device, software publisher
or human.

This example illustrates the later single-issuer experiment with two grants under one registration. The same application
name never joins registrations across issuers.

| Registration | Unverified app label | Person | Resource server | Assignment | Effective scopes | State  |
| ------------ | -------------------- | ------ | --------------- | ---------- | ---------------- | ------ |
| A            | Mail app             | Sam    | Stalwart        | Staff      | Mail             | Active |
| A            | Mail app             | Sam    | Stalwart        | Consulting | Mail             | Active |
| B            | Mail app             | Sam    | Stalwart        | Staff      | Mail             | Active |

The example abbreviates UUIDs and scopes. Group by resource server UUID and registration UUID. Show distinct user and
grant counts, with a drill-down to the individual grants. Support lookup by person, registration, resource server,
assignment and status. Keep manual sessions distinct. Resolve the current account and assignment labels under the
caller's permissions. Preserve stable identifiers across renames.

### Proposed implementation

- Extend `GET /v1/person/{id}/_oauth2_sessions` through `handle_user_oauth2_session_retrieval` and
  `account_list_user_oauth2_sessions`. Preserve the current response for manual sessions. Add a paginated
  resource-server view using the existing OAuth2 session equality index to locate candidate accounts. Filter individual
  grants by parent and registration UUID before grouping, counting or paging.
- Store the original authorisation time, effective scopes and optional bounded, unverified app label with the binding.
  Carry any label from the signed registration. Preserve the original time on refresh. Kanidm rewrites `issued_at` when
  refreshing a session. Display latest token issuance, expiry and revocation separately. Token issuance says nothing
  about the last time someone read mail.
- Show active grants by default. Include expired, revoked and policy-invalidated grants while retained. Report the
  reading replica and observation time. Keep an audit history of grant creation, scope changes and revocation keyed by
  grant, registration, parent, subject and assignment UUIDs. Session trimming removes old records, so historical
  investigations depend on audit retention. Exclude raw client IDs, tokens and callback URLs.
- Expose the same server operations to the CLI and the [browser client](web_client_api.md) in `server/ui` through the
  HTTP API. Authorise listing and revocation separately. Apply target, scope and attribute checks before exposing rows,
  counts or audit details. Grant visibility does not imply permission to revoke. Never infer that an empty delegated
  view means no grants exist globally.

## Revocation

| Action                                     | Effect                                                                                                                    |
| ------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------- |
| User disconnects one grant                 | Revoke that OAuth2 session. Other grants for the registration survive.                                                    |
| Administrator revokes associated grants    | Revoke the reviewed open grants, including blocked grants. The registration remains eligible for fresh authorisation.      |
| Operator revokes a compromised signing key | Reject registrations and grants tied to that key. Other DCR keys remain usable.                                           |
| Administrator disables DCR                 | Retire all dynamic access under that parent. Keep manual clients and other parents working.                               |

### Bulk revocation by registration UUID

1. Preview the affected people, assignments and active grants for the selected resource server and registration UUID. In
   the example, revoking A covers both Staff and Consulting. B remains active. Require explicit authority over the
   requested scope. A delegated operator must never receive a server-wide success result for a partial view.
2. In the write actor, authenticate the caller again and check current elevation, delegation and target permissions.
   Resolve the full matching set on the server independently of UI pagination. If the set differs from the preview,
   request a fresh review. Reject an unauthorised operation without changes.
3. Revoke the matched session UUIDs in one write transaction. Use the existing `RevokedAt` transition in
   `ValueSetOauth2Session`. Never remove by resource server UUID, which would also revoke unrelated grants. Fail without
   changes if the complete transaction exceeds a limit. A retry against already revoked sessions must not broaden the
   selection.
4. Return the committed count, observation time and operation ID. Audit the actor and individual grant outcomes.
   Re-query after replication converges and highlight any remaining or newer matches for review.

This operation does not prevent future consent. A grant created on another replica or through an in-flight authorisation
can appear after the snapshot. Do not claim immediate disconnection or automatically revoke a new grant on retry. For
continuing containment, remove the affected user's eligibility or disable DCR on the parent. Check revocation during
refresh and online validation, including introspection and UserInfo. Allow cleanup after access ends.

### Policy revision

The policy status has a `revision`. It is an opaque UUID that differs if the generation, profiles, scopes or eligibility
differ. `set_scopes` and `update_eligible` accept it, and the write transaction compares it after the caller's access
and the generation. A difference returns HTTP 409 and changes nothing.

- The server derives it from the current content and stores nothing. It is not the last change of the entry: when
  replicas merge two concurrent changes, the entry keeps the later change, which one replica already had with other
  content.
- It covers only what the caller can see, and whether there is more. A caller could otherwise find out who else is
  eligible by trying. A change among those that the caller can't see therefore doesn't show.
- Replicas with the same content agree on it. One that hasn't received the reviewed change refuses it. It can't detect a
  change that another replica hasn't sent yet, so concurrent changes still merge as before.
- It is optional. Without it, only the generation is compared, as for earlier clients. An earlier server rejects a
  command that has one.
- `enable` doesn't need it, because it fails if there is a policy. `disable` names only the generation, so that other
  changes can't delay turning off access.

### CLI administration

Use `kanidm system oauth2 dcr status "$resource_server"` to inspect the policy, its generation and the eligibility
visible to your session. Use `enable` with an explicit `--profile` (`interactive` or `background_dpop`) and `--scope`
for each permitted scope. Repeat `--eligible` for each eligible person or group UUID. With no eligible UUIDs, nobody can
authorise. `set-scopes`, `update-eligible` and `disable` require the generation returned by `status`. Pass its
`revision` to `set-scopes` and `update-eligible` as well, and the server refuses the change if the
[policy changed since](#policy-revision). A stock 1.13 server returns HTTP 404 for these operations because the
experimental schema requires a synthetic fixture. Writes use the normal CLI reauthentication flow.

If a write's result is unconfirmed, check the current policy with `status` or review the grant inventory with `grants`
before submitting another change.

List grants with `kanidm system oauth2 dcr grants "$resource_server"`. Use `--registration` or `--person` to filter by
UUID and `--include-inactive` to include retained blocked, expired and revoked grants. Each page shows the answering
replica, observation time, whether the result may omit other grants and counts across the visible matching records. Use
the printed `--after` cursor and the same filters for subsequent calls. The view reflects retained session records. Use
server audit logs for events beyond that retention window. For scripts, pass `--output json`.

To revoke a registration's current grants, list every page with `--registration "$registration" --include-inactive` and
omit `--person`. Review on one replica, checking the replica and visibility reported on each page. Pass every pending,
active and blocked grant UUID from that review as a separate `--reviewed-grant` argument.

```bash
kanidm system oauth2 dcr revoke-registration "$resource_server" \
  --registration "$registration" --reviewed-grant "$first_grant" --reviewed-grant "$second_grant"
```

The server checks the caller's authority and the reviewed set before changing any grant. If the server reports a
conflict, review the inventory afresh. The command submits the specified set once and reports the committed count,
observation time and operation ID. A zero count means no open grants remained in that server's transaction. The
registration can receive new consent. Check the inventory again after replication converges.

## First release policy

### Administrator control

Start disabled on every existing and new resource server. Enabling DCR requires an authorised administrator and an
explicit set of permitted scopes and resources. Preserve the existing controls for manually configured clients. Resolve
the parent from the registration endpoint and server configuration. Reject registration for a disabled parent even if
the caller already knows the URL.

The existing `oauth2_public_post` in `server/core/src/https/v1_oauth2.rs` creates a resource server and account through
the administrative entry API. Keep that API privileged. Registration issues only a self-contained client ID. The caller
cannot configure groups, keys, issuer, audience, trust, consent policy or scope maps. Keep the existing issuer stable
across registrations and use distinct server-issued client IDs that cannot collide with administrative clients. Verify
that the resource server recognises those IDs as ordinary public clients. In particular, Stalwart gives special
treatment to its installed WebUI client. [Stalwart access rules](https://stalw.art/docs/auth/directories/oidc/)

### Explicit eligibility

Enabling DCR opens registration. It makes nobody eligible by default. At authorisation, the authenticated person must
either be listed directly or belong to at least one listed group on that resource server. An empty list, including after
the last entry is removed, denies everyone. A lookup failure must never broaden access.

| Directly listed | Matches a listed group | Eligible when DCR is enabled |
| --------------- | ---------------------- | ---------------------------- |
| No              | No                     | No                           |
| Yes             | No                     | Yes                          |
| No              | Yes                    | Yes                          |
| Yes             | Yes                    | Yes, through both paths      |

Eligibility is an additional check. It grants no scopes, resource assignments or consent. A person eligible for Stalwart
still needs the requested OAuth2 scopes and an active assignment for the chosen mailbox. Eligibility for one resource
server has no effect on another or on manually configured clients.

**Proposed implementation.** Store references to person accounts and groups by UUID on the resource server. Validate
target classes and the administrator's authority to change the list. Audit additions and removals. Renaming a target
preserves eligibility. Reusing the name of a deleted target does not restore it.

**Decision.** Evaluate listed groups using Kanidm's effective membership, including direct, nested and dynamic
membership. Reuse `Identity::is_memberof` as `process_requested_scopes_for_identity` does in
`server/lib/src/idm/oauth2.rs`. Listing a group accepts current and future effective membership under existing
delegation. Warn the administrator that a manager nesting Contractors or changing a dynamic filter can change
eligibility without another DCR approval. Show operators only the qualifying paths they are authorised to see.
Outbound SCIM (separate mail/provisioning program) uses the same membership semantics. Listing a group for
either feature leaves the other feature's configuration unchanged.

Recheck current eligibility at authorisation, consent approval, code exchange, refresh and online validation. Removing
one path leaves grants intact while another qualifies. On confirmed loss of the last path, revoke that person's dynamic
grants for this resource server. Restoring eligibility requires fresh consent. On a lookup error, deny the operation
without permanently revoking grants. Preserve mailbox assignments and manual sessions.

Before the first DCR release, prove the loss record survives concurrent changes, replication merges and re-addition.
Test removal of a direct path on A and the last group path on B. The first complete loss may be visible only after
merge. Apply the implementation gates (separate mail/provisioning program) before
claiming cross-replica revocation.

### Open registration for native clients

[RFC 7591](https://www.rfc-editor.org/rfc/rfc7591.html#section-3) allows registration protected by an initial access
token. The
[open public client draft, version 06](https://www.ietf.org/archive/id/draft-ietf-mailmaint-oauth-public-06.html)
requires the mail client to be able to register without one. Restrict this first profile to native public clients. Keep
ordinary web and confidential clients on the existing administrative path.

- Return HTTP 201 with the effective registration metadata and issued `client_id`. Never issue a client secret. Echoing
  validated metadata in the response does not require storing a registration.
- Accept only the profile's native callback forms, literal loopback IPs and reverse-domain private schemes. Apply its
  URI validation rules at registration. At authorisation require the registered URI exactly, except for the permitted
  loopback port. At code exchange require the actual URI used for that authorisation. The current general loopback
  permission in `check_oauth2_authorisation` is too broad for this profile.
- Require authorisation code with PKCE S256. Permit refresh only under an approved
  [client profile](oauth2_dynamic_availability.md#client-compatibility-decision) selected before consent. Exclude client
  credentials, service-account exchange and other grants. Bind each code to the specific registered client, redirect,
  issuer, resource and approved grant. Enforce single use.
  [OAuth security best practice](https://www.rfc-editor.org/rfc/rfc9700.html#section-2)
- Treat all supplied names and software IDs as unverified. Ignore remote branding and links. Neither server nor browser
  should load registration-supplied content. Render bounded text safely. Never grant trust by matching a supplied name.
  [Native app client impersonation](https://www.rfc-editor.org/rfc/rfc8252.html#section-8.6)
- Limit request sizes, redirect counts, registration rates and signing work. Bound audit volume and test legitimate
  clients behind shared networks. Verify that unused registrations cause no replicated directory growth.

### Mail profile compatibility

**Pilot criteria.** Pin the tested
[open public client draft](https://www.ietf.org/archive/id/draft-ietf-mailmaint-oauth-public-06.html) and Stalwart
version. Passing discovery alone cannot establish protocol compatibility. Keep changes to this profile isolated from
manual integrations.

- **Code exchange.** Manual codes have a 60-second lifetime. The DCR experiment uses ten minutes capped at one second
  less than the configured refresh lifetime. Reject incompatible profile settings before advertising the
  [draft's ten-minute minimum](https://www.ietf.org/archive/id/draft-ietf-mailmaint-oauth-public-06.html#section-3.4).
  Prove one successful exchange across replicas, including concurrent submissions of the same code.
- **Refresh.** A sender-constrained refresh token can remain unchanged. For rotation, the
  [draft's refresh rules](https://www.ietf.org/archive/id/draft-ietf-mailmaint-oauth-public-06.html#section-3.10)
  require a lost-response retry to return the same successor refresh token until the server observes use of that
  successor or its associated access token. Verify that retries on different replicas cannot issue two successors,
  reopen a revoked grant or bypass reuse detection after that window. Keep the existing manual-client tests passing.
- **Revocation.** Verify closure of established connections with Stalwart against the
  [draft's session requirements](https://www.ietf.org/archive/id/draft-ietf-mailmaint-oauth-public-06.html#section-3.11).
  An inactive introspection response can deny the next check without disconnecting an existing IMAP session. Record any
  gap and require a separate decision before reducing pilot scope. Never claim conformance while a requirement is unmet.

### Consent and permissions

**Decision.** Require visible consent for every new authorisation by a dynamically registered client. Normal background
refresh does not prompt again. An existing browser session can authenticate the user but cannot supply consent. A silent
request needing consent must return an interaction error.

In `server/lib/src/idm/oauth2.rs`, `check_oauth2_authorisation` looks up consent by resource server UUID and compares
scopes. `check_oauth2_authorise_permit` writes the same map. Dynamic grants must neither consult nor overwrite that
shared approval. A manual mailbox client must also distinguish assignments when evaluating prior consent. Carry the
client and selected resource through the existing session-bound consent flow, code exchange, refresh, introspection and
revocation.

Show the administrator-configured service, the unverified application label if available, the selected account, what the
app can do and whether access continues in the background. For Stalwart, describe reading and sending mail explicitly.
Its [mail scope](https://stalw.art/docs/auth/oauth/scopes/) covers several protocols including SMTP submission. Never
offer full account administration to a self-registered mail client.

Reject a request outside the intersection of registration policy, resource server policy and current user entitlements.
Require explicit approval for the effective grant. `process_requested_scopes_for_identity` can add supplemental scopes.
Check the final set and released claims, including custom claims, before issuance. Never inherit privileged extras from
the parent.

For Stalwart, follow mailbox selection (separate mail/provisioning program). Bind each grant to the selected assignment
UUID from consent through code exchange, refresh and introspection. This
assignment UUID (separate mail/provisioning program) is stable across writer handover. Keep grant and
registration UUIDs independent. Reconstructing a link or regaining eligibility never revives a revoked grant. Only the
activated writer (separate mail/provisioning program) changes Stalwart through SCIM. Eligible introspection replicas
still check the grant, eligibility and freshness independently. First test a separate issuer and registration per
domain. Only the single-issuer alternative needs to offer several assignments under one registration. Revoking either
grant must leave the other intact. For an active Stalwart grant,
token introspection (separate mail/provisioning program) returns the selected mailbox's confirmed primary address in
`username`. This mapping leaves other resource servers unchanged.

#### Browser transaction compatibility

In the [browser authorisation flow](web_client_api.md#slice-3-oauth2-sign-in-and-consent), a generic dynamic client uses
the existing transaction cookie and endpoints. Login, verification and denial show the administrator's service name.
When consent is required, `POST /v1/authorise/{tx}/_next` returns a distinct step. A client that does not understand
this step must stop.

```json
{
  "step": "dynamic_consent",
  "service_name": "Example service",
  "unverified_label": "Example app",
  "registration": "0193be71-3088-4285-9381-bfc74236517a",
  "account": { "uuid": "b4166c9d-b080-4bf1-9c27-9f14ac05c1cb", "spn": "sam@example.com" },
  "scopes": ["email", "openid", "read"],
  "pii_scopes": ["email", "email_verified"],
  "background_access": true,
  "consent_token": "..."
}
```

Use the same account object and UUID check as manual consent. If the signed-in account changes or a switch is
interrupted, discard the previous decision and resume the transaction for the confirmed account.

Display the application label as unverified text. It may be null. The registration UUID identifies this installation's
registration and conveys no trust. Derive background access from the selected profile and explain it before approval.
Keep the consent token in memory and send only `{"consent_token":"..."}` to `_permit` or `_reject`. A token belongs to
exactly one transaction, registration, person and login session. The bearer API and the old web views cannot decide a
browser transaction. Starting a new authorisation after a lost response requires explicit consent again.

The signed transaction creation time determines whether the registration could start that authorisation. The existing
15-minute transaction, five-minute consent and 4096-byte cookie limits still apply. Recheck the registration and policy
on resume, and current eligibility and effective scopes on approval. This compatibility work does not install the draft
schema or change discovery addresses.

### Disposable browser rehearsal

In `server/ui`, run `DCR_REHEARSAL=1 pnpm test:kanidmd dynamic-consent --trace=off`. The development launcher starts
the core's isolated test process with the validated draft schema in memory. The test process serves the normal HTTPS
API, and the built React client uses the same HTTPS proxy and origin as the ordinary development server. The 1.13
release builds leave the draft schema uninstalled.

Before this launcher existed, `server/ui/e2e/kanidmd/dynamic-consent.spec.ts` ran twice in Chromium on 26 December 2026.
Those runs used a temporary debug build that loaded the validated draft schema in memory, as in the `dynamic/tests.rs`
setup. The administrator created a public application, scope group and eligible person through HTTP. The daemon generated the
registration keys. The browser approved one installation, denied a second with the same label, then approved the second.
The two registration IDs differed. Remembered manual consent survived the denial. After code exchanges with PKCE, the
administrator revoked one grant. The inventory showed one revoked and one active dynamic grant. Both the remaining
dynamic client and the manual client refreshed successfully.

This exercise used loopback callbacks and no SCIM destination. It does not establish native mail discovery, replication
ordering or recovery from lost responses.

### Authenticated introspection

**Decision.** Give each OAuth2 resource server its own dedicated introspection credential. Require authenticated
introspection for every mailbox-bound grant, including grants to manually configured clients. Administrators can require
it for other grants per resource server, independently of DCR. Preserve existing behaviour for other integrations unless
enabled. Removing the credential must never disable the requirement.

For mailbox grants, apply the replication freshness checks (separate mail/provisioning program) on
every replica that serves introspection. A replica with stale or unknown state must withhold active results and claims.
Local uncertainty does not revoke a grant or transfer provisioning authority. The
pilot reserves login addresses (separate mail/provisioning program) against reassignment.

Only the resource server receives the credential. It permits introspection of access tokens issued for that resource
server alone. It confers no rights to obtain tokens, register clients or provision accounts. Rotate or revoke it
independently of the parent's OAuth2 client secret, registration keys, user grants and outbound SCIM credential.

**Proposed implementation.** Start with `client_secret_basic` over HTTPS. Advertise the supported authentication method
in both discovery documents. Pass caller credentials from `oauth2_token_introspect_post` through the read actor to
`check_oauth2_token_introspect`. Check the caller against the validated token's resource server for both signed and
encrypted tokens. Keep the calling service's identity separate from the mail application's `client_id`. Never log
request bodies, credentials or tokens.

- Reject missing or invalid credentials with HTTP 401 when authentication is required. Never retry anonymously.
- For an authenticated caller presenting another resource server's token, return only `{"active":false}`, as for an
  inactive token. Omit even the session identifier that `AccessTokenIntrospectResponse::inactive` currently includes.
  [RFC 7662 §§2.2–2.3](https://www.rfc-editor.org/rfc/rfc7662.html#section-2.2)

### Revocation and operations

- Disabling DCR stops new registrations, authorisations, code exchanges and refreshes for dynamic clients under that
  parent. Preserve manual clients. Re-enabling must not resurrect revoked grants.
- Recheck generation, signing key revocation, parent policy and any selected assignment on approval, exchange, refresh
  and online validation. Never switch mailboxes during refresh. Use the
  [mail profile tests](#mail-profile-compatibility) to distinguish lost responses from reuse.
- Measure the time until revocation takes effect, including replica lag, cached introspection and established mail
  sessions. Measure offline validation separately for other integrations that allow it. Document how an operator
  terminates remaining sessions. Registration controls alone cannot guarantee immediate disconnection.
- Audit policy changes, consent, grant changes and revocation using internal IDs and outcomes. Record anonymous
  registration activity through bounded operational events and counters without creating a replicated client record.
  Exclude credentials, codes, tokens and raw registration bodies. Record rate-limit metrics without unbounded labels.

## Pilot acceptance tests

Run generic registration, inventory and revocation tests independently of SCIM. Use ordinary applications for generic
assertions, including the same-label test. Stage mailbox-specific cases according to the
deployment plan (separate mail/provisioning program). Cases involving Consulting or a
second independent grant apply only to the follow-up. Multiple resource servers remain a generic isolation test.

1. Register two clients with identical display names. Approve Staff for one. Verify the other cannot reuse the approval,
   and a denied request leaves the first grant and the manual client's consent unchanged.
2. Reject a changed callback, missing PKCE, wrong client, wrong audience and any disallowed effective scope. Verify the
   service grants only the expected permissions and receives no unrelated claims.
3. Remove Consulting between consent and exchange, then repeat during refresh. Verify Staff remains usable.
4. Disable DCR on one resource server with an in-flight request. Verify denial across replicas, unchanged manual
   integrations, no effect on other resource servers, audit attribution and recovery after re-enabling.
5. Exercise registration limits and session cleanup with synthetic clients. Verify normal sign-in and refresh remain
   usable.
6. Register on replica A, authorise on B and submit refresh through A after rotation and expiry of the registration
   window. Once A has the active session, stop B and verify another refresh on A. Reject a modified ID and prevent a
   retired ID from starting a new grant.
7. Confirm the same person and registration appear in both inventory views. Verify filters, counts, retained history,
   renamed assignments, refresh timestamps and redaction for a delegated viewer. Unused IDs produce no rows.
8. Revoke A across multiple people and pages. Verify B and manual sessions survive. Test denied and stale requests, a
   changed preview, rollback on failure, repeat submission and audit attribution.
9. Race revocation against a refresh of an existing grant and a new authorisation on another replica. The existing grant
   stays revoked after convergence. A new grant remains visible and requires a separate decision. Measure denial time
   and repeat recovery checks after a partition, compromised key and backup restore.
10. Test all four eligibility combinations, an empty list and a disabled parent. Verify that direct eligibility cannot
    bypass missing scopes or mailbox assignment. Deny unauthorised list changes without modifying state.
11. Verify that nested and dynamic membership each confer eligibility on their own. Remove direct and group eligibility
    in both orders, including nested and dynamic membership changes. Verify the last removal invalidates pending
    approvals and existing dynamic grants only for that person and parent. Test re-addition, lookup failure, deletion
    and recreation under the same name, and replica convergence.
12. Test authenticated introspection with two resource servers. Check missing, invalid, revoked and wrong-server
    credentials, including a request through the existing shared endpoint. Verify that rotation works across replicas
    after convergence, measure the propagation delay and check that unrelated integrations retain their behaviour.
13. Introspect the same mailbox grant on two replicas. Test idle replication, a supplier refusal, a partition and a
    restart. Verify stale replicas withhold access and recovered replicas honour revocations before serving again.
14. Compare ID token, access token and introspection audiences for two installations of the same application. Verify the
    exact client ID survives introspection and the service credential never appears as the issuing client. Check manual
    mailbox grants, ordinary manual clients and a dynamic client without a mailbox.
15. Run the [mail profile compatibility checks](#mail-profile-compatibility) before claiming interoperability.
