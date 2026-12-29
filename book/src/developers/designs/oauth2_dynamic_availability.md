# Availability of dynamically registered clients

**Component boundary.** The downstream 1.14 pilot loads the compiled DCR and authenticated introspection schema at
domain functional level 18, including development builds that target that level. DCR remains off for each resource
server until an authorised administrator enables a policy. The
[deployment procedure](oauth2_dynamic_registration.md#deployment-and-opt-in) requires a homogeneous fleet, including for
upgrades from pre-activation builds that already report level 18. The typed HTTP API supports policy administration and
grant review. UI-enabled roles serve the browser authorisation pages with the rest of the web client. Independent-host,
load-balancer, process and restore rehearsals, native client interoperability, and maximum-observed last-use telemetry
remain open.

**Requirement.** Keep Kanidm multi-master. Taking a replica out for maintenance must leave other replicas able to
register clients, start new authorisations and serve established grants for which they have the required state. Keep the
public issuer stable. Existing manual clients, ordinary directory writes and outbound SCIM must remain independent of
DCR. A ready replica with the settled key-bound grant can refresh it after the approving replica goes away. Losing
the process that owns a pending approval requires a fresh authorisation if the code has yet to be used. A lagging
replica may retain a stale view of policy or revocations.
[Replication boundaries](oauth2_dynamic_registration.md#rotation-and-replication).

**Design decision.** Keep the existing directory replication model. Limit the approving process's role in the current
profiles to the short-lived approval and code exchange. A settled background grant can refresh on a ready peer using
the same client-held key. This needs no permanent grant owner, additional service or confirmation from every directory
writer. Long-lived access for clients that cannot use a key needs a separate decision.

## What the control test established

At integration commit `090255a2`, `manual_client_changes_replicas` uses the manual client on the same resource server as
the experimental dynamic clients. The two query servers share an issuer, initial account, policy and keys. The test
controls replication explicitly.

| Step                                                    | Observed result for the manual client                                                                        |
| ------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------ |
| A approves, B receives the code before another sync     | B exchanges it.                                                                                              |
| A receives the access token before it sees B's session  | Introspection succeeds during grace. Refresh returns `invalid_grant`.                                        |
| B replicates the session to A                           | A refreshes it.                                                                                              |
| B receives A's newer refresh token before the next sync | B refreshes against its older session. After B replicates, both hold the same session and latest issue time. |

This is a transaction test. It does not exercise a load balancer, client retry policy or browser cookies. The current
five-minute grace for some missing records in `idm/server.rs` does not make a missing OAuth session refreshable. The
manual exchange creates a new session ID. Its success on B does not establish globally single-use codes. A refresh with
a newer issue time can succeed on a lagging peer, but whole seconds cannot distinguish concurrent uses.

## What the independent reviews change

Claude Opus 5.6 and a fresh Astra reviewer considered the implementation at `c60f149d`, before the grant-owner
experiment. Neither received the proposed architectures. Their recommendations optimise for different failure cases.

| Approach                                                       | What survives a failure                                                                       | Cost and conclusion                                                                                                                                                                                                           |
| -------------------------------------------------------------- | --------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Claude's preferred portable grant evidence and logical counter | An immediate switch, even before a session arrives                                            | Two replicas can issue different successors with the same count. A missing record may reflect lost revocation evidence. Keep stable IDs and logical ordering. Do not reconstruct an active grant from a presented token.      |
| Astra's preferred conditional grant store with majority commit | One failed voter out of three, if the remaining two communicate                               | Can order consumption. Adds a voting system and stops the minority. A majority cannot observe an isolated directory edit. Reserve for a separate decision if strict bearer rotation and seamless failover are both essential. |
| Independent consumption with replicated conflict records       | Local operations on both sides of a partition                                                 | Can detect competing successors later. Cannot undo two successful responses. Use conflict evidence for containment only.                                                                                                      |
| A fixed owner per grant                                        | Other owners' grants continue                                                                 | Losing one host strands all its grants. Restrict the dependency to one unfinished login.                                                                                                                                      |
| Claude's client-key alternative                                | A replicated grant can refresh on either ready server without rotating a shared bearer secret | Client support, proof handling and resource compatibility must be demonstrated. This is the preferred experiment.                                                                                                             |

Two disconnected replicas that both hold the same pending code cannot tell which one has already redeemed it.
[OAuth 2.0 requires the server to deny a second redemption](https://www.rfc-editor.org/rfc/rfc6749.html#section-4.1.2).
Choosing one record when the servers reconnect cannot satisfy that requirement retroactively.

## Proposed behaviour

These are the availability design requirements. The implementation checkpoints below record what was exercised. Bounded
replication catch-up, client retry guidance for lag and maximum-observed last-use telemetry still need validation or
implementation.

1. **Registration and policy.** Keep stateless signed IDs, stable registration and grant UUIDs, exact client binding,
   explicit consent, current eligibility, effective scope checks and the existing reviewed-set revocation model.
   Continue to require local policy and trusted keys. Never create a registration-wide ban from a bulk grant revocation.
   Select the refresh policy before consent. For key-bound background access require PKCE S256 and a valid DPoP proof at
   code exchange. Accept the optional [authorisation key thumbprint](#binding-the-refresh-token) and enforce it whenever
   supplied. An explicitly interactive registration never gains refresh through a token request.
2. **One unfinished login.** Use the approving replica only for the short-lived decision and the single consumption of
   its code. Any endpoint may accept the request and deliver it once to that replica over an authenticated channel.
   Derive the destination from verified server evidence. Revalidate the request at the destination. Do not hold a
   database transaction while forwarding. A lost response or unavailable origin can require fresh authorisation on a
   surviving node. Never elect a replacement to spend an outstanding code. Drain pending flows before maintenance. Fence
   restored copies and invalidate their pre-restore pending codes before serving.
3. **Browser continuity.** Both the authorisation cookie signer (`server/core/src/https/mod.rs` and `views/cookies.rs`)
   and consent key (`server/lib/src/idm/oauth2.rs`) are process-local. Preserve affinity for the short interaction or
   restart it safely. The token endpoint is a separate client request and cannot rely on the browser's cookie. Do not
   change global cookie keys as a side effect of DCR. Ensure a repeated permit for the same transaction cannot create a
   second grant.
4. **Established sessions.** After exchange and replication, remove the approving-host check from the proposed key-bound
   refresh path only. Require an active matching grant, parent, account, service, policy, eligibility, key, original
   approval and valid proof for this request. Bind the client key at initial issuance. Enforce scope and audience on
   every use. Keep the refresh token stable. For this first experiment use a fixed absolute deadline decided at
   approval. Every replica checks the same deadline with a reviewed clock tolerance. Never extend it for merge priority.
   Track last use separately by maximum observed time. Do not permanently revoke a session because one replica lacks a
   newer last-use timestamp. Verify a lagging replica can refresh before the deadline and that neither peer extends it.
   Sliding expiry needs separate review.
5. **Lag and failure.** A replica missing the grant may attempt bounded catch-up outside the transaction, then recheck
   from a fresh snapshot. For confirmed transient failures, test a temporary HTTP error and retry guidance with real
   clients. Do not label every unknown grant temporary or use grace to override denial. With no surviving record of a
   new grant, restart authorisation. Never retry an ambiguous consuming POST automatically.
6. **Revocation.** Deny locally on observed logout, revocation, generation change, key withdrawal or loss of the last
   eligible path. Preserve a durable terminal record for a verified revocation even if the grant has yet to arrive.
   Record last-path losses independently of locally visible grants. Test loss followed by re-addition and loss visible
   only after merge. A missing policy alone proves neither permission nor permanent loss. Retain evidence through
   delayed delivery, trimming, full refresh and restoration. Keep restored or damaged replicas out of service until
   reconciled. If the surviving data for a grant is itself incomplete or corrupt, require fresh consent. Loss of another
   replica alone does not invalidate an intact local session. Show the local scope of inventory and revocation results.

A partition can delay a remote revocation indefinitely. Permanent loss of the only copy of a revocation can lose it
entirely. Report that exposure, reconcile operator records and allow targeted revocation. Do not reset all grants on an
ordinary host outage. A poll interval is no upper bound. Operators needing bounded revocation must withdraw stale
replicas or impose a freshness limit with an explicit availability cost. Online checks cannot recall accepted offline
tokens or close existing connections by themselves.

### Binding the refresh token

**Key-bound refresh profile for public clients.** The user approves background access to a service. The client proves
possession of its key at the token endpoint. Keep the proof requirement in the approved transaction and code even when
the client sends no key thumbprint up front.

- **With `dpop_jkt`.** Carry the validated thumbprint through consent and bind it to the code. Require the exchange
  proof to match. Reject malformed or conflicting input.
  [RFC 9449 section 10](https://www.rfc-editor.org/rfc/rfc9449.html#section-10)
- **Without `dpop_jkt`.** The code has no advance key binding. Require the same client, redirect URI, PKCE and approval
  checks. Only the first successful exchange selects the key. This trades the extra protection of binding the code to a
  particular key in advance for compatibility with clients that first present a key at exchange.
- **Both paths.** Verify the [complete proof](https://www.rfc-editor.org/rfc/rfc9449.html#section-4.3), including
  signature, required claims, public request URI, method, freshness and any required nonce. Commit code consumption and
  the verified public key thumbprint on the grant atomically. Every refresh requires a fresh proof from that same key.
  Never replace the key on refresh or silently issue an unbound refresh token. Key loss requires fresh consent.
  [RFC 9449 section 5](https://www.rfc-editor.org/rfc/rfc9449.html#section-5)

Replicate the binding with the grant. A replica missing it must not infer it from a refresh request. Apply the
[lag policy](#proposed-behaviour) to the binding as well. If catch-up fails during confirmed temporary lag, test HTTP
503 with retry guidance. Verify the same refresh token succeeds with a new proof after convergence. Keep normal denial
for invalid, expired or revoked grants. The proof identifies control of a key, which a cloud service may hold on the
user's behalf. It cannot attest the physical device or identify the application vendor.

### Proof replay across replicas

A stable refresh token avoids divergent successors. It does not guarantee single use of each proof. Follow
[RFC 9449 section 11.1](https://www.rfc-editor.org/rfc/rfc9449.html#section-11.1). In the experiment require short-lived
proofs and check method and public endpoint. Atomically reserve each proof identifier per key on the node deciding the
request for the entire acceptance window, including clock tolerance. A duplicate on that node must fail. A local cache
alone could accept the same proof once at each replica or after a restart. Test this residual risk explicitly before
release, especially where a proof can yield a bearer access token.

Evaluate fresh server nonces bound to the deciding replica and its current process lifetime. On a forwarded code
exchange only the approving replica issues and checks the nonce and records the proof ID. The receiving node relays the
[standard nonce challenge](https://www.rfc-editor.org/rfc/rfc9449.html#section-8) (`use_dpop_nonce` and an unpredictable
`DPoP-Nonce`). A challenge cannot spend the code. For refresh, test routing a nonce retry once to the replica that
issued the challenge. Authenticate the routing information before forwarding and use only configured peers. Never
forward around a local denial. The deciding replica validates the grant and proof itself. If the issuer is unavailable
before dispatch or its process has restarted, challenge locally for a new proof. Never resend after an ambiguous result.
Test alternating requests between healthy replicas behind a non-sticky load balancer, then stop the challenger between
requests. Verify bounded retries, no challenge loop and no recurring dependency on the original approving host. Do not
claim global replay exclusion or ship this path without a reviewed replay policy and interoperable failure handling.

### Isolated service transaction rehearsal

The two tests in `server/lib/src/idm/oauth2/dynamic/tests/bound.rs` select the proof requirement before consent. One
supplies a thumbprint and one defers the choice to exchange. Only the approving replica can consume the code. It stores
the verified key and approval-time deadline on the dynamic session in the same transaction. The ordinary bearer path
rejects these codes and refresh tokens. A peer with only the pending approval denies refresh. After incremental
replication the peer can issue a bearer access token with a fresh proof, leaving the refresh token, grant, issue time
and deadline unchanged. The access token cannot outlive that deadline.

These are internal tests with disposable replicas. The current service owns its nonce and replay reservations for one
`IdmServer` lifetime. A restart or a changed local server UUID replaces both. Reservations survive a directory rollback.
The cache permits at most 128 live reservations per key and 8,192 per process. It refuses additional proofs at capacity
and never evicts an unexpired reservation. This limits one key's use of the global allowance; it is not a general denial
of service guarantee.

### Pending approval lifetime checkpoint

The protected dynamic code now requires `approval_process`, generated once per `IdmServer` lifetime. The approving local
executor checks it with the stored grant's writer before consuming a pending code. Reconstructing the service over the
same database, writer UUID and resource-server keys abandons earlier pending bound and unbound codes. Missing, malformed
or wrong lifetime fields fail closed without spending the proof. A fresh approval uses the new lifetime. The local
executor repeats this check after authenticated delivery; it is independent of refresh nonce routing.

These service tests preserve settled bound refresh across an ordinary restart, settled unbound code-reuse revocation and
the manual-client code path. The field changes pending dynamic code contents, not settled token storage or manual code
formats. The separate [restore serving hold](#local-restore-serving-hold) now vetoes dynamic serving after full content
replacement. Neither mechanism detects a copied running process or makes a physical copy safe to serve.

### Dormant HTTP and pinned relay checkpoint

This section records the historical 1.13 fixture checkpoint. The public OAuth HTTP route and authenticated relay
described here carry forward into level 18, where dynamic traffic additionally requires an enabled resource-server
policy and a ready peer with the required local state.

The existing token route preserves every raw DPoP header through its actor to the owning validator. Manual clients and
unbound grants retain their prior extension handling. Bound grants require a valid proof; malformed, duplicate and
non-UTF-8 values cannot obtain a weaker token. A valid proof with a missing or stale nonce produces the standard
`use_dpop_nonce` response and `DPoP-Nonce` header without consuming the code. The existing OAuth router middleware owns
the cache policy. The actor samples validation time after acquiring its writer and uses that time for expiry checks and
issuance. The transaction's earlier CID allocation time is separate.

`dynamic::relay` supplies read-only preparation and a local-only receiver. Preparation checks the same client, grant,
policy, binding, proof signature, key, method, public endpoint, freshness and refresh scope as the execution path,
without reserving a proof or changing directory state. A local denial, unsupported request or unbound grant still enters
the ordinary writer, preserving invalid-grant and reuse accounting. The actor drops the read transaction before network
work. The receiver reconstructs a public request, checks its actual domain, server and approval-process identity inside
the writer, and runs the ordinary validator. It cannot forward again. No caller identity, client secret, authentication
header or prevalidated authorisation result crosses this boundary.

`server/core/src/repl/oauth_relay.rs` implements authenticated delivery using separate ALPN `kanidm-oauth-relay/2` and
wire version 2. Frames are bounded at 64 KiB before allocation and during encoding, independently of the replication
batch codec. Both ends require the configured exact leaf certificate and current in-memory configuration generation.
Metadata and the consuming request use the same pinned TLS connection. Metadata reports live domain, server,
approval-process and any existing nonce; reading it creates no nonce. Endpoints come only from configuration. Duplicate
responding server identities or nonces reject routing. This detects observed duplicates, not silent or offline copies.

Code routing matches the approving server and process. Refresh routing matches the proof's nonce to authenticated live
metadata, independently of profile coordination and the original approver. The explicit `oauth2_relay.peers` directory
supplies endpoint and exact public leaf pairs; each row permits narrow outbound delivery and inbound requests from that
leaf. Both endpoints need reciprocal permission. Omission or an empty peer list disables relay. There is no fallback to
`MutualPull`, `Pull` or `AllowPull`, and relay permission grants no entry reads, general writes or profile authority.
TLS trust alone grants neither relay nor entry replication permission; each operation checks its own exact leaf pins.
See the [deployment configuration](../../repl/deployment.md#explicit-public-oauth-relay-peers-downstream-development).

Relay uses the existing replication listener, origin and local certificate. Validation after final configuration merges
produces a bounded startup snapshot for both `configtest` and server startup. The supervisor publishes relay authority
only with a ready TLS acceptor and withdraws it during reload, shutdown or failed preparation. SIGHUP rebuilds from the
same validated snapshot; peer additions, removals and remote pin changes require process restart. Remove a leaf from
both permission sets where applicable and restart every receiver that trusted it to revoke both permissions. Withdrawal
blocks new dispatches but cannot retract an already authorised in-flight request.

Entry replication may remain sparse or one-way, provided every serving ingress has directed propagation paths from the
writers whose state it serves. Relay needs independent direct coverage from each ingress to every possible code or nonce
owner; it never forwards through an intermediate peer. A configured endpoint is a candidate destination, not a complete
writer roster or quorum member. Missing, unreachable or non-reciprocal owner routes remain unavailable. Unrelated
offline candidates do not require a majority, and profile coordination does not supply relay membership or authority.

The relay probes at most 32 peers, with eight concurrent probes and a one-second deadline per probe, inside a ten-second
operation deadline. Only one consuming frame is attempted. A proven pre-execution failure may return refresh to the
local validator for a fresh nonce challenge. A code cannot be consumed locally instead. Once a consuming write is
attempted, a lost response or timeout returns a server failure without retry, rerouting or local execution, even if the
receiver might not have executed. This preserves ambiguity rather than treating a transport failure as permission to
consume again.

Successful private token responses have a 32 KiB serialized JSON body limit. The receiver checks this before committing;
an oversized success returns HTTP 503, rolls back the pending-code and grant changes, and retains the spent
process-local proof reservation. The same proof then fails. A fresh proof can complete the still-pending code after
reducing the claim. The base64-encoded body fits the 64 KiB outer frame. Ordinary local HTTP responses retain their
existing uncapped mapper. The real HTTP test uses an actual OIDC `name` claim to establish both the rollback and the
uncapped local path.

The synthetic two- and three-node fixtures in `server/core/src/repl/oauth_relay_tests.rs` now exercise a positive bound
exchange through the HTTP router and real pinned TLS, nonce challenge and retry, established refresh with the approver
still configured but unreachable, and the same signed refresh arriving on two HTTP ingresses with one success. Wrong-key
and excessive-scope proofs carrying a foreign nonce cause no consuming dispatch. The fixtures also cover committed lost
responses, a postcommit response stall, response loss after a consuming write but before receiver execution, ten silent
metadata peers with a healthy code owner, changed service lifetime and server identity, wrong targets, unsupported wire
versions, absent relay ALPN, withdrawn generations, response limits and manual-client controls. Supervisor fixtures
exercise explicit relay over a one-way entry replication ring, disabled relay despite ordinary replication roles,
separate relay/data/dual-role leaf permissions, and SIGHUP retaining the file snapshot while restart applies removal.
These loopback fixtures reconstruct service objects. Operating-system restarts and physical-client behaviour still
require independent rehearsal.

At the 1.13 checkpoint, ordinary constructors left DCR unavailable. Synthetic fixtures explicitly opted in through an
immutable, nonpersistent constructor capability and used a test-only hold reset after import. Level 18 now loads the
compiled schema through ordinary server startup and reload. The [typed administration API](oauth2_dynamic_registration.md#administration-api)
allows an authorised administrator to enable a policy for one parent. The fixture hold reset remains separate from
operator recovery. The loopback results leave independent-host readiness and global replay exclusion unverified.

### Local restore serving hold

`server/lib/src/be/dcr_restore.rs` adds a node-local serving veto outside replication and logical backups. Every full
content replacement, including logical restore and a fresh full-refresh join, writes the hold atomically with the
replacement. Normal startup and restart do not create or clear it. A new replacement retains the previous hold ID;
malformed hold metadata remains invalid and is preserved while ordinary replacement can proceed. Absence of a hold is
not proof that a replica has current revocation evidence.

Held, invalid or unreadable status makes supported dynamic registration, authorisation, permit, token exchange, refresh,
introspection and UserInfo temporarily unavailable. HTTP error mappers return 503; unsupported registration retains its
404. Tests verify denial before pending-code consumption, unbound reuse revocation or bound-proof reservation. Local
containment, grant inventory and revocation, durable eligibility-loss observation, manual clients and stable issuer
discovery remain available. The serving veto is independent of level-18 schema support and replicated policy.

The [offline recovery procedure](oauth2_dynamic_registration.md#local-restore-recovery) provides status, copy marking
and exact-held-UUID release under the daemon lock. Release records operator attestations in a bounded local receipt; it
cannot certify remote reconciliation or invalidation. Invalid metadata has no inline override. Test-only reset helpers
remain separate from that authority. An intact VM or physical database rollback can also roll back the local metadata.
Keep copied or damaged replicas externally isolated until reconciliation. Local receipts establish the local operator
action only and cannot detect a physical copy or certify the state of a peer.

### Durable eligibility loss rehearsal

The compiled schema permits `oauth2_dcr_eligibility_state` directly on `Person`. Recording an observation never changes
the person's classes. Its dedicated valueset holds one observation per policy generation and replica: that replica's
latest effective eligibility, known terminal lifecycle status, observation CID and latest loss CID. Only the replica's
own committed eligible-to-ineligible transition records an ordinary last-path loss. A first incomplete eligibility view
establishes a baseline without inventing a loss. A confirmed recycled person or disabled policy is terminal evidence
even on a first view. Regaining eligibility never erases a recorded loss.

Replication takes the latest observation for each replica and independently retains its maximum loss CID. When an
incremental join changes local typed state, or a winning incoming revision omits preserved local components, commit
republishes the complete join with a local Lamport CID beyond the affected entry revisions and encoded evidence. This
allows an indirect peer to receive newly joined lower-CID components even if it already knows the previous outer
attribute CID. Identical-content resupply does not create a new publication; repeated replication must settle without
new loss components or perpetually changing state CIDs. A grant snapshots the loss vector at approval from the current
stored person. Every use requires matching complete policy state and the same vector. A newly observed component revokes
the old grant; an approval snapshot ahead of the local vector is denied without terminal revocation. A replica observing
a replicated loss may record its own conservative loss component. Consent obtained after local requalification but
before those components converge can therefore require further consent as additional replicas observe the loss. There is
no fixed lag bound or bound on the number of extra consents during convergence. The deterministic echo test covers this
boundary and successful independent consent after every replica fully converges; repeated replication of those earlier
losses cannot revoke that later grant. A third replica's delayed component can cause another revocation before that
convergence. Missing legacy grant snapshots are denied. Ordinary manually configured sessions retain their existing
stored format and behavior.

The state grows with observed person/policy/replica combinations, not with grants or membership churn. Disabled policies
do not create per-person observations for generations the person never observed, including on later person creation. Raw
value submission, SCIM submission and attribute purge cannot fabricate or erase it; it has no protocol or SCIM
projection. Session tombstone trimming does not trim this separate valueset. There is no automatic pruning of retired
policy generations or replicas: safe permanent retirement needs a separately reviewed procedure. A full refresh must use
a reconciled supplier. Evidence lost from every surviving copy needs external reconciliation or invalidation. Restored
or damaged replicas still require fencing and reconciliation before service.

Level 18 uses attribute UUID `134fe515-a7d0-4ac4-a8b0-7a975e63a9d1`, syntax ID `53` (`OAUTH2_DCR_STATE`), database
valueset tag `OD` and dynamic grant snapshot field `v`. In the historical 1.13 full-refresh rehearsal a test-only
transaction flag reinstalled the in-memory definitions after schema reload. Ordinary level-18 reload now supplies the
compiled definitions. Earlier fixtures describe storage and refresh behaviour with their synthetic schema. The fleet
must be homogeneous before activation, and operators still need evidence from a representative migration, replication
and retirement rehearsal.

## Client compatibility decision

[OAuth security guidance for public clients](https://www.rfc-editor.org/rfc/rfc9700.html#section-4.14.2) requires sender
constraint or rotation for refresh tokens. A signed registration ID or PKCE alone does not bind a refresh to one
installation. The `background_dpop` profile uses [DPoP](https://www.rfc-editor.org/rfc/rfc9449.html#section-5) for the
code exchange and key-bound refresh. Check real client support first. Registration itself requires no proof.

**Mail access.** [RFC 9449 section 5](https://www.rfc-editor.org/rfc/rfc9449.html#section-5) explicitly allows a
key-bound refresh token alongside a `Bearer` access token. The client proves possession to Kanidm over HTTPS. IMAP and
SMTP present only the service-scoped bearer token over TLS. DPoP does not protect that access token once issued. Keep
its validity limited and enforce the intended audience. Never present a `DPoP` token as a bearer token. The
mail client pilot (separate mail/provisioning program) has no verified Apple Mail or Outlook build completing this flow.

[Mail draft 08](https://datatracker.ietf.org/doc/html/draft-ietf-mailmaint-oauth-public-08#section-6.4) still needs
refresh for this profile. Its
[non-HTTP rules](https://datatracker.ietf.org/doc/html/draft-ietf-mailmaint-oauth-public-08#section-7.4) allow bearer
access with key-bound refresh. Keep the draft 06 test baseline until a separate revision review. The 1.14 pilot at patch
level 4 supports [RFC 8707 resource indicators](../../integrations/oauth2.md#resource-indicators) for dynamically
registered and manually configured clients. A later build adds the
[host names](../../integrations/oauth2.md#mail-servers) of this draft, and several resources in one grant. The
authorisation code and refresh token carry the configured resources that a client requests forward as the access token
audience. Requests without an explicit resource keep the default audience. A manually configured client that previously
sent a `resource` value without effect now needs a matching allowlist entry. Validate native clients and the receiving
mail server separately before advertising interoperability.

- A client without DPoP support may still use an explicitly advertised interactive profile when it can operate without
  refresh. Do not advertise background access that it cannot obtain. Use an existing manual OAuth integration as a
  control when rehearsing the opt-in.
- If bearer-only public clients require uninterrupted refresh through a host failure, revisit the majority-backed option
  for **consumption only**. Doing so adds an operational dependency. A source of ordered grant decisions does not make
  all directory changes immediately visible. A two-host pair cannot retain a majority after either host fails.
- The [pinned mail draft](https://www.ietf.org/archive/id/draft-ietf-mailmaint-oauth-public-06.html#section-3.8)
  describes obtaining bearer access for non-HTTP resources while binding refresh. That path also needs resource
  indicators and compatible clients. For rotating tokens the
  [retry rule](https://www.ietf.org/archive/id/draft-ietf-mailmaint-oauth-public-06.html#section-3.10) requires the same
  successor until first observed use of the replacement refresh or associated access token. A fixed timer or matching
  counter is insufficient. Keep this profile and Stalwart address reuse as independent gates.

## Proof before changing the release gate

Test both exchange paths, a mismatched thumbprint, missing proof, a changed key on refresh and a replica missing the
binding. Require denial without a new grant or weaker token in every negative case. Verify nonce retry and same-key
refresh on the surviving replica without repeat consent. Run a manual control and the candidate client against one
issuer. Stop the approving host before permit, during code exchange, after response loss, before first replication and
after convergence. An established replicated grant must refresh without the original host or any third writer. Verify
simultaneous submissions, clock skew, key changes, revocation before grant arrival, removal and return of eligibility,
and old database copies. Record actual client responses before reconnect as well as both databases after convergence.
Keep historical unbound consumption tied to its existing writer. Record the migration and no-policy baseline, then
verify the per-resource-server opt-in and denial cases on the deployment topology. Keep production opt-in behind
maintainer review of the deployment, revocation and recovery evidence. Verify each native client and the receiving
service's audience checks before claiming interoperability. Mailbox integration and maximum-observed last-use telemetry
remain open.
