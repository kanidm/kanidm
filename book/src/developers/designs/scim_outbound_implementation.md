# Outbound SCIM implementation plan

> The 1.14 candidate installs outbound SCIM and OAuth2 dynamic registration at domain level 18.
> Each requires its own administrator opt-in. The proposed person-profile workflow remains separate.
> Earlier rehearsals describe the [original extraction](scim_outbound_provenance.md).

**Baseline.** The design review used downstream `andrewreid/kanidm` at `616dea99a12603355dcc9ee0ce6c3233a463d723`.
Implementation started at local `e9f11bb778e0bc12ae70f168f8efdbdad056f5d2` and integrates downstream `master` at
`88e50153753e97b9867694170b1d84ebde3660ac` (1.13.0-dev), including the person schema manifest, browser sign-in,
unlocking editing, OAuth2 consent, self-service and public accounts. The merge at `3a47769d` preserves downstream
history. This plan implements the [outbound SCIM design](scim_outbound.md) and its
[OAuth2 integration](oauth2_dynamic_registration.md). The tests below describe required evidence.

## Candidate verification

Verify an ordinary level-18 installation with DCR disabled, then enable it on one resource server. Independently
configure a disabled SCIM destination, designate a writer and test the provider over verified HTTPS. For a private
CA, configure `scim_outbound_ca` for the destination UUID on each prospective writer before enabling export.
Check the linked SCIM ID through retries, suspension and a rename. A provider allowing reuse of a former address
limits address-based sign-in only. Keep those opt-in provider checks separate from exporter tests.

## Delivery order

Continue from the reviewed integration commit in separate worktrees. Record the exact SHA, browser API baseline, test
results and unresolved gates for each handoff. Keep four tracks open concurrently. A pilot limitation belongs in the
deployment record. It blocks only features that depend on that capability.

| Track         | Next implementation and verification                                                                                                                     | Release boundary                                                                                                                                                |
| ------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| A. SCIM Users | Rehearse migration, recovery and multi-host failover with independent fencing and observed provider writes.                                              | Target 1.14. Review identifiers, permissions and mixed-version safeguards. Keep dispatch disabled on 1.13. No dependency on mail sign-in, DCR or profiles.      |
| B. OAuth2 DCR | Prove ordered redemption, refresh retries and loss of eligibility across replicas. Review the DCR schema.                                                | Require multi-master support from the first release. Preserve manual clients. Keep DCR independent of SCIM.                                                     |
| C. Directory  | Implement [orphan cancellation](https://github.com/andrewreid/kanidm/blob/60a8f5af773c21c74870a78dae4627ce6ebd3f3f/book/src/developers/designs/person_profiles_rollout.md#permanent-replacement-of-a-request-owner), ordered activation and HTTP and browser workflows. | Target private storage at 1.14. Require multi-master support before releasing activation. Ordinary groups and optional manifest fields work independently.      |
| D. Stalwart   | Keep address-based grants off until supported configuration enforces reservations. Recheck the actual deployment before testing one account.             | Record limitations per configuration and client. Multi-account access follows single-account acceptance. No provider fork or changes to generic SCIM semantics. |

Use isolated build outputs for concurrent worktrees. Review each diff and run the combined suites on the integration
branch. Keep live checks separate from fixture results. The maintainer retains release, publication and deployment
decisions.

## Parallel delivery

The original five waves below record dependencies, ownership and acceptance criteria for the implementation. Use the
four tracks above for outstanding work. The original C1/K1 prompts are retained for reproducing the initial build. For
new work, use the [continuation prompt](#later-waves) with the relevant track and current SHA.

### Work packages and checkpoints

| Wave | Claude                                                                                                                                                                                    | Codex                                                                                                                                                                                                 | Integration owner and evidence to proceed                                                                                                                                                                      |
| ---- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 1    | **C1** Build the stage 1 HTTPS fixture, fault proxy and contract suite in `server/testkit`. Supply the observed decision table in two passes, local then live.                            | **K1** Implement the stage 2 evaluator, identity vectors and initial mappings in `server/lib` with unit tests.                                                                                        | **Codex** runs both suites together. Confirm Sam's two assignments, three paths, distinct IDs and zero evaluator writes. Share the identity vectors and unresolved provider assumptions.                       |
| 2    | **C2** Use the C1 fixture to test the outbound HTTP client in `server/core`. Return provider observations for lookup, create, conditional updates and suspension. No background dispatch. | **K2** Use K1 to draft the stage 3 schema and storage transactions in `server/lib`, including intent, reservations, credentials and upgrade tests.                                                    | **Codex** checks the live C1 evidence against both packages before finalising storage. Demonstrate that an uncertain create survives a round trip and still produces the correct link, retry or hold decision. |
| 3    | **C3** Connect C2 and K2 to the stage 4 writer. Own local activation, restoration, scheduling, dispatch and outcome recording.                                                            | **K3** Complete stage 3 administration through the actors and API. Enforce source permissions, confirmation, secret management and delegated access. Expose explanation, retry and status operations. | **Claude** verifies both packages together. Keep dispatch disabled until stages 1–3 and activation checks pass. Run the [first demonstration](#first-demonstration) including the failure and restore cases.   |
| 4    | **C4** Complete worker lifecycle, reinstatement review, alias updates, quarantine and monitoring. Prove two-process handover and host recovery.                                           | **K4** Complete mapping and ownership rules, confirmation and status presentation, operator screens in `server/ui` and API and browser tests.                                                         | **Claude** verifies [release evidence](#5-complete-the-first-release) with both processes and the browser, including no duplicate Users, no lost suspensions and denied operations with unchanged state.       |
| 5    | **C5** Deliver [generic DCR](https://github.com/andrewreid/kanidm/blob/60a8f5af773c21c74870a78dae4627ce6ebd3f3f/book/src/developers/designs/oauth2_dynamic_registration.md) and its independent multi-replica tests. Own OAuth2 changes, then the mailbox grant and native client work when eligible.    | **K5** Deliver [profiles and approvals](scim_outbound.md#person-profiles), including schema prerequisites, staged values and activation tests.                                                        | **Codex** checks each independent track with the combined tree. Demonstrate DCR without SCIM and ordinary groups without profiles. Verify [mail integration](#client-access-and-directory-work) separately.    |

C2 can start after the local C1 suite. K2 can start after K1. While disposable Stalwart access is pending, continue
fixture-backed work and schema drafts. Record provider results as unverified. Once access is available, Claude runs the
live C1 pass. If a result changes the required evidence, update C2 and K2 before proceeding. C3 and K3 can develop
independently against the agreed storage operations before the joint writer check. C4 and K4 can start from verified
writer and API contracts respectively. C5 and K5 can move earlier when a session is free. Neither blocks the exporter.
Claude can run the routing experiment as soon as a suitable instance exists.

When one package finishes early, its owner can start independent work from that package's commit. Bring in the verified
combined revision before relying on the other package. For example, C2 can exercise HTTP responses with the C1 fixture
before K1 lands. C2 must use the shared identity vectors when the packages come together.

### Shared contracts

Agree on the following semantics from the outset. Keep implementation types with their owning layer. The test fixture
needs no dependency on an unfinished evaluator or writer.

| Boundary              | Producer and consumer                       | Contract to test                                                                                                                                                                                                                                                               |
| --------------------- | ------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Destination policy    | Administration API and storage to evaluator, writer and browser | Use the [canonical policy object](scim_outbound.md#destination-policy-api-handoff). Configure email logins separately from routing alias management. Read legacy input and stored values and emit the canonical policy in status. Test redacted status and reviewed changes to email domain allowlists. Keep the remaining policy fields fixed. |
| Assignment identity   | K1 to C1, C2 and K2                         | K1 alone derives the assignment UUID from the ordered destination, person and rule UUIDs. Freeze encoding and vectors in K1. C1 accepts supplied `externalId` strings and can use synthetic literals until integration. The provider's `id` is a separate opaque string.       |
| Desired state         | K1 to K3 and C3                             | Given committed inputs, time and observations, distinguish assigned, confirmed removal and unknown. Include qualifying paths, desired managed values, missing evidence and proposed action. Render only authorised details to the viewer.                                      |
| Provider observations | C1 examples and C2 responses to K1 and C3   | Preserve observation time, match count, completeness, opaque IDs, version where available, relevant fields and uncertain outcomes. Distinguish an empty complete lookup from an incomplete read. Keep test-only knowledge of actual delivery outside the writer.               |
| Reconciliation        | K2 storage, C3 writer and K3 administration | Persist intent, reservation and attempted revision together. Recheck authority and current intent before dispatch. Record outcomes against the attempted revision. Preserve a late provider ID without completing newer work. Retry requests always re-evaluate current state. |

Use the same synthetic Sam, Staff, Consulting and Finance scenario in both suites. At integration substitute the K1
vectors for fixture literals and check the wire values. Do not implement a second UUID derivation in the fixture. When a
contract changes, identify the affected consumer and include a failing example and the expected result in the handoff.

### File ownership and integration

- Claude owns the outbound testkit module and its registration in `server/testkit/tests/testkit/mod.rs`, the provider
  client, worker and process harness. Codex owns the evaluator, persistence and migration data, provisioning
  administration actors, HTTP routes, API types and browser screens. Keep package tests beside their owner. In wave 5,
  Claude owns DCR-specific code and tests and Codex owns profile-specific code and tests.
- Use one editor for shared files per wave. For wave 3 Claude owns worker startup in `server/core/src/lib.rs`,
  post-commit wake-ups in `server/lib/src/server/mod.rs` and refresh invalidation in `server/lib/src/repl/consumer.rs`.
  Codex owns shared administration route and actor registration. Coordinate migration identifiers and shared module
  registrations with the integration owner before parallel edits.
- Each package may change its own crate manifest and include the minimal lockfile delta needed for a buildable branch.
  The integration owner reconciles workspace dependencies and `Cargo.lock` on the combined branch, checks the diff for
  unrelated upgrades and reruns locked tests. Keep the plan and book index out of package diffs.
- Hand back the package ID, base and result commit IDs, changed paths, interface changes, test commands and counts,
  unverified cases and next dependency. For each checkpoint, the integration owner uses both exact commits, resolves
  shared edits once, runs both targeted suites and follows [integration and review](#integration-and-review). Record the
  combined commit for the next pair of worktrees. Keep partial results identifiable while a live check is pending.

## Session handoffs

Paste one prompt into each new session. Suggested branch names are `scim/c1-provider` and `scim/k1-evaluator`. Once both
local commits exist, give their exact IDs to the Codex session for wave 1 integration. No remote push is needed when
both worktrees share the same repository. Use the [work table](#work-packages-and-checkpoints) and
[continuation prompt](#later-waves) for subsequent packages.

### Claude handoff

For the browser policy update, use the [destination policy API handoff](scim_outbound.md#destination-policy-api-handoff).

```text
Implement C1 only, the outbound SCIM provider contract tests for andrewreid/kanidm.
Use a separate worktree and branch from the local master containing this prompt.
Confirm the owner, base SHA and target release. Read AGENTS.md, CONTRIBUTING.md,
book/src/developers/designs/scim_outbound_implementation.md (parallel delivery,
first demonstration and stage 1) and the linked SCIM design before editing.

Own server/testkit. Add scim_outbound to the existing integration test binary.
Build the HTTPS fixture and test-only proxy. Cover all four stage 1 failure cases,
including a delayed commit after an empty lookup. Distinguish link, retry and hold.
Accept supplied externalId values. Codex owns their derivation and the evaluator.
Use synthetic data only. Keep production code, schema and the writer out of C1.

Run cargo fmt --all -- --check and the focused tests, including
cargo test --locked -p kanidmd_testkit --test integration_test scim_outbound
after registering the module. Check the selected tests actually ran.
Keep the live suite opt-in. Finish local work before requesting access to the
disposable Stalwart Enterprise instance. Return the local decision table with
live results marked pending and the evidence needed to complete each row.

Commit the package locally on your branch. Include the handoff details from
File ownership and integration in your reply. Stop before C2. Do not push, publish
a PR, merge into master or change the other worktree.
```

### Codex handoff

```text
Implement K1 only, the side-effect-free assignment evaluator for andrewreid/kanidm.
Use a separate worktree and branch from the local master containing this prompt.
Confirm the owner, base SHA and target release. Read AGENTS.md, CONTRIBUTING.md,
book/src/developers/designs/scim_outbound_implementation.md (parallel delivery,
first demonstration and stage 2) and the linked SCIM design before editing.

Own server/lib. Reuse committed effective membership and validity checks.
Implement deterministic assignment IDs with fixed vectors, required primary and
display name mapping, conflict checks and immutable linked logins. Test Sam's
two assignments and three paths, last-path removal, unknown evidence and every
stage 2 exit case. Use synthetic observations. No persistence, outbound calls,
testkit edits, worker or admin endpoints. Claude owns the provider fixture.

Run cargo fmt --all -- --check and focused cargo test --locked -p kanidmd_lib
tests for the new module. Report the exact filter and confirm the tests ran.
Commit K1 locally on your branch. Return the handoff details from File ownership
and integration, including the vectors and evaluator inputs and outputs.

You own wave 1 integration. If the C1 commit is available, combine it with K1
on a separate local integration branch. There, exercise C1 with the K1 vectors,
verify both suites and record the combined SHA. Otherwise report K1 ready and resume integration when given the
C1 SHA. Keep live provider checks pending until verified. Stop before K2.
Do not push, publish a PR, merge into master or change the other worktree.
```

### Later waves

Replace the bracketed fields for each session. Include the independent package base if starting early.

```text
Implement [package ID] as [Claude or Codex] in a separate worktree based on
[commit SHA]. Outstanding checks and input commits are [details].
Read AGENTS.md, CONTRIBUTING.md and
book/src/developers/designs/scim_outbound_implementation.md, including the
linked designs, package dependencies, ownership boundaries and exit tests.
Verify the prerequisites and work only on this package. Keep unverified live
results explicit. Commit locally and return the handoff details in your reply.
If assigned integration, use both confirmed package commits on a separate
local branch and report the checkpoint results and combined SHA. Leave master,
other worktrees, publishing and deployment to the maintainer.
```

## First demonstration

Use one destination, two rules and one synthetic person. Assign Sam to Staff directly and through an ordinary group, and
to Consulting through a nested group. Use different primary domains. Manage Finance as a shared account entirely in
Stalwart. Start each failure case with a fresh fixture so a pending operation cannot mask another result.

| Action                                                                 | Evidence required                                                                                                                                                   |
| ---------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Evaluate before provisioning                                           | Two assignments, three qualifying paths and zero provider writes. Missing or conflicting primaries prevent the affected creates.                                    |
| Provision both accounts before sign-in                                 | Two Users with distinct stable `externalId` values and retained provider IDs. No SCIM Group writes.                                                                 |
| Drop the Consulting create response with conclusive ownership evidence | Link the original User and verify its provider ID. Merely reporting ambiguity fails this case.                                                                      |
| Repeat with inconclusive evidence                                      | Hold the assignment for review without another create or an unverified link.                                                                                        |
| Rename a group, change Sam's `name` and then `displayname`             | Both logins and provider IDs stay fixed. Report the newly rendered primaries as differences. Update only the managed display names.                                 |
| Remove the direct Staff assignment                                     | Staff remains eligible through the group. No suspension.                                                                                                            |
| Remove Sam from the Staff group                                        | Suspend only Staff. Verify Consulting remains active and Finance membership and mailbox contents are unchanged in Stalwart.                                         |
| Restart normally, then exercise database restore separately            | The original writer resumes on normal restart. A restored database on a fresh or previously active host causes zero dispatch attempts until explicitly reactivated. |

## Changes in delivery order

### 1. Establish the provider contract

Follow the testkit conventions in `server/testkit/tests/testkit/scim_test.rs`. Register a separate `scim_outbound`
module in `server/testkit/tests/testkit/mod.rs` to reuse the integration test binary. Build a repeatable local HTTPS
fixture and a test-only proxy that can delay forwarding or discard a response after the provider commits. Use a test CA
and bind the disposable credential to the approved test endpoint. Log correlation IDs, timings, outcomes and synthetic
resource IDs without credentials or message contents.

**When the suite is ready**, arrange access to the disposable Stalwart Enterprise instance. Repeat the same suite
through the proxy against the [configured provider](scim_outbound.md#first-integration-stalwart). Keep live runs opt-in
and separate from ordinary CI. Record edition, version, configuration and sanitised outcomes. The contract runner issues
test requests independently of the exporter. Stage 4 repeats these cases with the actual writer.

- Verify create without an `id`, exact `externalId` filtering, pagination, duplicate identifiers, conflicts,
  read-after-write visibility and whether a complete inventory can be obtained. Include incomplete pages and multiple
  matches. Require usable HTTP `Date` on both pre-create lookups and verify `meta.created` for lost-create recovery.
- Verify conditional display name updates with the provider's `ETag` in `If-Match`. For a managed-alias destination,
  exercise exact alias removal under `If-Match` with a concurrent local edit and read back an explicit `emails`
  array. The provider must return complete routing data for every User in an inventory, including locally managed
  accounts. An omitted or `null` array must hold routing-dependent writes. For a contact destination, verify that
  existing contact values survive display edits and suspension and that the provider may omit `emails`.
- Suspend a User, impose a separate administrative hold and determine whether the independent hold is observable.
- Run each failure below. Record the provider's actual outcome separately from evidence available to Kanidm. The writer
  must decide from its own evidence alone.

| Injected event                                                | Required decision                                                                                                                             |
| ------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------- |
| Request never reaches the provider                            | Retry only when absence is reliable, the earlier attempt cannot still succeed and current eligibility still permits creation. Otherwise hold. |
| Provider commits, response is lost                            | Look up the assignment. Link the original provider ID when one verified match establishes ownership. Hold ambiguous or conflicting results.   |
| Provider applies a delayed request after an empty lookup      | Hold while the first attempt can still succeed. Repeat lookup and link only after verification.                                               |
| Process stops after dispatch but before recording the outcome | Restart from persisted intent and repeat the lookup. Apply the same link, retry or hold rules.                                                |

**Exit.** Publish a completed decision table with the observed results, required durable evidence and allowed action for
each case. Assert at most one User per assignment in every run. An empty lookup or matching `externalId` alone proves
too little. If reliable recovery cannot be demonstrated, record the limitation and return it for a release decision
before enabling affected writes. Require either complete inventory or reliable historical records to declare unplanned
handover complete. No production credentials or normal server startup writes belong in this stage.

### 2. Compute assignments without side effects

Put evaluation in `kanidmd_lib`. Reuse effective `MemberOf` from `server/lib/src/plugins/memberof.rs` and
`server/lib/src/plugins/dyngroup.rs` and validity checks in `server/lib/src/idm/account.rs`. Pass committed, authorised
source observations into one evaluator for explanations, rule comparisons and reconciliation. Return qualifying paths,
desired values, proposed action and missing evidence. Apply viewer permissions separately when presenting results.

- Define the [assignment identity](scim_outbound.md#assignment-and-identity) and add fixed test vectors. Changing any
  tuple UUID changes the result. Names, membership path order and writer generation do not. Review any `uuid` feature
  and lockfile changes here.
- Implement the primary and display name mappings needed by the first writer. Use approved standard fields, for example
  `{name|lowercase}@example.org`. For Stalwart require a valid primary in an allowed domain. Check competing primaries,
  aliases, reservations and observed provider ownership. Surface unknown evidence explicitly.
- Test the [first and last name template](scim_outbound.md#attribute-mapping) as the primary. Verify field permissions,
  absent input, transformed collisions and the same linked ID after a surname change. Reuse the existing template
  evaluator. Do not derive names from display text or require profile activation.
- Set `userName` only on creation. Once linked, preserve the confirmed primary even if the template now renders another
  address. Report the difference. Hold a disputed provider login for review.

**Exit.** Test direct, nested and dynamic paths, delegation, expiry without a write, incomplete reads, alias-only
eligibility, missing inputs and address conflicts. Test a real change to the source of the login. Include a non-mail
mapping to keep domain limits specific to Stalwart. Assert no mutations, link allocation or network calls.

### 3. Persist configuration, intent and outcomes

Review the following changes separately. Use the stage 1 evidence before finalising the link schema.

1. **Schema and upgrade.** Use `server/lib/src/migration_data/`. Persist destinations, designation generations, rules,
   historical assignment tuples, opaque provider IDs, managed values, observation times, intent, uncertainty and pending
   suspensions. Persist login reservations atomically with create intent before dispatch. Preserve them across
   suspension, purge, rule retirement and reference cleanup by `server/lib/src/plugins/refint.rs`. Keep ambiguous claims
   reserved. The policy reader accepts legacy stored objects. Older servers cannot read canonical policies, so upgrade
   all servers before allowing canonical records into a deployment. Leave destinations disabled on upgrade.
2. **Administration.** Follow the actor, identity validation and transaction pattern in
   `server/core/src/actors/v1_scim.rs`. Enforce destination, group source, attribute use and operation permissions.
   Require [confirmation of assignment losses](scim_outbound.md#confirm-large-changes-of-scope) on every applicable
   write path before enabling rules. Keep inbound sync tokens and cursors separate.
3. **Credentials.** Introduce the replicated credential with endpoint binding, restricted writes, redaction and backup
   handling. Keep host-local activation outside replicated state and database backups.

**Exit.** Verify upgrade and mixed-version safeguards, round-trip storage, retained links and reservations after recycle
and purge, and absence of the local activation record in backups and replication. Test denied and stale changes, bulk
edits, the threshold boundary and changed membership with an unchanged loss count. Confirm rejected transactions leave
state unchanged. Verify secret redaction. Exercise runtime restore behaviour in stage 4.

### 4. Run the first writer

Implement [writer activation](scim_outbound.md#writer-activation) and restore invalidation first. Test with dispatch
instrumented before network I/O. Use `reqwest` in `kanidmd_core`. Keep outbound payloads separate where
`ScimEntryHeader` in `libs/scim_proto/src/lib.rs` requires a UUID.

1. In a short transaction validate eligibility and persist intent, reservation and attempted revision.
2. Recheck writer authority and current intent before each dispatch. Perform lookup and network mutations outside the
   transaction. Apply the stage 1 decision table. Start with create, display name update and suspension. Show
   requalified suspended accounts pending operator review. Never issue `DELETE`.
3. Record the outcome against the attempted revision. If eligibility changed in flight, keep the observed provider ID
   and reconcile the new intent immediately. A stale success cannot mark newer work complete.
4. Wake the worker only after backend commit succeeds in `QueryServerWriteTransaction::commit`
   (`server/lib/src/server/mod.rs`). Coalesce changes, skip status-only updates and retain the hourly scan, expiry
   wake-ups and suspension priority. Follow shutdown handling in `server/core/src/interval.rs`.

In `server/core/src/lib.rs`, `launch_server_tasks` skips the interval actor during integration tests. Exercise a single
pass explicitly in tests and real startup, shutdown and automatic restart on an isolated server. Keep unset destinations
inert.

**Restore before writes.** Exercise `restore_server_core` on a fresh host and in place on a previously activated host.
Verify the existing local record is invalidated before restore. Check both attempted dispatches and provider traffic.
Both must remain zero until a new designation generation and explicit activation. Restore a backup predating a
successful create and verify recovery links the original User or holds uncertain ownership without duplication. Keep the
previous writer isolated.

**Exit.** Run the [first demonstration](#first-demonstration) and every stage 1 failure with the writer. Test a
rolled-back write, missed wake-up, expiry without a write, a status update that must not retrigger the worker and loss
of eligibility during an in-flight create. Keep destinations experimental until stage 5 passes.

### 5. Complete the first release

#### Account lifecycle and operations

- **Mappings and aliases.** Complete the [mapping rules](scim_outbound.md#attribute-mapping), including cross-domain
  aliases, version conflicts and per-value ownership. Preserve unmanaged aliases. Check manifest fields against
  published schema and destination permissions. Verify reservations also prevent reassignment as an alias.
- **Lifecycle and reinstatement.** Run every exporter assertion in the
  [lifecycle checks](scim_outbound.md#lifecycle-and-pilot-checks), including revive, expiry, purge, unexpected
  disappearance and changes to a login in Stalwart. Require operator review before reinstatement or deletion in the
  pilot. Verify a second hold during suspension survives requalification. Preserve the original link and confirm
  incoming delivery continues. The exporter sends no DELETE.
- **Operator controls.** Exercise
  [explanation, reconciliation, confirmation and quarantine](scim_outbound.md#operator-controls-informed-by-entra). Test
  visibility, separate retry authority, stale confirmation, rejected credentials and recovery with pending suspensions.
  Confirm the UI explains that independent membership edits bypass the rule-edit threshold.
- **Monitoring and credentials.** Verify
  [status, events and metrics](scim_outbound.md#provisioning-status-and-monitoring). Distinguish a stopped worker from
  an idle one. Fail suspension repeatedly, preserve the first failure time and report confirmed recovery. Rotate the
  credential, verify it after replication and handover, then change the endpoint. Confirm the saved credential never
  reaches the new endpoint.
- **Administration.** Test the browser, HTTP API, actor and transaction together. Verify allowed and denied actions,
  expired sessions, reauthentication, accessible controls and visible operation outcomes.

#### Replicated recovery and host restore

Use `server/lib/src/repl/tests.rs` to prove convergence of links, intent, reservations and status. Include full refresh
via `server/lib/src/repl/consumer.rs`. Separately run two `kanidmd` processes with controlled replication, separate
activation records and a test provider that records which host made each request. Give A the first destination and B a
second one. Record local dispatch attempts on both hosts.

Exercise [manual handover](scim_outbound.md#manual-failover) after A sends a create but before its link reaches B. Run
each row with eligibility retained and again after losing the last qualifying path before takeover.

| State available to B                             | Required evidence                                                                                                                                                                   |
| ------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Intent replicated, confirmed provider ID missing | Recompute the assignment UUID and reconcile the intent. Verify the original User or hold ambiguity.                                                                                 |
| Neither intent nor link replicated               | Compare current matches, provider inventory and reliable historical records. Find the missing suspension or flag unresolved ownership, including when the person no longer matches. |

Delay A's already dispatched request beyond B's first lookup. Isolate A before activating B. Require one User with the
original `externalId` after a confirmed create. Preserve uncertain resources, prioritise verified suspensions and leave
recovery incomplete if inventory and history cannot account for missing links. Reconnect A with stale state and verify
only B issues new writes. The second destination must continue operating.

Rehearse a full host snapshot containing both the database and local activation record. Block provider access before
startup, clear the copied activation before reopening connectivity and record attempted dispatches as well as provider
traffic. A network block alone cannot prove inactivity. Verify no dispatch until authorised reactivation. Rehearse
pausing, retaining links and reservations, reporting overdue suspensions and reconciling before normal service resumes.

## Client access and directory work

**Independent tracks.** Generic [DCR](https://github.com/andrewreid/kanidm/blob/60a8f5af773c21c74870a78dae4627ce6ebd3f3f/book/src/developers/designs/oauth2_dynamic_registration.md#pilot-acceptance-tests) can proceed without SCIM.
Test registration, eligibility, consent, inventory and revocation with no destination configured. Separately verify the
schema manifest, backfill, profiles and staged self-service. Prove
[approval activation](scim_outbound.md#activation-across-replicas) orders concurrent edits safely and meets the
[membership evidence requirement](scim_outbound.md#membership-evidence-for-activation) before enabling profile
activation. Ordinary groups and optional manifest fields work independently.

**Track D acceptance order.** Provisioning two independent Users remains an exporter test from the first demonstration.
Record mail access separately, by Stalwart build, topology, configuration, protocol and client.

1. **Configuration.** Keep ordinary fixed primary addresses, prohibit reuse as a login or alias and suspend on loss of
   eligibility. Verify controls over every administrative path, including rename, deletion, group and domain aliases. If
   supported configuration cannot enforce this, record address-based OAuth as unsupported for this deployment and leave
   it disabled. A local reservation or a passing collision test alone cannot close this gate.
2. **One mailbox.** Require a confirmed link. Test a single issuer and a manually registered client with real Kanidm
   tokens. Bind the grant to the assignment and verify authenticated introspection, the confirmed username, issuer,
   audience, provider and replica freshness. Exercise revocation, expiry, re-addition, stale sessions,
   [mismatch warnings](scim_outbound.md#provisioning-and-oauth2-mismatches), sending and delivery.
3. **Client coverage.** Run the [client matrix](https://github.com/andrewreid/kanidm/blob/60a8f5af773c21c74870a78dae4627ce6ebd3f3f/book/src/developers/designs/mail_client_pilot.md) on actual installations. Include New Outlook on
   Windows even when Microsoft Cloud handles the connection. Record mail access independently of native OAuth support.
   Use a reference issuer to check discovery and both
   [DPoP exchange paths](https://github.com/andrewreid/kanidm/blob/60a8f5af773c21c74870a78dae4627ce6ebd3f3f/book/src/developers/designs/oauth2_dynamic_availability.md#binding-the-refresh-token) before changing generic grant
   semantics. Record unsupported paths and measure residual access from caches, established connections and local app
   passwords. Test dynamic discovery separately once generic DCR passes. Require replicated exchange and retry evidence
   before enabling replicated mail grants.
4. **Later independent access.** Only after one account works, try a single issuer with explicit selection and distinct
   grants for Staff and Consulting. Verify that removing one never opens or revokes the other. Keep selection outside
   the exporter. Leave this path unavailable if the provider or client cannot support it.

### Disposable provider evidence on 26 December 2026

These historical runs demonstrate capabilities of the tested provider configurations. They predate the canonical
destination policy object. The Stalwart runs cover the mail pilot's managed routing behaviour and the SCIM Gateway
runs cover unrestricted logins with contact data.

The provider contract and rerun instructions in `server/testkit/tests/testkit/scim_outbound/README.md` record the
single-node Stalwart Enterprise 1.3.2 checks, including the separate exporter transport and writer runs. The live writer
used an in-memory Kanidm database and a test schema. A writer restart inside the test process leaves host restart,
handover and deployment-specific consistency to verify separately.

A separate Stalwart run confirmed that adding the suspended primary to another User was refused with HTTP 409
`uniqueness`. A free cross-domain alias succeeded. Both accounts and their ETags survived the refused PATCH unchanged.

SCIM Gateway 6.3.2 was the second provider. See `scimgateway.md` in the same test directory for the setup. Nine selected
contract and transport checks passed with non-email logins. A separate run preserved an unrelated contact through
recovery, an independent display update and exporter suspension. Its `externalId` equality filter ignored case and it
accepted duplicate values. Check ownership independently.

The `live_generic_writer` test passed three times against that provider using the test schema. After an independent
client added a work contact, the writer created a second User with that address as its login. It updated the original
display name and suspended the original User without changing the contact or the second account. These runs cover
directory-driven dispatch. They do not establish conditional write enforcement or replicated provider behaviour.

**Address-based OAuth remains blocked.** Stalwart refused collisions with an existing primary, including while the
account was suspended. Two independent checks used fresh pairs of Users. After a JMAP administrator renamed the
suspended account, Stalwart accepted the old address as another User's alias in one check and primary in the other. Both
conditional SCIM patches returned HTTP 200 and failed the required denial assertion. Exact login lookup found the new
primary owner but missed the alias. Both checks verified the actual addresses by provider ID. Before issuing
address-based grants, prove reservation enforcement across all administrative paths using supported configuration. SCIM
provisioning and generic dynamic registration can proceed independently.

| Controlled introspection experiment          | Result with synthetic opaque tokens                                                                            |
| -------------------------------------------- | -------------------------------------------------------------------------------------------------------------- |
| Two issuers, JMAP session without a username | Both requests reached the default issuer. Only its own account succeeded.                                      |
| Two issuers, IMAP and SMTP OAUTHBEARER       | Explicit matching usernames routed correctly. Omitting the username failed for the second issuer.              |
| Two issuers, IMAP and SMTP XOAUTH2           | The second account reached the default issuer despite supplying its username.                                  |
| One issuer                                   | JMAP returned the expected distinct account IDs. IMAP and SMTP OAUTHBEARER worked with and without a username. |

If reservation enforcement becomes available, test one issuer and one mailbox. Defer the
[chooser](scim_outbound.md#mailbox-selection). The responder simulated assignment-bound decisions. Actual Kanidm tokens,
consent, refresh, revocation, client applications and cached sessions still need verification. Keep Stalwart-specific
selection outside the generic exporter.

### Two mailboxes with one Kanidm subject

On 28 December 2026 a disposable Stalwart Enterprise 1.3.2 instance and Kanidm 1.14.0-rc.3
(`633992d7`, Linux arm64) tested mailbox selection with real opaque tokens. A scoped SCIM client created
two active Users with distinct provider IDs and primary addresses in domains A and B. Each User had a
managed alias formed from the same person's Kanidm UUID and its own domain. The alias matched the
introspected `sub`. This isolates the receiver's authentication behaviour from RC4's allowlist editor.

To repeat with synthetic data, enable `allowScimProvisioning` on both domains. Start with one OIDC directory
whose `usernameDomain` is A. For the second configuration use a directory per domain, each with the same
issuer, `claimUsername: sub`, `opaqueTokenValidation: introspection`, authenticated introspection
(`clientSecretBasic`) and the configured audience. Set each directory's `usernameDomain` to its own domain.
Point each `Domain.directoryId` at the corresponding directory, keep `Authentication.directoryId` at A
and reload settings. Keep TLS, issuer and audience validation enabled. Dynamically register a client and
use an interactive authorisation code grant with S256 PKCE, the JMAP resource URI and mail scope. Within each comparison use the same access token
on fresh TLS connections. Identify the selected account by its JMAP ID, a distinct IMAP marker folder and
the envelope sender accepted by SMTP. Reset the SMTP transaction without sending a message.

| Request | One directory fixed to A | One directory per domain, A as default |
| --- | --- | --- |
| IMAP and SMTP OAUTHBEARER with the full primary address in the GS2 authorisation identity | A for either address | A or B as requested. Omitting the identity selected A. |
| IMAP and SMTP XOAUTH2 with the full primary address in `user=` | A for either address | A for either address |
| JMAP bearer session | A | A. Requesting B's mailboxes before sharing returned `accountNotFound`. |

Changing the single directory's `usernameDomain` to B moved all three protocols to B. With separate
directories, removing B's UUID alias made explicit OAUTHBEARER sign-in to B fail while A
still worked. Sharing a single B folder with A using `mayReadItems` made it visible in JMAP and IMAP.
JMAP reported B as a non-personal read-only account. A rename was refused and SMTP still rejected B's
sender for A. Removing the share removed access on fresh connections.

**Deployment consequence.** A successful login alone does not establish which mailbox opened. One token
could select either mailbox in the OAUTHBEARER case. This does not meet the separate-grant requirement for
[mailbox selection](scim_outbound.md#mailbox-selection). Use a single primary account plus aliases or
explicit folder sharing where those semantics fit. The test did not exercise native Apple Mail or Outlook,
delivery, existing session invalidation, independent grant revocation or multi-replica failover.

## Integration and review

Follow the [web client and HTTP API design](web_client_api.md). Add administration screens to the existing `server/ui`
shell. Reuse `SessionGate` in `server/ui/src/router.tsx` and the HTTP client in `server/ui/src/api/request.ts`. The
client already reads `GET /v1/session`. Use effective access to render controls and enforce permissions and invariants
through the existing server actors. Test origin rejection and expired sessions with unchanged state. At this baseline
the new client runs only in development and CI.

### What the integration tests establish

The operator screens use the web client's session routes and shared request helper. They send JSON to
`POST /v1/scim_outbound/{destination}/_query` and `POST /v1/scim_outbound`. The actors validate the caller and the
server recomputes access before each operation. The mocked browser suite exercises sign-in, returning to a destination,
unlocking editing, confirmations and rejected writes. Tests against a disposable 1.13 daemon check the origin guard and
unavailable-schema response.

The [destination policy API handoff](scim_outbound.md#destination-policy-api-handoff) gives the exact create and
status payloads. Render alias controls only for `managed_aliases` with the existing effective access and editing
checks. The browser can create destinations and [edit allowed domains](scim_outbound.md#changing-allowed-domains)
for email logins. The same destination and assignment identifiers survive the edit. Check additions, blocked
removals and permission or state changes between preview and confirmation. A domain edit requires its own review
even if the configured loss threshold would allow a rule edit without one.

A separate Chromium rehearsal used a disposable daemon compiled locally with the guarded 1.14 target and
`SCIM_OUTBOUND_REHEARSAL=1 pnpm test:kanidmd provisioning --workers=1 --trace=off` in `server/ui`. The domain
administrator created a disabled destination through HTTP, set a synthetic credential, read the responding replica UUID
from status, designated and activated it. A regular user received 403 while locked and 404 after unlocking. The
administrator read back unchanged status, confirmed enablement by keyboard and paused the destination. The endpoint was
loopback with no assignments. This verifies the administration workflow only. The temporary target change is outside the
integration branch.

The pages under **Provisioning** in `server/ui` have since replaced those operator screens. They list destinations by
name, create them, edit one rule at a time and show who gains or loses an account before a change. The same command runs
the current rehearsal, which `server/ui/README.md` describes. It passed on 27 December 2026 with one synthetic person
and an address that refuses every connection. At first `idm_admin` is refused. The `admin` account then adds
`idm_admins` to `idm_scim_admins`, and `idm_admin` does all of it. The rehearsal has no provider that answers. States
that depend on one, such as held and linked accounts, are only tested with a mock server.

The following tests run with a local HTTPS provider and synthetic identities. Select them with
`cargo test --locked -p kanidmd_lib scim_outbound`. The opt-in live writer tests have separate setup.

| Test module under `server/lib/src/server/scim_outbound/tests` | What it exercises                                                                                                                                                                                                                                          |
| ------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `handover.rs`                                                 | Two real backends, full refresh and incremental replication. A delayed create stays unique when neither the intent nor the link arrived. An unmatched ID is reported without claiming the User.                                                            |
| `process.rs`                                                  | Separate invocations of the test binary reopen each host's on-disk database and activation record. The tests control replication, delay a request, kill a writer after a create and restart it.                                                            |
| `host_restore.rs`                                             | A cold copy contains a pending suspension and local activation. A simulated egress fence counts attempts before network I/O. After deactivation the copy makes none. Authorised recovery suspends the original User and preserves the address reservation. |
| `worker.rs`                                                   | A slow destination, credential rejection, quarantine, overdue suspensions and a planned change of writer.                                                                                                                                                  |

The process tests exercise the writer and query server directly. A separate planned handover ran two `kanidmd` services
with the guarded 1.14 target on one machine. Both used separate databases, HTTPS certificates and pinned mutual TLS
replication over loopback. After a full refresh, B saw A's designation and could not activate it. A enabled the
destination and drained. A could not reactivate that generation. B received the drain and took a fresh designation.
After replication A refused activation and B activated without a recovery hold. B's pause reached A. The log showed one
full refresh and nine successful incremental replications.

That rehearsal used an empty destination. Repeat it on independent hosts with external network fencing, observed
provider requests, host boot checks and the delayed-create and loss cases in the handover matrix above. The 1.14 schema
remains gated. The 1.13 release cannot enable a destination. The 1.14 migration includes the private profile
definitions. Dynamic registration still uses a separate test schema. Keep replicated profile activation closed until
ordering and [membership evidence](scim_outbound.md#membership-evidence-for-activation) are verified.

### Multi-master implementation checkpoint

- **Replication.** `test_repl_scim_outbound_rejects_mixed_levels` exercises 1.13 and guarded 1.14 as both supplier and
  consumer. Rejected incremental, ordinary refresh and backup refresh attempts preserve replica identity, cursors and
  the destination without invoking writer invalidation. After both test replicas reach 1.14, incremental exchange
  recovers the person and destination created on opposite sides. This uses one binary with test-only level controls. The
  consumer now reports `UnwillingToSupply` separately from successful incremental exchanges. Refusal neither requests a
  local refresh nor demonstrates freshness.
- **Dispatch.** In `second_destination_continues_during_crash_handover`, A stopped after a create reached the provider.
  B received the intent without the provider ID. B suspended the original User and held new creates on the affected
  destination pending review. Its other destination continued suspensions and creates. Each fixture recorded one create,
  one suspension and one subsequent create. Separate loopback listeners for A and B tested refusal before TLS while both
  addressed the same provider. The stale A attempted dispatch until it was deactivated. After deactivation and
  reconnection A made no attempts. The [host-copy procedure](scim_outbound.md#full-host-copy-rehearsal) now has an
  offline restore command. Neither the command nor the loopback tests enforce independent host fencing.
- **Interrupted suspensions.** In `interrupted_suspensions_survive_purge_and_handover`, B receives two pending
  suspensions incrementally before purge. A full refresh from A rebuilds B after purge. B preserves both provider IDs,
  observes the first committed suspension and sends only the missing one. Two PATCHes reach the fixture in total. The
  former writer receives the result incrementally and passes database verification before a separate full rebuild.
- **Changelog trimming.** Before `729e4c1b`, reverse incremental replication after purge could recreate a trimmed change
  ID with only part of its original batch. Two ordinary groups on 1.13 reproduced this without SCIM. Incremental
  indexing now checks the supplier's exact anchors and upper bound before restoring a missing ID retained on an existing
  entry. The replication tests cover an edit after full refresh and replay from zero with and without the original
  batch. Both group IDs return only if the supplier still advertises that batch. This prevents the observed
  inconsistency. It does not repair previously damaged databases or change the replication protocol.
- **DCR.** The experimental writer and isolated all-writer rehearsal remain as controls. Neither is the target for
  established grants. The [manual-client control](https://github.com/andrewreid/kanidm/blob/60a8f5af773c21c74870a78dae4627ce6ebd3f3f/book/src/developers/designs/oauth2_dynamic_availability.md#what-the-control-test-established)
  demonstrates cross-replica exchange and refresh with explicit pauses in replication. Run the same sequence with a
  dynamically registered client, including a stopped approving host.
- **Profiles.** The [retirement test](https://github.com/andrewreid/kanidm/blob/60a8f5af773c21c74870a78dae4627ce6ebd3f3f/book/src/developers/designs/person_profiles_rollout.md#permanent-replacement-of-a-request-owner) exercises
  terminal cancellation under simulated evidence. Guarded full refresh now rejects missing and conflicting private
  history before invalidating activation. The [restart rehearsal](https://github.com/andrewreid/kanidm/blob/60a8f5af773c21c74870a78dae4627ce6ebd3f3f/book/src/developers/designs/person_profiles_rollout.md#ordering-approvals) checks
  recovery before and after commit under one supervisor. After a lost acknowledgement, an identical request and change
  ID with missing membership or a changed department keeps both writers fenced. The intact peer permits recovery. A real
  source of retirement evidence and distributed admission remain release gates.
- **Stalwart.** The separate opt-in tests `live_former_primary_as_alias` and `live_former_primary_as_login` require a
  verified administrator rename and a free-address control. Reuse or an inconclusive result keeps address-based access
  off. Separate HTTPS fixtures verify that the writer never transfers its link to the User holding a former address.
  Consult the provider test README for the isolated procedure.

### OAuth2 and recovery checkpoint on 26 December 2026

At `7c250944`, the locked workspace build and Clippy passed. The workspace suite passed 1,307 tests and skipped 17
opt-in cases. A separate focused run passed 13 proof and stored-session format checks. These runs used macOS and
synthetic accounts. The following results describe the integrated baseline.

- **Issuer identification.** Enabled DCR parents advertise RFC 9207 and include their issuer on successful and error
  responses. Manual clients sharing the parent receive the same issuer. The library rejects an issuer change during
  dynamic consent and conflicts with a callback's reserved `iss` parameter. Issuer-bearing consent rejections use
  HTTP 302. The route control covers manual sign-in, and core response tests cover issuer-bearing redirects.
- **Proof-bound refresh.** Internal paired transactions support a supplied authorisation thumbprint or key selection at
  exchange. They consume codes on the approving replica and refresh settled replicated grants on a peer. The proof
  validator uses existing ES256 verification, checks public key material and signed request claims, and accepts standard
  public-key extensions and fractional timestamps. The stored-format round trip covers pending and settled key bindings.
- **Expiry and replay.** The approval fixes the deadline. Refresh returns the original credential without extending the
  session. Bearer access expires by the same deadline. Each fixture reserves proof identifiers independently of the
  directory transaction, including on rollback. Nonce routing and real client interoperability need further proof.
- **SCIM recovery.** Separate processes observe a delayed create after the replacement writer saves an empty review. The
  changed provider inventory invalidates that review while its generation and configuration revision remain fixed. An
  unrelated destination continues operating. The test identifies the delayed User by its original provider ID.
- **Profile recovery.** The local paired journal binds manifest fields and their change IDs, membership and catalogue
  state before replay. Divergent pending or committed copies stay fenced. These tests use a trusted supervisor.

Adversarial reviews used Claude Opus 5.6 at high reasoning on the component diffs and integration resolution. The DPoP
profile remains an internal experiment. Production activation depends on its HTTP contract, authenticated routing,
durable eligibility-loss evidence, storage compatibility and client verification.

### Linux guest and recovery checkpoint on 26 December 2026

Separate disposable ARM64 Linux guests ran native daemons, pinned mutual-TLS replication and an unchanged SCIM Gateway
6.3.2 provider. The first build used `53544eb1`; the recovery extension used `04c55521`. Only the guest source archive
changed the target level to 1.14. The repository target remains 1.13. Rust's `stable` toolchain resolved to 1.101.0 in
the Linux builder. Both guests ran on one Mac, and the provider shared guest B. This proves separate operating-system
instances and an external-to-A fence, not independent physical hardware or provider availability after B fails.

- **Handover.** Normal drain moved provisioning from A to B with an update to the original provider ID. Five interrupted
  create runs covered retained and removed eligibility, with and without an outstanding intent observed on B. Every run
  had one original create from A and no duplicate User. B's provider lookup preceded release of A's held accepted
  request. Both eligibility-loss cases suspended the original ID. The cases without an observed outstanding intent
  retained directory/rule history; absence of all private attempt records was not established.
- **Restore.** A cold database and matching activation-sidecar copy were marked restored offline. A whole-guest reboot
  changed its boot identity and automatically started its daemon inactive. Reopening the external provider fence
  produced no A requests. Rejoining replication made A observe B's designation.
- **Recovery API.** Missing or false attestations failed. Changed inventory and qualification invalidated a review
  without changing its destination revision. Accepting exact current evidence cleared the global hold and allowed a
  fresh eligible User to be created once. Ownership still passed through the ordinary reconciliation checks.
- **Actual browser.** Chromium used the built `server/ui` client and real cookie authentication against B. A separate
  loopback TLS frontend served static assets and forwarded API requests with browser security headers unchanged. Denied
  authority returned 404 with unchanged state; a stale review returned 409; revoking the real server session returned
  401. Fresh review and keyboard attestations completed recovery. An independently seeded matching resource with no
  create history retained its original ID and stayed held, while a different eligible assignment created exactly once.
  Mobile width, focus behavior and automated accessibility checks passed. Natural session expiration was not tested.

The frontend topology does not demonstrate production packaging or DCR issuer availability. Synthetic credentials and
keys remain outside review artifacts. These observations complement the earlier Stalwart-specific evidence; SCIM Gateway
results do not establish Stalwart behavior. Maintainer schema/security review and the remaining release gates still
apply.

### Proposed writer coordination contract for profile admission

**Profiles only.** DCR follows the
[multi-master availability requirement](https://github.com/andrewreid/kanidm/blob/60a8f5af773c21c74870a78dae4627ce6ebd3f3f/book/src/developers/designs/oauth2_dynamic_registration.md#multi-master-release-requirements) independently.
The following proposal still requires review before changing deployment configuration or the replication protocol. The
local replication configuration lists pull relationships. It can omit writers that communicate through another server.
Replication ranges include past writers and cannot prove that a new writer has joined. Neither constitutes a complete
writer list.

Require an operator-managed list of every replica accepting relevant writes, with a common membership generation. Bind
each authenticated participant to a domain, writer identity and installation. An unlisted replica or restored copy must
remain fenced. Adding a writer requires the old and new sets to agree before it accepts writes. Exclude removed writers
and copies before reopening admission. Reconcile outstanding decisions and verify the departing writer drained. If its
final changes cannot be recovered, require operator review of missing eligibility changes and revalidate pending
admissions. Never infer retirement from unreachability. Changing profile participants cannot itself revoke dynamic
grants.

For final profile admission, require agreement from **all** relevant writers. A majority cannot see a membership change
accepted on an isolated writer. The proposal adds no separate running service.

| Failure window                             | Behaviour                                                                                                                                                                                                                                            |
| ------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Before any writer promises exclusion       | If a writer cannot participate, leave admission pending. Ordinary directory changes and authorised revocations can still commit.                                                                                                                     |
| After a writer promises exclusion          | Keep conflicting writes fenced until the outcome is known, including affected person, group, delegation, policy and review changes. A coordinator outage can delay a group removal. Unrelated operations and independent SCIM destinations continue. |
| Urgent membership removal during exclusion | Durably record the authorised request separately, deny the affected access locally and refuse conflicting admissions. Report **pending**, never global completion. If the intent cannot be saved, report failure.                                    |

Resolve the prior decision first. Apply pending removals before reopening affected admissions. Re-evaluate grants
affected by a membership removal through the ordinary eligibility path. This proposal must never delay a direct OAuth
grant revocation or unrelated directory work.

Use authenticated server-to-server communication. Reconcile prior changes and durably exclude conflicting writes through
the decision. Bind responses to the membership generation, operation and exact state. No timeout, restart or operator
retry releases an uncertain promise. Keep network waits outside database transactions.

Implement the [membership evidence requirement](scim_outbound.md#membership-evidence-for-activation) in the server
activation path shared by every client. Inspect the dependencies before taking exclusion where possible and recheck them
with current authority and the exact request in the activation transaction. Include transitive positive and negative
dependencies and potential paths missing from the current view. Keep an affected request pending when proof is
incomplete and show a generic reason only to authorised viewers. An unrelated rule leaves the normal activation checks
available. Ordinary group evaluation and independent SCIM and DCR continue under their existing contracts.

Use the same writer acknowledgement, ordering and revalidation steps for direct profile assignments and
approval-controlled admissions from the first activation attempt. Take a fresh ordered cut and obtain fresh writer
acknowledgements on each new attempt after a hold, even for an unchanged revision. Use a fresh local transaction on a
standalone server. For a revised request, obtain any fresh approvals required by the current mode.

For a failed final recheck under exclusion, establish that the attempt has no prior outcome before recording durable
non-admission. Reconcile and release through the normal terminal protocol and leave the request pending. Recover any
uncertain outcome before making a new decision. Exact recovery remains bound to the original attempt.

**Enrollment implementation constraints.** Keep the operator's explicit complete roster separate from the sparse
replication pull map. Bind its exact normalized contents and generation to a backend-owned local installation record.
Local `Bound` status grants neither coordination permission nor `Ordering`. A local binding mismatch by itself does not
stop ordinary authentication or SCIM. It never releases an existing uncertain promise or its conflicting-write fence.
There is no automatic enrollment or repair at startup. The first stage rejects post-enrollment roster or rebinding
changes; one-way invalidation remains permitted.

**Local implementation checkpoint.** The complete-roster types, backend binding and three offline daemon commands are
normally compiled at `fa5e843b`; the scoped promise remains `cfg(test)`. Full refresh, server/domain identity
replacement and changed key handles invalidate the binding in their owning transaction. Logical restore requires a
separately committed invalidation before destructive replacement, including the node's own backup, and rechecks that
preparation. The test-only promise guards retain unresolved evidence and refuse destructive replacement. Marking an
enrolled copy restored preserves that evidence even when optional identity metadata is unreadable. `NeedsReenrollment`
is terminal; recovery and roster transition remain later operations.

The offline commands `database enroll-profile-coordination`, `database mark-profile-coordination-restored` and
`database profile-coordination-status` use the existing database owner and exclusive daemon lock. They generate no
identity or credentials and start no listeners or telemetry exporter. Inspection returns local status and the observed
stored domain/writer UUIDs and existing public replication certificate, never private key material. Mutations return
status only. The local record and marker do not enter logical backups or replication. Older-binary restores, intact
physical copies and complete metadata rollback still require the operator isolation procedure. See the
[profile checkpoint](https://github.com/andrewreid/kanidm/blob/60a8f5af773c21c74870a78dae4627ce6ebd3f3f/book/src/developers/designs/person_profiles_rollout.md#local-enrollment-checkpoint) for the implementation boundary. No local
binding supplies all-writer agreement, a public profile API or activation authority.

On independent hosts test membership changes, a missing writer, concurrent decisions, interrupted commit, lost response
and restart. Request membership removal during a held promise, lose the coordinator, then verify local denial, pending
status and final removal before the next admission. Separately verify that a direct OAuth grant revocation commits
locally without waiting for the promise. Lose a writer with an unreplicated removal. Verify unrelated provisioning still
progresses. Require reviewed recovery procedures before release.

### Four-track regression checks

- **SCIM.** `generic_user_names_are_independent_of_contact_emails` distinguishes a true login conflict from a matching
  contact address. A display change preserves the contact on the provider. `routing_alias_reserves_a_login`, originally
  `stalwart_alias_reserves_a_login`, covers the managed routing collision. Both use the local fixture. Compare the
  [independent provider evidence](#disposable-provider-evidence-on-26-december-2026).
  `published_names_set_primary_only_at_creation` covers a group rule, missing surname, collision with a suspended login,
  confirmed creation and a later name change with the original link. The browser fixture checks preview, confirmation
  and the saved template in `server/ui/e2e/mock/provisioning.spec.ts`. The `enable_after_` cases in `operations.rs`
  verify [credential recovery](scim_outbound.md#destination-credentials) after a person is purged. Two saved suspensions
  reached the fixture without another create. Missing evidence, evidence for a different rule and a hidden live person
  prevented recovery.
- **DCR.** `browser_same_label_grants` follows two same-label registrations from separate browser transactions to
  pending grants and reverse-order exchange. The grant IDs matched introspection and the person's session list. The
  [replica inventory test](https://github.com/andrewreid/kanidm/blob/60a8f5af773c21c74870a78dae4627ce6ebd3f3f/book/src/developers/designs/oauth2_dynamic_registration.md#rotation-and-replication) also demonstrated a stale pending
  approval during ordinary replication lag. The separate
  [Chromium rehearsal](https://github.com/andrewreid/kanidm/blob/60a8f5af773c21c74870a78dae4627ce6ebd3f3f/book/src/developers/designs/oauth2_dynamic_registration.md#disposable-browser-rehearsal) covered consent, denial, revocation
  and continued access for the other installation and the manual client on one experimental server.
- **Profiles.** The [refresh tests](https://github.com/andrewreid/kanidm/blob/60a8f5af773c21c74870a78dae4627ce6ebd3f3f/book/src/developers/designs/person_profiles_rollout.md#current-boundary) cover 1.13 rejection and rollback plus
  successful guarded 1.14 refresh, ownership checks and subsequent incremental replication.
- **Stalwart.** The fixture and live `live_suspended_primary_cannot_be_an_alias` check cover a suspended account with
  the original login. The [administrator rename experiment](#disposable-provider-evidence-on-26-december-2026) shows why
  this does not establish permanent reservation. The provider test README includes the operator checklist.

### Coordination with the browser authorisation work

The merge at `c6b0c5bf` integrates `stage3-oauth2` through `5b530ec7` on top of `27dba4bc`. It resolves all six
conflicts. Downstream squashed that work into `2fc49778` with an identical tree. Merge `e95a4820` records that ancestry
without changing the resolved files. Standard and dynamic consent steps carry the account UUID and SPN. Application
checks are repeated for manual decisions. Dynamic grants stay bound to their individual registration and transaction.
Cancellation retains the registered query and state. An interrupted account switch cannot silently choose another
session.

Use the same transaction API as the new sign-in-to-an-application flow. A dynamic client needs a distinct consent step
showing the configured service, unverified client label, account, effective permissions and background access. Both
approvals and refusals must be bound to that transaction and the current identity. Recheck freshness and eligibility at
the server. The legacy views must refuse this flow. Before enabling it, test the integrated client and server with two
registrations sharing a label, an expired transaction, a changed account, a changed policy and a manual client with
existing consent. Keep this work independent of mailbox access.

### Local verification on 26 December 2026

Use `scim/stage3-integration` for review. It includes the downstream browser API and leaves the release level at 1.13.
The earlier combined workspace at `fa5e843b` passed 1,436 tests with no failures and 17 opt-in cases ignored, plus
formatting, the locked workspace build and Clippy. The complete HTTP integration suite separately passed 205 cases with
15 opt-in provider cases ignored. That HTTP suite is also in the workspace run; these are overlapping results. The
focused library run passed 266 cases, and the daemon process selection passed 11 profile coordination cases plus the
three existing SCIM restore cases. The storage-indirection fix at `08200bde` preserves fixed JSON and CBOR
representations. Dormant proof-binding types and token-endpoint wiring retain the disabled production DCR gate and
schema. Older binaries may discard binding fields, so these results do not authorise mixed-version binding-enabled
writes.

The disabled scoped promise checks authoritative pending SQLite entries before publication and durable commit, including
quarantine and restore. Its refined projection permits unrelated person creation and person membership edits, while
preserving all group inventory, nonmembership attributes, nesting and protected-principal edges and the complete target
group. It preserves SPN values and absence without the plugin's republished change ID. Manifest change IDs still detect
add/remove round trips; derived reverse membership values provide no historical per-edge evidence. Session- or
last-modified-sensitive filters reject prepare. The independent SCIM-source test exercises committed eligibility, not
HTTP provider dispatch. The normally compiled roster, backend enrollment and offline CLI add local installation
bookkeeping only. Internal request discovery reuses current access checks, filters attribute values and exposes exact
revisions and current capabilities. Dormant persisted profile ACPs now cover typed catalogue configuration, person
assignment and static-group policy in the guarded provisional 1.14 migration. They grant no private-record CRUD, field
access or membership management. Existing permissions remain separate prerequisites. No catalogue bootstrap, public
profile API or distributed ordering authority is supplied.

The current integrated checkpoint at `c2888647` builds on the earlier `6996efa0`
[HTTP and pinned relay checkpoint](https://github.com/andrewreid/kanidm/blob/60a8f5af773c21c74870a78dae4627ce6ebd3f3f/book/src/developers/designs/oauth2_dynamic_availability.md#dormant-http-and-pinned-relay-checkpoint). The token
actor performs read-only full preflight checks without reserving a proof, drops its transaction before network work and
sends one consuming request over the same exact-leaf TLS connection as authenticated metadata. The local receiver
revalidates the actual domain, server and approval-process identity and executes the ordinary public validator. Separate
ALPN and wire version 2 bound frames at 64 KiB. The explicit `oauth2_relay.peers` directory replaces the earlier
`MutualPull` adapter. Omission or an empty list disables relay with no fallback to replication roles. TLS trust, narrow
relay permission and entry-read permission remain independent, with separate exact leaf checks. The
[deployment guide](https://github.com/andrewreid/kanidm/blob/60a8f5af773c21c74870a78dae4627ce6ebd3f3f/book/src/repl/deployment.md#explicit-public-oauth-relay-peers-downstream-development) describes startup
validation, bounded peers and the existing listener and certificate. SIGHUP reuses the validated startup snapshot;
changing peers or remote pins requires restart. Revoking both permissions requires removing the leaf from both sections
where applicable and restarting the receivers that trusted it. Already authorised work cannot be retracted.

Sparse or one-way entry replication still needs directed state propagation from every relevant writer. Relay separately
needs direct reachability from an ingress to every possible approval or nonce owner, with reciprocal relay permission
and without intermediate forwarding. Peer candidates supply neither a complete writer roster nor a quorum; unrelated
offline candidates do not require majority agreement. Profile coordination grants no relay authority. Supervisor
fixtures exercise a one-way entry replication ring, absent/empty relay despite replication roles, independent
relay/data/dual-role permissions, and SIGHUP retaining the file snapshot while restart applies removal.

Synthetic two- and three-node tests now cover positive bound exchange through the real HTTP router and pinned TLS,
refresh with the approving node still configured but unreachable, duplicate signed proofs at separate HTTP ingresses,
wrong-key and scope denials without dispatch, committed lost responses and post-write ambiguity without fallback. Ten
silent metadata peers do not block a healthy owner. A private success exceeding the 32 KiB JSON response limit rolls
back before commit while its proof remains spent; a fresh proof succeeds after reducing the actual OIDC name claim.
Ordinary local HTTP retains its uncapped response. Lifetime, server-identity, target, protocol and configuration
withdrawal negatives remain distinct from physical host recovery. These fixtures use in-process services and loopback
network connections.

The normal backend now writes a node-local DCR hold atomically with every full content replacement, including a fresh
join. Normal restart leaves it unchanged; malformed metadata remains invalid and preserved. Supported dynamic serving,
including registration, authorisation, permit, token issuance, introspection and UserInfo, returns temporary errors
mapped to HTTP 503 while held or unreadable. Unsupported registration keeps its 404. Containment, durable loss
observation, manual clients and stable issuer discovery remain available. Offline status, copy marking and exact-UUID
release now use the separately attested [recovery procedure](https://github.com/andrewreid/kanidm/blob/60a8f5af773c21c74870a78dae4627ce6ebd3f3f/book/src/developers/designs/oauth2_dynamic_registration.md#local-restore-recovery). An
intact physical or VM copy can roll back the hold and receipt themselves. Operator isolation and reconciliation remain
required. See the [restore serving boundary](https://github.com/andrewreid/kanidm/blob/60a8f5af773c21c74870a78dae4627ce6ebd3f3f/book/src/developers/designs/oauth2_dynamic_availability.md#local-restore-serving-hold).

Normal constructors retain a default-false DCR capability even with the same backend and draft schema. Synthetic tests
must opt in explicitly and reset fixture import holds explicitly; neither helper supplies production recovery authority.
Pending codes retain their approving `IdmServer` lifetime binding. Established bound refresh survives a normal service
restart, but no physical-client, mixed-version storage or full-copy detection evidence authorises activation.

The integrated [disabled abort lifecycle proof](https://github.com/andrewreid/kanidm/blob/60a8f5af773c21c74870a78dae4627ce6ebd3f3f/book/src/developers/designs/person_profiles_rollout.md#disabled-abort-lifecycle-proof) (P1) adds
persistent Closing, captured replay, Prepared and exact Abort/release evidence to the library experiment. Normal builds
recognise retained metadata and preserve its fences, but creation and transitions remain test-only. It has no commit
branch, activation proof, production creator, HTTP/CLI transition or transport adapter. Permanent-origin recovery,
authenticated profile transport and urgent membership removal remain separate gates; the relay supplies none of them.

At `c2888647`, the integrated tree passed `cargo fmt --all -- --check`, 311 focused library tests, 124 core tests and 23
selected daemon CLI cases: eight DCR recovery, one relay configuration, eleven profile coordination and three SCIM
restore. The locked workspace build and normal workspace Clippy passed. The complete workspace test run passed 1,555
tests with no failures and 17 opt-in cases ignored, including the 205-test HTTP integration suite with 15 opt-in cases
ignored. These focused, CLI and HTTP selections overlap the workspace results and must not be added to its total.
Evidence is recorded in `service-wave/explicit-relay-recovery-integrated-*.log` in the isolated review workspace; these
are integrated-tree results, separate from component-branch checks. The earlier `fa5e843b` results do not cover this
checkpoint. Release, schema, DCR and profile activation gates remain closed, and the target remains 1.13.

The recovery client at `5909cca2` passed type checking, lint, 463 unit tests and 11 focused browser fixture cases after
correcting its ownership wording. Compare the separate
[Linux recovery proof](#linux-guest-and-recovery-checkpoint-on-26-december-2026) for actual API/browser behavior.

The earlier snapshots below record the scope of checks before the final browser merge.

| Scope                                                                                                        | Tested revision                  | Results on macOS                                                                                                                                                                                                                            |
| ------------------------------------------------------------------------------------------------------------ | -------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `scim/wave5-integration` with downstream `4c62954a`                                                          | `b87fa7f3`                       | Workspace build and Clippy passed. The workspace test run passed 1,195 tests and skipped 13 opt-in cases. UI type checking and lint passed, with 241 unit tests, 164 mocked browser tests and 14 browser tests against a disposable daemon. |
| `scim/stage3-integration` with browser work through `b95bf9c3` and its local cancellation and redirect fixes | `87bf703b`                       | Clippy, 83 OAuth2 library tests, 18 selected HTTP tests and 20 browser tests against a disposable daemon passed. Before the cancellation follow-up, 363 UI unit tests, 240 mocked browser tests and three selected core tests passed.       |
| Stalwart Enterprise 1.3.2                                                                                    | Separate runs during integration | Nine contract cases, two administrator-assisted cases, the transport case and the writer case passed. Repeating creates exhausted one disposable instance's capacity. The transport and writer cases passed again on a fresh instance.      |

The integrated Rust changes through `f4d80e9d` passed formatting, a locked workspace build, Clippy and the locked
workspace suite on macOS. The suite passed 1,248 tests and skipped 15 opt-in cases. The 16 HTTP authorisation tests also
passed separately. The browser through `36639ad5` passed 369 unit tests and 249 tests with a mock API. After adding the
opt-in DCR test in `e4ba3a8f`, type checking, lint and all 20 standard Chromium cases passed against the 1.13 daemon.
The two opt-in browser tests ran separately on disposable experimental builds.

The local CLI smoke test used separate storage and loopback ports. Login, user and group setup, scope and claim mappings
and credential reset setup passed. The served OpenAPI 3.1 document passed `openapi-spec-validator` with 117 paths and
173 local references. OpenAPI Generator reported 26 unused-model warnings and no errors. Rebuilding the profile metadata
and repeating the checks at `c60f149d62` verified matching server and CLI revisions. Local checks do not cover all
hosted CI platforms.

The multi-master changes through `9279f893` passed the locked workspace build, Clippy and 1,257 workspace tests, with 17
cases skipped. The two subsequent profile test changes passed the 23-test profile suite at `f7a89d8d`. They verify that
both peers observe
[cancellation before resubmission](https://github.com/andrewreid/kanidm/blob/60a8f5af773c21c74870a78dae4627ce6ebd3f3f/book/src/developers/designs/person_profiles_rollout.md#permanent-replacement-of-a-request-owner) and rehearse
[admission under exclusive writer permits](https://github.com/andrewreid/kanidm/blob/60a8f5af773c21c74870a78dae4627ce6ebd3f3f/book/src/developers/designs/person_profiles_rollout.md#ordering-approvals). The opt-in DCR Chromium case
passed twice after the grant writer change at integration revision `bd46bc05` using the experimental single-server
schema. The [Stalwart reservation checks](#disposable-provider-evidence-on-26-december-2026) ran separately and both
failed the deployment requirement.

The next integration wave started at `7302a06a`. The locked workspace tests at `db3022c5` passed 1,277 cases with 17
ignored. The final lock diagnostic and persistence assertions at `fab459ed` passed both `scim_restore` tests,
formatting, the locked workspace build and Clippy for libraries, binaries and examples. Other operating systems,
processes running as different users, external host isolation and live providers were outside these checks.

Adversarial review with Claude Opus 5.6 at high effort covered the component diffs and the proposed coordination
contract. Follow-up checks covered replay before scope validation, recovery before commit and after a lost
acknowledgement, idempotent approvals, lock ownership and preservation of retirement history. These were static reviews.
Maintainer review and independent-host evidence remain required.

### Decisions before release

**Agreed.** Target domain level 1.14 for generic outbound SCIM and private profile storage. Support multi-master
deployments from the first release of each feature, including DCR and profile activation. When the original profile
request owner is permanently retired, an authorised manager explicitly cancels outstanding requests. Require a new
submission and new approvals. A full refresh never delegates that authority.

Hold a profile activation when it depends on unproven derived membership. Support verifiable direct, nested static and
dynamic paths. Preserve ordinary group semantics and keep independent SCIM and DCR on their own release tracks.

### Remaining release gates

1. **SCIM and schema.** Review 1.14 identifiers, permissions, replication and downgrade limits. Keep the current target
   at 1.13 pending review. Upgrade all servers and admin clients before admitting canonical policies. Verify both
   directions of a mixed-version exchange reject incompatible changes and full refreshes without advancing the consumer cursor. On
   independent hosts, fence the prior writer, account for its last in-flight request and reconcile provider ownership
   before permitting new creates. Repeat with an unrelated destination still accepting changes.
2. **Dynamic registration.** Complete the
   [multi-master checks](https://github.com/andrewreid/kanidm/blob/60a8f5af773c21c74870a78dae4627ce6ebd3f3f/book/src/developers/designs/oauth2_dynamic_registration.md#multi-master-release-requirements). Test requests entering
   through either replica, loss of the approving host during exchange and after replication, lost responses, restored
   copies, concurrent revocation and eligibility changes. Verify single-use codes and replay protection for each
   supported client profile. Review DCR schema and compatibility separately. No DCR schema ships with the SCIM
   migration.
3. **Profiles.** Review the source of retirement evidence, final request history and
   [explicit cancellation](scim_outbound.md#activation-across-replicas). Demonstrate exclusion of the retired writer and
   copies. Complete ordered activation across all replicas accepting relevant writes, including durable delivery of the
   outcome, reconciliation and release of exclusions. Pass the
   [membership evidence release tests](scim_outbound.md#membership-evidence-release-tests) on that implementation. A
   timeout or disconnection cannot establish retirement or authorise admission. Complete the authorised administration,
   self-service and review paths in the HTTP API and browser.
4. **Stalwart.** Keep address-based grants disabled under the tested configuration. Verify reservation across all
   administrative paths before the one-account pilot. A provider-specific failure cannot prevent a generic SCIM release.

Track A can ship independently when its own gates pass. Evidence from one replica is useful for component verification
only. Do not ship a standalone-only edition of DCR or profile activation.

### Verification commands

For the HTTP integration tests, preserve the test harness's INFO spans. In a shell inheriting `RUST_LOG=warn` the
tracing subscriber panicked during administrator authentication before the assertions ran. Use
`RUST_LOG=info cargo test --locked -p kanidmd_testkit --test integration_test -- authorise scim_outbound`. Keep
disposable credentials and test logs private.

Start each code change with `cargo fmt --all -- --check` and the smallest applicable locked test selection. For example,
use `cargo test --locked -p kanidmd_lib test_repl_increment_memberof_basic` for the existing membership replication
baseline. Record the new test names and confirm they ran. For integration changes run `cargo build --locked --workspace`
and required CI jobs. Follow the fork's `CONTRIBUTING.md` for maintainer approval, dedicated security review and
recovery evidence. Keep provider verification gaps explicit.
