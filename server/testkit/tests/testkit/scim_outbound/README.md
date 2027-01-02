# Outbound SCIM provider contract

These tests implement stage 1 of the
[outbound SCIM implementation plan](../../../../../book/src/developers/designs/scim_outbound_implementation.md#1-establish-the-provider-contract).
They establish what a writer can know after a failed request, and what it must then do. The contract runner uses an
independent client. Separate tests exercise the exporter.

Use the [independent-host rehearsal](independent_hosts.md) to collect release evidence for writer handover and restore.

The contract is for any SCIM provider. It uses [RFC 7643](https://www.rfc-editor.org/rfc/rfc7643.html),
[RFC 7644](https://www.rfc-editor.org/rfc/rfc7644.html) and HTTP. For a destination with a `contacts` email policy,
verify preservation of existing contact values. The provider can omit `emails` because Kanidm leaves that data
unmanaged.

For `managed_aliases`, verify that the provider derives the primary address from `userName` and treats all other
`emails` as routing aliases. Reads used as routing evidence must return an explicit, complete `emails` array
containing nonblank values. With no aliases, expect `[]` or only the login address. A missing or `null` array
cannot confirm alias removal. An explicitly marked primary must match `userName` case insensitively. Incomplete or
conflicting evidence holds routing-dependent writes. Suspension can proceed for a User whose identity is independently
confirmed. The historical runs below cover the
[non-mail provider](#non-mail-provider) and the [Stalwart pilot](#stalwart).

## Users baseline (PIL-01)

The [PIL-01 baseline](https://github.com/andrewreid/kanidm/wiki/Outbound-SCIM-Campaign-Plan#pil-01) pins
`f9912fc6f95647f84ee379d0e34e0953dcb063f5` (`1.13.0-dev`) at domain level 18 (1.14), patch level 10.
The writer tests check both levels on a freshly migrated database. They use this repository's HTTPS
provider fixture at that revision, in memory and with synthetic accounts. The provider probes use the
independent client in managed-alias and minimal contacts modes.

- [Lifecycle](golden/lifecycle.json) records inventory, both filtered lookups, individual reads,
  create, conditional display-name and combined alias PATCH, and suspension without a validator.
  It also records the holds for a missing validator and a person who qualifies again after suspension.
- [Outcomes](golden/outcomes.json) records every committed attempt outcome class alongside lifecycle
  (`Confirmed`, `NotSent`, `Rejected`, `Uncertain` and `Unverified`). Together the files cover every
  writer hold class. The provider refuses one create, rate-limits another, drops a request and returns an
  unreadable location. Separate cases show a login conflict, a restored destination that needs review,
  and concurrent provider edits that exhaust reconciliation. With no provider `Date`, the writer sends
  no create and reports `Storage(InvalidState)`. This is the observed baseline for missing time evidence.
- [Provider checks](golden/provider.json) record the probe's actual results. In the managed-alias fixture,
  duplicate external IDs are accepted and duplicate logins and routing collisions receive HTTP 409
  `uniqueness`. The minimal contacts fixture returns `Location` without a User or an ETag.

The JSON contains observed wire requests and selected committed assignment fields, including the last
attempt, attempt count and confirmed User. The fixture options and injected faults are scenario inputs.
The checked-in JSON is the expectation for subsequent runs. A provider error body is represented only by
the parsed status and `scimType` where the writer records them. The fixture does not qualify a live provider.

Request targets keep the exact relative path and query. Stable headers include `Accept`, `Cache-Control`,
`Content-Length`, `Content-Type` and `If-Match`. The authenticated bearer and correlation UUID are recorded
as placeholders. Listener and connection headers, including `Host`, are outside this capture. Stored
`endpoint` and `Location` keep their paths after checking that the origin is HTTPS on localhost.
Stored correlation and configuration revision UUIDs become `<uuid>`. The `created`, `provider_time`,
`observed_at`, `started_at` and `retry_at` clocks and report deadlines become `<time>` when present.
The snapshots keep fixed fixture identifiers, logical assignment revisions, fixture ETags and JSON array
order. Object keys are sorted throughout.

Regenerate the JSON explicitly from the repository root. Use a normal run to verify the records and see
a unified diff on mismatch.

```sh
UPDATE_SCIM_USERS_BASELINE=1 cargo test --locked -p kanidmd_testkit --test integration_test scim_outbound::golden
```

The recorded runs used Rust 1.100.1 on arm64 macOS.

| Command | Observed result |
| --- | --- |
| `cargo fmt --all -- --check` | Passed |
| `cargo test --locked -p kanidmd_lib scim_outbound` | 311 passed, 2 ignored |
| `cargo test --locked -p kanidmd_core --lib scim_outbound` | 44 passed |
| `cargo test --locked -p kanidmd_testkit --test integration_test scim_outbound` (twice) | 84 passed per run, including 81 existing and 3 golden tests. 15 ignored per run. Both runs matched the same golden bytes. |
| `cargo test --locked -p kanidmd_lib adfs` | 48 passed |
| `cargo test --locked -p kanidmd_testkit --test integration_test adfs` | 6 passed |
| `cargo clippy --quiet --lib --bins --examples -p kanidmd_testkit` | Passed |
| `cargo clippy --quiet -p kanidmd_testkit --test integration_test` | Four pre-existing lint errors in the ADFS and OAuth2 tests |
| `cargo build --locked --workspace` | Passed |

The existing exporter and ADFS tests reported zero failures. Ignored tests require disposable external
providers. The supplemental test-target lint reports `needless_borrow` in
[`adfs.rs`](../adfs.rs#L763), `cloned_ref_to_slice_refs` in
[`oauth2_sessions.rs`](../oauth2_sessions.rs#L201), and two `needless_borrows_for_generic_args` in
[`oauth2_test.rs`](../oauth2_test.rs#L279). The affected files match the pinned revision.
See [the ADFS test list](golden/adfs-tests.txt) for the names captured at this revision.

## Decision table

The fixture and the disposable [Stalwart instance](#stalwart) demonstrated each row. Live results apply to that
configuration only. A stopped process is simulated by dropping the running operation and reconstructing the writer with
the same persisted records.

| Failure and test                                                | What really happened | What the writer can observe                             | Decision                                  | Live result |
| --------------------------------------------------------------- | -------------------- | ------------------------------------------------------- | ----------------------------------------- | ----------- |
| Connection never established (`connection_refused`)             | 0 Users, then 1      | The request was never sent. Both lookups are empty.     | **Retry** if still eligible, or **hold**  | Passed      |
| Request lost after it was sent (`request_lost`)                 | 0 Users              | The outcome is uncertain. Both lookups are empty.       | **Hold**                                  | Passed      |
| Response lost after commit (`response_lost`)                    | 1 User               | The outcome is uncertain. One match with proven origin. | **Link** the original provider ID         | Passed      |
| Request applied after an empty lookup (`delayed_commit`)        | 0 Users, then 1      | As for a lost request, then as for a lost response.     | **Hold**, then **link** at a later lookup | Passed      |
| Process stopped before recording the result (`process_stopped`) | 1 User               | The persisted intent has an attempt without an outcome. | **Link** the original provider ID         | Passed      |

A lost request and a delayed one look the same to the writer, so it must hold both. The local evidence never resolves a
lost request. That needs an operator, or proof from the provider that an old request can no longer succeed.

### Evidence that is not enough

| Evidence                                                                                                            | Decision                                                                                                                                 |
| ------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------- |
| A page is missing, failed, malformed or inconsistent, isn't a SCIM list, or several pages don't read the same twice | Hold, whatever the other pages contain                                                                                                   |
| Several Users have the `externalId`                                                                                 | Hold                                                                                                                                     |
| Another User has the login                                                                                          | Hold                                                                                                                                     |
| The lookups disagree about the same User                                                                            | Hold, then look again                                                                                                                    |
| A cache answered a lookup, so the response has `Age`                                                                | Hold, then look again. Always send `Cache-Control: no-cache`.                                                                            |
| One User has the `externalId`, without an attempt that explains it                                                  | Hold                                                                                                                                     |
| One User has the `externalId`, without a usable `Date` or creation time                                             | Hold                                                                                                                                     |
| A confirmed User is missing or has a different provider ID                                                          | Hold. Never create a replacement.                                                                                                        |
| The provider refused the request (4xx other than 408 and 429)                                                       | The attempt has ended. Hold until the request changes, or an operator corrects the cause and permits a retry.                            |
| The provider created a User, but only returned a location that can't be read yet                                    | The attempt remains uncertain. Read the location again.                                                                                  |
| The provider limited the rate (429)                                                                                 | The attempt has ended. Hold until `Retry-After` ends, then decide from new lookups. Without that header, the writer needs its own delay. |
| The provider or a gateway failed (5xx), or redirected                                                               | The attempt remains uncertain                                                                                                            |

### Evidence that a writer must persist

Before the first attempt, look up both the `externalId` and the login. Persist all of the following before dispatch:

- The `externalId`, login and other values of the request.
- The provider's `Date` at the later of the two lookups. A User is only linked after an uncertain attempt if its
  `meta.created` is at least two seconds later. Either time can be a whole second that was rounded up or down, so an
  older User can seem to be up to one second newer. Wait three seconds after the lookups before the first attempt. The
  writer's own User is then always late enough.
- The attempt with its correlation ID and login, marked as uncertain. If the desired login changes, resolve this attempt
  with the login that it sent.

After the response, record whether the attempt was never sent, refused, uncertain, or created a User with a given
provider ID. Also persist the location of a User that couldn't be read yet, and when `Retry-After` ends, rounded up.
`Intent` in `decision.rs` has the exact fields. Every failure case restarts from that record alone.

### What a provider must support

SCIM makes many features optional. A missing one must lead to a hold, and never to a guess.

| Feature                                | In the standards                   | Without it                                                                                   |
| -------------------------------------- | ---------------------------------- | -------------------------------------------------------------------------------------------- |
| Filters on `externalId` and `userName` | Optional                           | Hold before the first create                                                                 |
| An error for an unsupported filter     | Required                           | If the filter is ignored, hold as soon as another User is returned                           |
| Storing `externalId`                   | Optional                           | A create is never confirmed. Hold, because a login alone isn't ownership.                    |
| `meta.created`                         | Returned by default                | A lost response is held for an operator                                                      |
| HTTP `Date`                            | Required if the server has a clock | Hold before the first create if either pre-create lookup lacks a usable `Date`.             |
| ETags that work in `If-Match`          | Optional                           | Hold display name and alias edits. Create recovery and suspension can proceed without an ETag. |
| PATCH                                  | Optional                           | Targeted display name edits, alias updates and suspension require PATCH.                      |
| Addresses as logins                    | Specific to the destination        | Use the unrestricted login format and contact data. The managed alias checks apply to email logins. |

`minimal_provider_supports_contract`, `missing_filter_support_is_held` and `missing_external_id_support_is_held`
demonstrate this. An ignored filter isn't noticed while the provider has no Users, but then the first create is safe.
The first test uses a provider that isn't for mail and has no ETags. If a provider without filters must be supported,
then the client could search a complete inventory instead. That isn't part of this contract yet.

### Limits of the proof

A link after a lost response shows that the User is newer than the first lookup and has the expected `externalId` and
login. It doesn't show which client created it.

- **Another client.** SCIM has no attribute that identifies a create request. RFC 7643 makes the provider interpret an
  `externalId` within the client's provisioning domain, so an unrelated client's User should not match. Another client
  in the same provisioning domain could still create the same User after the lookup, and be linked by mistake.
  `independent_create_is_indistinguishable` demonstrates this. The maintainer accepted this limit. Every destination
  therefore requires that Kanidm is the only client in its provisioning domain.
- **Different clocks.** A gateway can set `Date` itself. If its clock is ahead of the provider's, the writer holds. If
  it is behind, slightly older Users also pass. Confirm which server sets it.

### ETags

HTTP requires a strong comparison for `If-Match`, and RFC 7644 includes weak ETags in its examples. A provider can
return ETags and refuse them in updates. Verify that a fresh `ETag` works for conditional display name edits and,
where applicable, alias edits. The writer uses exactly one valid entity tag from the `ETag` header. A
`meta.version` value or wildcard provides insufficient evidence.

## Checks for each deployment

Answer these for each provider before enabling it.

| Question                                                         | Test                                               | Needed to complete the row                                                                                      |
| ---------------------------------------------------------------- | -------------------------------------------------- | --------------------------------------------------------------------------------------------------------------- |
| Are `Date`, `meta.created` and an `ETag` returned?               | `live_provider`                                    | `reports_date`, `reports_created` and `create_returns_etag`. Missing preflight `Date` blocks creates. Missing `meta.created` blocks lost-create recovery. |
| Does the provider or a gateway set `Date`?                       | None                                               | The deployment's configuration, and the difference between the clocks                                           |
| Is Kanidm the only client in its provisioning domain?            | None                                               | How the provider separates clients, and which others can create Users                                           |
| Is a new User in the next lookup?                                | `live_provider`                                    | `read_after_write`, repeated on every node of a cluster                                                         |
| Is `externalId` stored, and is filtering exact?                  | `live_provider`                                    | `stores_external_id`, `external_id_case_sensitive` and `external_id_prefix_matches`. An empty value is unknown. |
| Which duplicate logins, aliases and `externalId`s are refused?   | `live_provider`                                    | Duplicate login and external ID, plus two routing collisions in `managed_aliases`. Record status and `scimType`. `Unknown` proves nothing. |
| Can a complete inventory be read?                                | `live_provider`                                    | `inventory_complete` with several pages, while nothing else changes Users. For managed routing, verify a complete `emails` array for every User, including local accounts. |
| Does an inventory include accounts that SCIM didn't create?      | `live_local_account`                               | `in_inventory` and `has_external_id`                                                                            |
| Does conditional PATCH work with a fresh `ETag`?                  | `live_generic_writer` for display, `live_alias_removal` and `live_alias_admin_edit` for managed aliases | Verify the display update and, for managed aliases, exact removal preserving other edits. The last test waits for an administrator edit. |
| Is an administrator's hold distinguishable from SCIM suspension? | `live_suspension`, then `live_independent_hold`    | `changes` has an attribute that shows the hold, after an administrator suspends the same User in between        |
| Can an old request still be applied, and for how long?           | None                                               | A documented or measured limit. Without it, a lost request needs an operator.                                   |

Some providers have one setting for `active`, whoever changes it. Reactivating a User could then lift an administrator's
hold. `independent_hold_may_be_invisible` demonstrates both possibilities. If only `ETag` or `meta` changed, then the
writer knows that something changed, but not that it was a hold. It must not reactivate the User.

## Running the tests

```bash
cargo test --locked -p kanidmd_testkit --test integration_test scim_outbound
```

The live tests are ignored unless selected. Use only a disposable instance with synthetic data. The tests create Users
and never delete them.

| Variable                      | Value                                                                                                    |
| ----------------------------- | -------------------------------------------------------------------------------------------------------- |
| `SCIM_LIVE_ENDPOINT`          | The approved base URL, such as `https://scim.example.org/scim/v2` or `https://scim.example.org`          |
| `SCIM_LIVE_TOKEN_FILE`        | A file that contains the disposable API key                                                              |
| `SCIM_LIVE_CA_FILE`           | Optional. The PEM certificate of the only CA to trust                                                    |
| `SCIM_LIVE_STAFF_SUFFIX`      | How logins end for the first rule, such as `@example.org`. Include the `@` only if logins are addresses. |
| `SCIM_LIVE_CONSULTING_SUFFIX` | The same for the second rule                                                                             |
| `SCIM_LIVE_EMAIL_MODE`        | The destination's policy for `live_provider`. Defaults to `contacts`, including for email logins. Set `managed_aliases` to probe routing collisions. |
| `SCIM_LIVE_PROVIDER`          | The product, version and relevant configuration, to include in the report                                |
| `SCIM_LIVE_LOCAL_LOGIN`       | For `live_local_account`. An account that was created in the provider, without SCIM                      |
| `SCIM_LIVE_HOLD_FILE`         | For the two hold tests. A path where the first one saves the suspended User                              |

Run the independent contract checks that need no administrator intervention with the following command.

```bash
cargo test --locked -p kanidmd_testkit --test integration_test scim_outbound::live -- --ignored --nocapture --test-threads=1 --skip live_independent_hold --skip live_alias_admin_edit --skip live_suspended_primary --skip live_former_primary
```

Omit checks the provider cannot support using the following flags.

- Without PATCH: `--skip live_suspension --skip live_alias_removal`
- Without ETags, or in `contacts` mode: `--skip live_alias_removal`.

In `contacts` mode, `live_provider` leaves `emails` out of all its create requests. In `managed_aliases` mode,
set `SCIM_LIVE_EMAIL_MODE=managed_aliases` and use real email-shaped synthetic logins under your disposable domains.

If aliases can be changed, run this and add any alias to the User that it reports, within ten minutes:

```bash
cargo test --locked -p kanidmd_testkit --test integration_test live_alias_admin_edit -- --ignored --nocapture
```

Then suspend the User that `live_suspension` reported, in the provider's own administration:

```bash
cargo test --locked -p kanidmd_testkit --test integration_test live_independent_hold -- --ignored --nocapture
```

A failure case prints its report before it fails. "Recovery was not demonstrated" means that the writer held when it
should have linked. Record that result and return it for a release decision.

The API key is only sent to `SCIM_LIVE_ENDPOINT`, and never to a location that could resolve to another path. Reports
contain provider resource IDs, timings, statuses and the synthetic login suffixes, but no credentials, addresses or
names.

For a disposable provider with two enabled mail domains, run the exporter client and writer separately. Both use the
same provider variables. The writer builds fresh directory state and uses a random synthetic person for each case. Only
the proxy and independent verification client use the provider credential.

```bash
cargo test --locked -p kanidmd_testkit --test integration_test live_transport_lost_response_and_suspend -- --ignored
cargo test --locked -p kanidmd_lib live_writer_recovery -- --ignored
```

### Suspended mailbox address ownership

Run the local check and its negative control without provider configuration.

```bash
cargo test --locked -p kanidmd_testkit --test integration_test suspended_primary
```

The fixture suspends Staff and checks that the original login, provider ID and external ID survive. Consulting then adds
a free alias in the Staff domain. Adding Staff's login to Consulting with a fresh `If-Match` must return HTTP 409 with
`scimType` set to `uniqueness`. Both Users and their ETags must remain unchanged after the refusal. The negative control
disables alias uniqueness and verifies that the check detects reuse.

The general live command skips this pilot check. To repeat it on disposable Stalwart, set the provider variables above
with two distinct enabled mail domains in the same tenant, each suffix starting with `@`. Allow room for two new Users.
This check needs conditional PATCH and runs without an administrator edit.

```bash
cargo test --locked -p kanidmd_testkit --test integration_test live_suspended_primary_cannot_be_an_alias -- --ignored --nocapture
```

The fixture alone gives no evidence about a deployment. Even a live pass covers only a suspended User that still has the
login. It leaves reuse after rename or deletion, non-SCIM edits, mail delivery and sign-in untested.

### Former login after an administrator rename

The two ignored checks below test SCIM reassignment after an administrator renames a suspended User outside SCIM. Each
uses two fresh Users, so an accepted alias cannot influence the primary check. Run the local controls first.

```bash
cargo test --locked -p kanidmd_testkit --test integration_test former_primary
```

Use an isolated disposable instance with synthetic data only. Set the same provider variables and two enabled mail
domains as above. Record the build, topology, tenant, permissions and administrative path. Allow inventory reads,
conditional PATCH and four new Users for both checks. Run one command at a time.

```bash
SCIM_LIVE_ADMIN_RENAME=disposable cargo test --locked -p kanidmd_testkit --test integration_test live_former_primary_as_alias -- --ignored --nocapture
SCIM_LIVE_ADMIN_RENAME=disposable cargo test --locked -p kanidmd_testkit --test integration_test live_former_primary_as_login -- --ignored --nocapture
```

Each check first assigns a free address in the Staff domain to Consulting using the operation under test, either adding
an `emails` alias or replacing `userName`. When the test prints the suspended Staff User's ID, use the provider's
administration to prefix its existing login with `renamed-` within ten minutes. Keep the domain and suspension
unchanged. Leave Consulting untouched. If the provider blocks the rename or retains the old name as an alias, record
that behaviour separately and leave it in place. The test cannot establish independent reservation in that case.

The check verifies the rename and the absence of the old address from the Users inventory. It then tries to assign that
address to Consulting with a fresh `If-Match` and reads both Users by the original provider IDs.

- **Denied** requires HTTP 409 `uniqueness`, unchanged snapshots and ETags, a complete, empty login lookup and another
  complete inventory without the address. A conflict with a third User would not demonstrate reservation.
- **Reused** means the suspended User stayed unchanged and the other User now has the address. For a primary, the exact
  login lookup must also identify that User.
- **Inconclusive** includes a gateway failure with unchanged Users. Treat failed setup, a timeout, missing read-back or
  any other failure to demonstrate denial as insufficient evidence.

Only denial passes. The local fixture simulates all three outcomes. Neither these simulations nor a live denial proves
that administrative reassignment, deletion, failover, delivery or sign-in is safe. Keep address-based grants disabled.

#### Disposable result on 26 December 2026

Both checks **failed the reservation requirement** on Stalwart Enterprise 1.3.2, macOS, single-node SQLite with direct
TLS, no tenant and two synthetic SCIM domains. The same disposable principal used the User role plus `scimAccess`,
`sysAccountGet`, `sysAccountCreate` and `sysAccountUpdate` for SCIM and administrative JMAP. The administrator used
`x:Account/set` to change only the local part, preserving the domain and suspension. Each check passed its free-address
control and verified that the former address was absent before reassignment.

| Separate check | Conditional PATCH | Read-back by original IDs                        | Exact login lookup for the old address |
| -------------- | ----------------- | ------------------------------------------------ | -------------------------------------- |
| Alias          | HTTP 200, Reused  | Staff unchanged, Consulting acquired the alias   | Complete, no login match               |
| Primary        | HTTP 200, Reused  | Staff unchanged, Consulting acquired the primary | Complete, matched Consulting           |

A login lookup alone missed the alias. Inspect both accounts and the complete address inventory. Keep both checks
expecting denial when evaluating another configuration. No sign-in or mail delivery was attempted.

## Using the harness elsewhere

- `transport.rs` runs the exporter's own client, `kanidmd_core::scim_outbound`, against the fixture and proxy. It passes
  what that client observes to the same decision rules. The contract runner keeps its own client, so that a mistake in
  one can't hide in both.
- `server/lib/src/server/scim_outbound/tests.rs` runs the exporter's writer against the fixture and proxy, with the real
  storage. It compiles these files from source, because the storage only accepts its draft schema in the unit tests of
  `kanidmd_lib`. `client.rs`, `fixture.rs`, `proxy.rs` and `tls.rs` therefore can't use `kanidmd_core`.
  `tests/process.rs` beside it runs two hosts as separate processes, for handover, crashes and copied hosts.
- `Fixture::credential` and `FaultProxy::credential` give the base URL and token for another client. Trust
  `TestCa::certificate_path`.
- The constants in `mod.rs` use the evaluator's vectors for Sam's assignments. The live checks isolate their own
  synthetic assignments from previous runs.

## Non-mail provider

See the [SCIM Gateway run](scimgateway.md) for non-email logins, independent contact data and recovery over TLS.
Use the writer test below with the disposable provider variables to exercise display edits and suspension while
preserving contact data.

```bash
cargo test --locked -p kanidmd_lib live_generic_writer -- --ignored
```

## Stalwart

On 26 December 2026 the eleven provider checks passed on a disposable Stalwart Enterprise 1.3.2 instance with SQLite,
the internal directory, direct TLS and [SCIM](https://stalw.art/docs/auth/scim/) on two test domains. One client
controlled the test namespace. The two administrative edits used the management API.

- Create returned a User, location, ETag and creation time. The server supplied HTTP dates. Immediate reads succeeded.
  Exact `externalId` filtering was case sensitive and rejected prefix matches. Unsupported filters returned 400. A
  five-page inventory included an account created locally without an external ID.
- **Duplicate external IDs were accepted.** Duplicate logins and collisions between logins and aliases returned 409
  uniqueness errors. Require complete lookups and independent evidence of ownership before linking.
- Conditional alias removal preserved concurrent changes, including the local administrator's alias.
- An independent hold after suspension changed only the ETag and metadata visible through SCIM. Require operator review
  before reinstating a User. A passing test here means the limitation was measured.

The exporter's own HTTP transport also recovered a lost response and verified suspension by reading the User. The writer
with real query transactions and a test-only schema repeated all five failure cases above. It linked the original ID
after interruption, waited for the delayed commit and held an unresolved request without creating another User. After
adding a cross-domain alias the writer removed it and preserved an independently added address. Removing the last Staff
path suspended Staff while Consulting remained active.

Allow enough free accounts for all cases. One repeat on a full lab received HTTP 403 at the account limit. With the
response deliberately discarded, the client held the assignment because it could not establish ownership. The suite uses
a fresh directory per case and leaves synthetic accounts in the provider until teardown.

This run did not establish a maximum lifetime for an outstanding request, cluster consistency, gateway clock behaviour,
exclusivity across clients, replication of the draft schema, a full server restart or a host failover. Repeat the checks
on the target deployment before enabling a destination.

### Pilot decision on login reuse

**Keep address-based OAuth disabled for this configuration.** In a
[separate lab observation](../../../../../book/src/developers/designs/scim_outbound.md#address-reuse), suspension kept
the primary address, but an administrative rename freed it for another account. A separate
[suspended primary test](#suspended-mailbox-address-ownership) passed on a fresh Stalwart Enterprise 1.3.2 instance with
SQLite, direct TLS and two test domains. The free alias succeeded. Assigning the suspended primary to the other account
returned HTTP 409 `uniqueness` and left both account snapshots and ETags unchanged. This only covers an account that
still holds its original login. The [administrator rename checks](#former-login-after-an-administrator-rename) above
record separate live evidence that the former login could be reassigned.

Stalwart's [SCIM mapping](https://stalw.art/docs/auth/scim/mapping/) uses the server's `id` to target a User. The
[OIDC directory](https://stalw.art/docs/auth/directories/oidc/#mapping-tokens-to-accounts) resolves an address. The
pilot specifies `opaqueTokenValidation=introspection`, `claimUsername=username` and no `usernameDomain`. In that
configuration a non-address can fall back to `email`. No documented setting binds sign-in to SCIM `id` or `externalId`.
A previously valid address could therefore select a different inbox after reassignment.

The following checks remain open for the [one-mailbox pilot][pilot]. Use a disposable lab with synthetic accounts.
Record the build, topology, tenant, domains and effective permissions.

1. Verify [SCIM authority](https://stalw.art/docs/auth/scim/provisioning/) with `allowScimProvisioning` on each pilot
   domain. This stops directory synchronisation from writing accounts at sign-in. Withhold `sysAccountDestroy` using the
   [provisioning key's Disable mode](https://stalw.art/docs/auth/scim/configuration/). Verify suspension succeeds and
   deletion is refused. Suspension still needs `sysAccountUpdate`, which also covers changes to `userName` and the
   primary `emails` value.
2. Identify the control that reserves current, former and uncertain logins across suspension, rename, manual deletion
   and failover. [Account recovery](https://stalw.art/docs/storage/deleted-items/) can fail because another account took
   the name, so `archiveDeletedAccountsFor` cannot establish this guarantee.
3. Check SCIM and each [administrative path](https://stalw.art/docs/auth/authorization/permissions/) (WebUI, CLI and
   management API), including tenant and system administrators. Require rejection of reassignment as a primary or alias,
   including [groups, lists and domain aliases](https://stalw.art/docs/email/addresses/). Show that a free address
   works, then record each refusal and unchanged ownership on read-back. Verify login names separately from delivery.
   The default User role includes [`authenticateWithAlias`](https://stalw.art/docs/auth/accounts/user/).

If any path permits reuse or lacks evidence, stop before testing mailbox grants. Record address-based OAuth as
unsupported for that deployment. The exporter tests can proceed independently.

[pilot]: ../../../../../book/src/developers/designs/scim_outbound_implementation.md#client-access-and-directory-work
