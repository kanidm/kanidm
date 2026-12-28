# Outbound SCIM provisioning

> The 1.14 candidate installs outbound SCIM and OAuth2 dynamic registration at domain level 18.
> Each requires its own administrator opt-in. The proposed person-profile workflow remains separate.
> Earlier rehearsals describe the [original extraction](scim_outbound_provenance.md).

Kanidm exports SCIM Users and reconciles them as directory assignments change. Each destination has an address policy
and requires verified provider compatibility. Stalwart is the first mail pilot. Its mail and sign-in results apply to
the tested configuration. A provider limitation can block that deployment without blocking the exporter.

**Design status.** Decisions describe agreed behaviour for the downstream fork. Proposed implementation details and
pilot criteria still need verification. Code references use `andrewreid/kanidm` at `616dea99` (1.13.0-dev). The
[DCR design](oauth2_dynamic_registration.md) owns registration, client identity and grant lifecycle. This document owns
provisioning and mailbox selection. The [implementation plan](scim_outbound_implementation.md) covers both designs.

**Release target.** Level 18 accepts replication only from level 18. Upgrade every replica to a build with the
same schema before enabling either capability. This includes replacing any earlier level-18 test builds.
SCIM works independently of registration and profile assignment.

- **Plan** — [MVP](#stalwart-mvp), [delivery phases](#implementation-plan) and
  [open decisions](#remaining-decisions-and-verification)
- **Directory** — [administration](#provisioning-administration), [destination policy API](#destination-policy-api-handoff),
  [mappings](#attribute-mapping) and
  [profiles](#person-profiles)
- **Operations** — [worker and recovery](#provisioning-architecture), [monitoring](#provisioning-status-and-monitoring)
  and [offboarding](#deprovisioning-and-retention)
- **Stalwart** — [accounts](#stalwart-address-policy), [address reuse](#address-reuse), [clients](#client-pilot) and
  [mailbox selection](#mailbox-selection)

## Stalwart MVP

**Decision.** Provision independent Users for Staff and Consulting from one person from the outset. Start actual mail
access with **one mailbox per person**. Access to a second independent mailbox is a later experiment. Stalwart
administrators own [shared mailboxes](https://stalw.art/docs/auth/accounts/group/) such as Finance, including
membership, send-as rights and removal of access.

### Generic contract and deployment limits

| Concern    | SCIM User exporter                                                                                         | Our Stalwart pilot                                                                                              |
| ---------- | ---------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------- |
| Identity   | Persist the opaque provider `id`. Correlate by assignment `externalId` and verify ownership independently. | Duplicate external IDs were accepted in the lab. Hold ambiguous results.                                        |
| Naming     | Require a unique non-empty `userName`. Configure whether it must be an email address.                     | Render a full address at creation. Fix it thereafter and prohibit reassignment.                                 |
| Addresses  | Configure `emails` as contact data or managed routing aliases.                                             | Use additional addresses as aliases in SCIM-enabled domains in the same tenant.                                 |
| Suspension | Verify the provider's interpretation of `active` before relying on it.                                     | Retain the account, primary and incoming delivery. Require operator review for reinstatement or deletion.       |
| Access     | Provisioning produces links. It issues no sign-in grants.                                                  | Withhold address-based OAuth until every administrative path enforces the [reuse restrictions](#address-reuse). |

[SCIM core schema](https://www.rfc-editor.org/rfc/rfc7643.html#section-3.1) defines resource identity.
[Stalwart mapping](https://stalw.art/docs/auth/scim/mapping/) defines the mail behaviour. Record version, configuration
and results in the [pilot evidence](scim_outbound_implementation.md#disposable-provider-evidence-on-26-december-2026).
If supported configuration cannot meet a requirement, mark that combination unsupported for our deployment. Keep
provider modifications, private SCIM extensions and distributed address transfer out of scope.

| Responsibility                                                                                                                | Owner                                           |
| ----------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------- |
| Who qualifies, which fields may leave the directory and which remote User belongs to each assignment                          | Kanidm outbound SCIM                            |
| Login format, domain limits and optional mailbox cap                                                                          | Kanidm destination policy                       |
| Alias interpretation and suspension semantics                                                                                | Provider configuration and verified behaviour    |
| Delivery, shared mailbox access, local credentials, open sessions, administrative holds, deletion and retention               | Stalwart                                        |
| Client registration, consent, grant inventory, revocation and authenticated introspection                                     | [Kanidm OAuth2](https://github.com/andrewreid/kanidm/blob/60a8f5af773c21c74870a78dae4627ce6ebd3f3f/book/src/developers/designs/oauth2_dynamic_registration.md) |
| [Attribute sets, profiles](#person-profiles), [schema requirements](#directory-wide-mandatory-attributes) and group approvals | Kanidm directory                                |

Deliver the exporter, OAuth2 changes and directory enhancements independently. Ordinary groups and existing attributes
suffice for the first export. DCR remains required for the native discovery flow that uses it. The exporter can
provision both accounts before either has a grant. Keep the person's contact address independent.

### Lessons from Microsoft Entra

Microsoft scopes provisioning to people and groups, maps attributes, matches target objects and retains provider IDs. An
initial pass establishes a watermark for incremental cycles. Re-evaluating scope can preserve existing links.
[Provisioning cycles](https://learn.microsoft.com/en-us/entra/identity/app-provisioning/how-provisioning-works) and
[mapping options](https://learn.microsoft.com/en-us/entra/identity/app-provisioning/customize-application-attributes)

[Stalwart's Entra guide](https://stalw.art/docs/auth/scim/providers/entra-id/) describes a custom enterprise
application. Operators can disable Group export and still use groups to select Users. It also warns that once Entra
stops managing an unassigned user, later deletion in the directory may leave a suspended account in Stalwart.

In the [documented Stalwart setup](https://stalw.art/docs/auth/scim/providers/entra-id/), Entra sends a full address in
`userName`, additional addresses in `emails`, a stable `externalId`, a display name and the `active` flag. The connector
normally runs incremental cycles roughly every 40 minutes. This timing describes that integration. Kanidm retains its
own [schedule](#reconciliation-schedule).

The pilot adapts this model in four ways.

- Preserve Kanidm's effective membership, including nesting. Entra's group assignment covers immediate members.
  [Microsoft scoping rules](https://learn.microsoft.com/en-us/entra/identity/app-provisioning/how-provisioning-works)
- Keep the link through full scans, suspension and loss of scope. This greenfield deployment needs no adoption by
  matching a mutable login. A single destination can run several account rules under one writer. One User per qualifying
  rule is our extension to the documented matching model.
- Use committed changes and periodic reconciliation. A replica's local progress cannot establish that every other
  replica has delivered every change. Verify writer authority and recover uncertain operations on handover.
- Keep mappings small. Direct values, constants and the existing proposed templates cover the pilot. There is no
  demonstrated need for a general expression language or separate scoping filter engine.

### End-to-end pilot

Use synthetic accounts on disposable instances. Run provisioning and sign-in checks separately.

1. **Provisioning.** Assign Sam to Staff directly and through a group, then add Consulting. Expect two linked Users. Add
   a cross-domain alias to Staff. Remove one Staff path, then the last. Only the last removal suspends Staff. Verify
   continued delivery and unaffected Consulting and Finance membership. Repeat with the writer offline.
2. **First mail deployment.** Use a person with only Staff. Verify the [address restrictions](#address-reuse) before
   enabling address-based access. Test a manually registered client with one issuer, delivery, sending, suspension,
   residual access, operator review and fresh authorisation. Check shared access in Stalwart separately.
3. **Later independent access.** Test separate grants, inboxes, senders and revocation for Staff and Consulting with one
   issuer. A Staff grant must never open Consulting. Failure leaves multiple resource provisioning available without
   claiming multi-account sign-in support.

## Implementation plan

The [implementation plan](scim_outbound_implementation.md) breaks the work into reviewable changes and acceptance tests.
Start with a disposable provider contract test and a read-only assignment evaluator. First demonstrate two independent
Users, safe recovery after a lost response and suspension of only the account that loses its last qualifying path.

The exporter release includes [operator controls](#operator-controls-informed-by-entra), alias ownership,
[writer activation](#writer-activation) and [manual failover](#manual-failover). Prove these independently of client
sign-in. Test routing with a controlled introspection responder, then build manual assignment-bound grants and
authenticated introspection before the native [DCR](https://github.com/andrewreid/kanidm/blob/60a8f5af773c21c74870a78dae4627ce6ebd3f3f/book/src/developers/designs/oauth2_dynamic_registration.md) client pilot. Run the
[directory checks](#mvp-checks-for-profiles-and-approvals) separately.

## Provisioning administration

**Decision.** Use Kanidm's existing access control profiles (ACPs), effective permissions and
[delegated administration](../../accounts/groups.md#delegated-administration). Scope provisioning permissions to the
destination and rule being managed. Explicitly control which groups and attributes may determine assignment, mail
routing or disclosure of directory data to that destination.

| Operation                                                           | Authority to check                                                                                                                           |
| ------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------- |
| Configure a destination, change its writer or rotate its credential | Check the relevant destination permission for each operation. Viewing status shows the address, and grants no access to secrets.             |
| Define rules, approve their sources or assign people directly       | Check the specific configuration or assignment permission. An assignment operator cannot expand the permitted sources or rewrite a template. |
| Manage membership or edit a person                                  | Preserve existing group delegation, approval requirements and attribute permissions. These grant no permission to configure provisioning.    |
| View status, explain or reconcile                                   | Check status and source visibility for explanations. Require separate retry authority for reconciliation.                                    |

#### Who can manage outbound SCIM

At domain level 1.14, the built-in group `idm_scim_admins` holds every destination permission. No other group has any of
them. Its members can:

- create, rename and pause destinations, and turn on or recover those with rules whose people and groups they can see
- change the address and the access token of a destination, and choose the server that sends the changes
- create, change, approve and retire rules, which decide who gets an account and which data leaves the directory
- see the address and the status of destinations, and the status of accounts of people whom they can see, but never a
  saved token

Treat membership as a high privilege. A member who changes the address of a destination decides where the data of its
people goes. The group is in `idm_high_privilege`, like other groups for administrators.

`system_admins` is the only member by default, so the `admin` account can manage destinations. By default only
`system_admins` can add or remove members. `idm_admins` is not a member and can't add itself. To let `idm_admins` manage
outbound SCIM, add it as `admin`:

```bash
kanidm group add-members idm_scim_admins idm_admins --name admin
```

Other groups and single accounts are added in the same way. Everybody in an added group gets these rights, so whoever
can change that group's members then also decides who has them.

Don't add a group that a rule uses. Everybody and every group in `idm_scim_admins` has high privilege, and a rule can't
use people or groups with high privilege. New accounts and updates from that rule would be held. Use a separate group
for the administrators.

**A member also needs a role that can see people and groups.** Membership of `idm_scim_admins` makes none of them
visible, and a rule only accepts people and groups that the member can see. The default `admin` account can't see
people. It can set up a destination, but can't add a person to a rule. Before setting up rules, do one of the following:

- Add `idm_admins` to `idm_scim_admins`. The `idm_admin` account can then do all of it.
- Add a person or group that already has a role such as `idm_people_admins` or `idm_group_admins`. The first can see
  people, and the second can see groups. A rule for the members of a group needs both.

Rules depend on the continued access of those who approved them. If they leave `idm_scim_admins`, new accounts and
updates that need their approval are held until another member approves the rules again, or until they are a member
again.

To separate these duties further, change the receivers of the outbound SCIM access control profiles. As with other
built-in groups and profiles, a migration that sets them again restores the default receivers and adds `system_admins`
to the group again. It keeps the members that were added. Check both after an upgrade.

Two points matter when a domain is raised to level 1.14:

- An existing entry with the name `idm_scim_admins` prevents it. Nothing changes, and it works once that entry has
  another name.
- With several replicas, wait until all of them have the new level and have replicated before you change the members.
  Each replica creates the group, and only the members of the one that was created first are kept.

### Destination policy API handoff

#### Navigation and destination catalog

Use `scim_outbound.view || scim_outbound.create` from `GET /v1/self/_administration` to show the provisioning
navigation entry. The response includes `"scim_outbound": {"view": true, "create": false}` for a caller who can
view an existing destination and lacks create authority. This is the same `EntryTypeAccess` shape as other
administration sections. It replaces the experimental session hint for provisioning navigation. The API still checks
access on every request. Both flags are false when the SCIM schema is dormant.

`GET /v1/scim_outbound` accepts an authenticated user session. It returns only live destinations whose UUID and
status the caller can read. An authorised caller with no matches receives `{"destinations":[]}`. A dormant schema
returns HTTP 404. An example response with one visible destination follows.

```json
{
  "destinations": [
    {
      "destination": "00000000-0000-4000-8000-000000000001",
      "name": "Mail provisioning",
      "revision": "00000000-0000-4000-8000-000000000002",
      "enabled": false,
      "paused": false,
      "endpoint": "https://scim.example.org/scim/v2",
      "designation": null,
      "local_activation": "not_designated",
      "health": {
        "seen_at": null,
        "completed_at": null,
        "held": 0,
        "unresolved": 0,
        "suspension_due_since": null,
        "failure": null,
        "recovery_required": false,
        "drained": false
      }
    }
  ]
}
```

These fields have the same values and visibility as in the status, so a list needs no request for each destination.
`endpoint` is the address that changes are sent to. Everybody who can view the destination gets it, also before they
unlock editing. Changing it needs the rights to configure the destination, manage its credential and choose its writer.
An address can't have user information, a query or a fragment. The server can't recognise a secret in the path, so never
put one there.

#### Creation, names and status

Create a disabled destination with `POST /v1/scim_outbound`. Omit the top-level `destination` for creation. Send
`application/json` through the existing authenticated request path with an active editing session. The example
`command.create` request configures a provider that treats SCIM emails as routing aliases.

```json
{
  "command": {
    "create": {
      "name": "Mail provisioning",
      "endpoint": "https://scim.example.org/scim/v2",
      "policy": {
        "username_format": "email",
        "allowed_domains": ["example.org", "consulting.example.org"],
        "email_mode": "managed_aliases",
        "one_per_person_per_domain": true
      }
    }
  }
}
```

Destination and rule names are optional labels. Where supplied, use a nonblank name of at most 128 characters with
no control characters. Omit `command.create.name` or send `null` to create an unnamed destination. Status and the
catalog use `name: null` for unnamed destinations. Rule names belong to the existing `rules` map keyed by rule UUID.
Use the preview and apply flow to rename a live rule with rule editing authority. A replacement rule can omit its
name or send `null` to clear it. Names leave existing assignment and provider identities intact.

To rename a destination, send the following to `POST /v1/scim_outbound` with configuration authority and the latest
revision. Use `"name": ""` to clear a destination name through `rename_destination`. Create and rule updates reject
an empty name. A successful rename returns `applied.destination` and the new `applied.revision`. A stale revision
returns HTTP 409 with `"invalidstate"`.

```json
{
  "destination": "00000000-0000-4000-8000-000000000001",
  "command": {
    "rename_destination": {
      "revision": "00000000-0000-4000-8000-000000000002",
      "name": "Outbound mail"
    }
  }
}
```

Read the returned `applied.destination` with `POST /v1/scim_outbound/{destination}/_query` and the JSON string
`"status"` as the body. The following response fragment shows the name after the rename and the original policy.

```json
{
  "status": {
    "name": "Outbound mail",
    "revision": "00000000-0000-4000-8000-000000000003",
    "policy": {
      "username_format": "email",
      "allowed_domains": ["consulting.example.org", "example.org"],
      "email_mode": "managed_aliases",
      "one_per_person_per_domain": true
    }
  }
}
```

The status also reports these values.

| Field | Meaning |
| ----- | ------- |
| `last_credential_test` | `null`, or `at` in Unix seconds and `verified`. `verified` is `false` if the provider refused the credential or did not answer. Each server remembers its own last test of the current revision until it restarts. Requires credential authority. |
| `active_people` | The number of people with an active account, as last confirmed by the provider. A person with two accounts counts once. An account that somebody suspended in the application stops counting once the writer has read it, and counts again after somebody activates it there. |
| `active_accounts` | The number of active accounts for each rule UUID. `null` unless the caller can see every source and mapping, as for `rules`. |

Both policy objects have the same four required fields. For an authorised create with the schema available, malformed
JSON or an invalid policy returns HTTP 400 with `"invalidvaluestate"` and leaves the destination uncreated.
`status.policy` is `null` when hidden by the existing visibility checks.

| Field | Values and constraints |
| ----- | ---------------------- |
| `username_format` | `unrestricted` allows non-email logins and requires `allowed_domains: []`, `email_mode: "contacts"` and `one_per_person_per_domain: false`. `email` requires a full email address as the login. |
| `allowed_domains` | Array of DNS domain strings. Match exactly and case insensitively. In `email` with `contacts`, an empty list allows any valid domain. |
| `email_mode` | `contacts` leaves `emails` as independent contact data. Creating a `managed_aliases` destination requires `email` and a nonempty allowlist for primary and alias domains. The provider derives the primary from `userName` and treats the remaining `emails` exclusively as routing aliases. Mixed contact and routing values are unsupported. |
| `one_per_person_per_domain` | Boolean. `true` requires `email` and caps primary logins at one per person per domain within this destination. Aliases do not count toward the cap. |

In `managed_aliases` mode, every User read as routing evidence must include an explicit, complete `emails` array.
Each entry must have a nonblank `value`, and any entry marked primary must match `userName` case insensitively.
A User without aliases may return `[]` or echo only its login address. Omitted or `null` arrays cannot establish
alias absence or confirm a removal. A complete routing inventory requires this evidence for every User, including
accounts managed outside Kanidm. Hold writes that depend on missing or conflicting routing evidence. Suspension can
proceed when the writer independently verifies the linked User's identity. In `contacts` mode, the provider may omit
`emails` because Kanidm leaves contact data unmanaged.

Enable the existing alias editors only when `status.policy?.email_mode === "managed_aliases"` and the active editing
session, effective rule and routing rights, source permissions and retirement checks permit the operation. The server
verifies the same decisions on mutation. The browser reads policy through status and preserves `null` when it is
hidden. After creation, only the [allowed domains](#changing-allowed-domains) of an email login policy can change.
The username format, email mode and per-person cap stay fixed.

The server reads legacy forms in creation requests and stored destination records. `"Generic"` maps to
`unrestricted`, `[]`, `contacts` and `false`. `{"Stalwart":{"domains":[...]}}` maps to `email`, those
domains, `managed_aliases` and `true`. A stored legacy routing policy with an empty allowlist remains readable as
`email` plus `managed_aliases` and permits zero domains. Creation rejects an empty managed-alias allowlist in either
input representation.

When the schema is active and the policy is visible, status emits the canonical object. The browser also normalises
legacy status from an older rehearsal daemon at the API boundary. Older clients that expect the legacy status shape
cannot read the canonical response. Upgrade admin clients and all servers before writing canonical destination
records. Older servers cannot read these stored policies, including when a record reaches them through replication.
The experimental API remains dormant at domain level 1.13.

#### Changing allowed domains

To add a domain at the same provider, first configure it there. In **Provisioning**, open the existing
destination, choose **Connection** and change **Allowed domains**. Keep the current domains and add the
new one. Review the changes before applying them. The destination keeps its UUID, endpoint, credential,
writer designation, rules and account links. Its configuration revision changes.

For example, suppose Staff already provisions `{name|lowercase}@example.org`. To give some people a second
account, allow `consulting.example.org` and then create a Consulting rule with its own group and
`{name|lowercase}@consulting.example.org`. Add only the people who need that account to the group. For a
second address on Staff's existing account, configure a managed alias on Staff instead. Allowing a domain
does not create a rule, grant membership or choose which account a mail client opens. Check the preview
for existing mappings whose output would become eligible.

Send the complete proposed set to `POST /v1/scim_outbound/{destination}/_query` using the current revision.

```json
{
  "preview_allowed_domains": {
    "revision": "00000000-0000-4000-8000-000000000003",
    "allowed_domains": ["example.org", "consulting.example.org"]
  }
}
```

Check `allowed_domains_preview` for the previous and proposed domains, affected assignments and
`blocked_removals`. For each affected assignment, check the issues and alias changes. For example, when
a newly allowed domain unblocks a replacement alias, `possible_alias_removals` counts previously managed
addresses the writer may remove after verifying the provider. In contact mode an empty list permits every
valid email domain. Replacing it with an explicit list restricts logins. Managed aliases require at least
one domain when saving a change.

`blocked_removals` names each domain that has to stay allowed, with the live rules that can make an address in it. A
domain without such a rule is one that an account has or had an address in.

The browser asks for the list first and then shows this preview before the user confirms it. It names each person whose
account changes, with those that would need attention first, and loads long lists ten at a time. For a blocked removal it
names the live rules that use the domain. A preview that the server withholds is reported as such, without a number of
hidden people.

If the server cannot tell what a shorter list would do, it answers `allowed_domains_blocked` with the first of these
reasons that applies, and the browser says what to do about it. Each one follows from the status or from the rules,
which the caller can see.

| Reason | Meaning |
|--------|---------|
| `not_designated` | No server is designated to send the changes. |
| `recovery_required` | An earlier writer may have sent something that the records don't show. |
| `{"unlinked_accounts": 2}` | The provider has Users that no assignment is linked to. |
| `incomplete_addresses` | The provider doesn't say which addresses each User has. |
| `designated_elsewhere` | Another server is designated, and its work isn't recorded as drained. |
| `{"dynamic_domains": ["…"]}` | A first list can't include every domain that these rules make from a person's values. |

An old revision still gets `409`, and a caller who may not see everybody involved gets `403`. Applying a review that
could no longer be made gets `409`. Another preview then gives the reason.

A removal cannot invalidate a live rule, even when its source group is empty. Linked accounts and retained
address claims can block removal after a rule is retired. A [settled deletion](#deletion-at-the-provider-after-suspension)
still retains the login reservation. Removing a domain is never a way to suspend accounts or release addresses.

The addresses of a deleted person never block a removal, because nobody can see whom they belonged to. They stay
reserved, also if the domain is removed and added again, and an outstanding suspension is still sent. If somebody else
would get such an address, the preview says that it is reserved, as `enable_preview` does. That doesn't depend on
whether the domain is allowed. If the person is restored and their rule still gives them an address in a domain that
was removed, their account needs attention until the domain is added again.

Widening the allowlist works before writer designation. To restrict it, designate a writer first, even
for a new destination. Preview and apply on that replica. A matching recorded drain of the current writer
also permits review on another replica. Resolve outstanding recovery, unknown provider accounts or incomplete routing evidence
before tightening the list. A template that constructs the domain from a person attribute can still use
a removed domain even when nobody currently qualifies. Use a fixed domain before changing such a rule
from unrestricted contacts to a finite list.

For an approved, unblocked change, post the destination UUID and `command.apply_allowed_domains.review` to
`POST /v1/scim_outbound`. Echo the full preview object unchanged, including its opaque evidence. The server checks
configuration and routing authority, checks the revision and recomputes the impact in the write transaction. If the
review is stale, refresh and review again. The preview uses the local directory and the writer's last committed provider
evidence. Wait for replication after configuration changes or failover and avoid concurrent edits on different replicas.
Pausing the destination can end an in-flight pass before it records its observations.

After someone edits addresses at the provider, reconcile and check the destination's last completed pass. An inventory
or recovery review can identify work for follow-up. The writer records changed addresses after verifying the linked User
and receiving usable address data. A pass with only policy holds can skip inventory, and a failed linked read leaves the
previously recorded addresses in place. If the writer could not verify the change, check the linked User's login and
aliases in the provider's account administration before tightening. The writer still checks provider state before
provisioning.

#### Assignment review and details

Send `application/json` to `POST /v1/scim_outbound/{destination}/_query`. This
example previews a named rule with an existing group source and a
[managed alias](#managed-aliases-based-on-a-person-uuid) for every account
holder. It keeps the current loss threshold. Supply the latest revision and
full replacement rule objects. The destination must allow both domains in
`managed_aliases` mode.

```json
{
  "preview": {
    "revision": "00000000-0000-4000-8000-000000000003",
    "rules": {
      "00000000-0000-4000-8000-000000000004": {
        "name": "Staff",
        "sources": [{"Group": "00000000-0000-4000-8000-000000000005"}],
        "primary": {"Template": "{name|lowercase}@example.org"},
        "display_name": true,
        "aliases": {
          "00000000-0000-4000-8000-000000000006": {
            "value": {"Template": "{uuid}@aliases.example.org"},
            "required": false,
            "sources": null
          }
        },
        "retired": false
      }
    },
    "loss_threshold": null
  }
}
```

The reply uses `impact.review` and `impact.confirmation_required`. The review lists newly qualified assignments in
`additions` and assignments losing their last qualifying path in `losses`. Both arrays contain
`{assignment, person, rule}` UUID objects.

The existing apply command takes the exact preview `review` as `command.apply.confirmation` when confirmation is
required. Keep the same `command.apply.proposal`. The server recomputes additions and losses under current access and
rejects stale confirmations with HTTP 409 and `"invalidstate"`. Only losses count toward confirmation, measured
against the previous threshold.

Send the JSON string `"preview_enable"` to return `enable_preview` with `revision` and `accounts`. Each row has the
same three UUIDs plus an `issues` array. It covers qualified assignments without a confirmed link, including
unresolved creates, and makes no provider requests. Enable preview requires an active editing session,
configuration authority and saved rule and source access. For each qualifying assignment, the server checks the
person's visibility and the attributes used by that assignment's rule. A nonempty preview also requires the same
access for each live historical claimant and the rule under which they hold a claim, even when no claims collide.
Insufficient access returns `{"enable_preview":null}` where the caller can read the destination. An unlinked
candidate with unknown eligibility also withholds the preview. If the person is unknown and an authoritative
directory lookup proves removal, such as after purge, the preview omits that person and still checks their opaque
reservations for conflicts. The preview is advisory. The actual enable command checks the revision, generation
and writer activation separately.

Send the JSON string `"details"` to return `details` with the current `revision` and four sections. `{"details":null}`
means that the rules, or something that they use, cannot be disclosed. `rules` in the status is null then too. Each
section has its own access checks, so what one of them withholds does not affect the others.

- `outstanding` has assignment UUID references, and `pending_suspensions` has the same with a nullable Unix timestamp
  `due_since`. Both are null unless the caller sees the scope and mapped attributes of every person in them. A
  configuration administrator can read confirmed removal history after authoritative absence of the person is
  established.
- `unresolved` rows have an opaque string `provider_id`, a UUIDv5 `external_id` in the format used for assignment IDs
  and nullable `active` state. This needs configuration authority, visibility of every row and an unlocked session.
  Keep provider identifiers out of application logs.
- `held` says who the number of held accounts in the status is about.

`held` is one of these:

- `{"listed":{"accounts":[…],"hidden":2}}` has every held account that the caller may identify, and the number of the
  others. The caller may identify a person if they see that person's class, UUID, memberships and validity. Less is not
  enough, because having an account can already tell that somebody is in the group of a rule. Nothing else is disclosed
  about the others, not even their assignment IDs. An account that belongs to nobody in the directory has null for
  `person` and `rule`, and needs configuration authority. It only has an assignment ID after a confirmed removal,
  because somebody who knows the earlier UUID could match it. Rows without an assignment ID come last, as their place
  would narrow it down. A locked session shows the same as an unlocked one, except that a rule with a deleted source is
  only visible while the session is unlocked, and `details` is null until then.
- `"not_reported"` means that the writer has not reported since the configuration changed, or that its report does not
  match the count.
- `"too_many"` means that the writer only recorded the count. It records up to 2,048 held accounts.

`reason` of a held account says why it waits: `issues`, `pending_reinstatement` and `failed_attempt`, which is
`"unknown"` or `{"refused":409}` with the HTTP status of the provider's answer to the last request. It never has the
text of an answer. The server computes the reasons of all accounts in one evaluation of the directory and the saved
records, and makes no provider requests. All three can be empty if only the provider shows what is wrong. `reason` is
null unless the caller sees the scope and mapped attributes of that person, every source of the rules, and everybody
whose saved claims take part in the evaluation. It never mentions a conflict with somebody whom the caller can't see.
`UnverifiedOwnership` from an unlinked User has the same checks as that row of `unresolved`, including the assignments
that are linked to its `provider_id`.

The records keep the last state of a User that was deleted at the provider, which can be suspended. The writer's report
therefore also has the held assignments whose linked User is missing. They have the issue `MissingLinkedUser` and never
`pending_reinstatement`, because there is nothing to turn back on. This is an optional field of the saved health record,
so the format stays the same. The writer only reports it after a pass with a complete inventory and no failed reads,
because nothing else shows that the other Users still exist. A retry or a finished recovery drops it until the next such
pass. A report without it, also from an earlier version or with too many entries, does not show whether the User exists.
Both are left out then. An earlier version ignores the field, and drops it when it saves its own report.

`held` and `unresolved` require saved evidence for the current revision and the matching health count. Replicated writer
evidence has a separate 64 KiB budget for each section. An incomplete inventory also withholds unlinked detail. An empty
list means the section has zero entries. The server only searches the directory for the people of a list after these
checks and those of its section, and decides with one search what the caller sees of all of them.

```json
{
  "details": {
    "revision": "00000000-0000-4000-8000-000000000003",
    "outstanding": [],
    "pending_suspensions": [],
    "held": {
      "listed": {
        "accounts": [
          {
            "assignment": "00000000-0000-5000-8000-000000000004",
            "person": "00000000-0000-4000-8000-000000000005",
            "rule": "00000000-0000-4000-8000-000000000006",
            "reason": {
              "issues": [],
              "pending_reinstatement": false,
              "failed_attempt": { "refused": 409 }
            }
          }
        ],
        "hidden": 2
      }
    },
    "unresolved": null
  }
}
```

The client lists up to five of these accounts one by one. It groups more by their first problem, and loads the names of
only those people that it shows.

`status.health.failure.reason` is `"incomplete_addresses"` when a `managed_aliases` destination encounters missing
or unusable routing evidence in inventory reads, linked User reads or identified User representations returned by
create and alias PATCH requests. Scheduled reconciliation and manual Retry can both record the diagnostic. The
writer can settle a removal-only PATCH after a fresh, complete read confirms the linked User and the absence of
all aliases requested for removal. A later read cannot attribute additions. The writer records the diagnostic even
if the follow-up succeeds. It retries with backoff without quarantining for this reason, can still attempt
independently verified suspensions and clears the diagnostic on a subsequent complete pass with usable evidence.

### Validating delegated control

**Decision.** Approving a group UUID for assignment delegates qualification to Kanidm's existing effective membership
rules. Accept current and future members, including those admitted through nested groups and dynamic filters. Changes of
manager, membership path or filter take effect under ordinary directory permissions. Require no additional provisioning
approval for each change. The same rule applies to groups selecting an alias and to
[DCR eligibility](https://github.com/andrewreid/kanidm/blob/60a8f5af773c21c74870a78dae4627ce6ebd3f3f/book/src/developers/designs/oauth2_dynamic_registration.md#explicit-eligibility), each configured independently.

Warn the rule administrator when selecting a group that anyone able to influence its effective membership may grant or
remove access. For example, if a manager can nest Contractors in the standard Staff Access group, its members qualify
after the directory commits the change. Removing Contractors can suspend every member who has no other path. Membership
edits do not trigger [rule-edit confirmation](#confirm-large-changes-of-scope). For individually reviewed admission, use
an [approval-controlled group](#group-membership-policies) as the only assignment source.

**Keep attribute use separate.** A manager cannot attach a different group to a rule, change its template or authorise
data export through membership rights alone. Validate the attributes, applicable editors and permitted use per
destination. A self-editable attribute used in a dynamic filter may affect eligibility. Using that value to generate a
delivery address still requires explicit routing approval. Approval for display is insufficient.

Reject unauthorised rule changes before commit. Revalidate mapped inputs when their permissions, delegation or policy
change, including after replication. Hold affected updates on uncertainty, preserve existing resources and report the
reason within the viewer's authority. Continue independently confirmed removals and suspensions.

An authorised replacement administrator can explicitly renew one saved rule with
`{"reapprove":{"revision":"<current revision>","rule":"<rule UUID>"}}` through the existing outbound mutation API. The
write transaction rechecks every current source, alias selector, mapping and affected person's readable inputs. It
replaces that rule's approval attribution without changing its sources, assignment identities, provider IDs or
qualification paths. An ordinary unchanged edit, enable or recovery does not renew approvals.

Repair may remove a saved source or retire its rule when an authoritative any-state directory lookup proves the source
recycled, tombstoned or absent. Destination assignment authority, or rule and group authority, still applies. A live
hidden source cannot use this exception, and an unknown source cannot be added. If several sources are gone, a change
that only removes sources, alias selectors or aliases may keep the others, so that each can be removed by itself. Any
other change to a rule that keeps such a source is refused. A retired rule permits only removal of saved selectors,
preserving mappings and retirement. Repair visibility alone does not satisfy enable or recovery checks. Configuration
authority continues to expose Pause independently of rule visibility. The server reports `access.enable` separately for
the saved-rule visibility and removal evidence needed by Enable and Recovery.

**Enforcement.** Preserve the caller's identity, scope, target and attribute checks through the write actor and query
transaction. Use `effective_permission_check` in `server/lib/src/server/access/mod.rs` to provide effective access
through the API. Use `ext_access_check` for entry permissions in the browser. Enforce the same policy on the server for
admin, API and bulk writes, including `modify_pre_apply` and `batch_modify` in `server/lib/src/server/`. Recheck
approved sources before the worker acts. Audit the actor, target, changed permissions or sources and outcome without
disclosing protected values.

**Pilot checks.** Change a group's manager and nest Contractors using valid directory authority. Confirm one User per
qualifying person and rule without a second approval. Repeat with dynamic membership and remove the last path. Deny an
unauthorised group edit, rule change, endpoint change and use of a self-editable alias source. Check bulk requests and
loss of authority between preview and commit. Verify unchanged state and no outbound request on denial.

## Attribute mapping

**Decision.** Provisioning rules support fixed values, direct attribute references and string templates with three
built-in transformations. Use group membership to decide which rules apply. Templates have no conditionals, arbitrary
expressions or scripts.

On the page of a rule under **Provisioning**, add the Staff group to **Who gets an account**. Under **Account**, choose
**Own pattern** for the username and enter the following.

```text
{ext_firstname|remove_whitespace|lowercase}.{ext_lastname|remove_whitespace|lowercase}@example.org
```

Publish `ext_firstname` and `ext_lastname` as single-valued person strings in the schema manifest. Map the site's
authoritative first and last names into those fields. The approver needs read access to each field on the person and
destination, rule editing and routing authority. A person cannot supply self-editable fields for their own login or
aliases. Profile completion does not override that check. Never split a display name to guess either part.

With `ext_firstname=Sam Lee` and `ext_lastname=Smith`, the SCIM create contains
`"userName": "samlee.smith@example.org"`. The domain is literal and must be allowed for this destination. This leaves
the person's Kanidm login and contact address alone. A missing surname blocks this create. A collision requires operator
resolution. Never invent a suffix, claim a matching remote User or silently transliterate names. After linking, a change
to Jones reports `samlee.jones@example.org` as a difference and leaves the original login intact. A new alias requires
its own approved rule.

Apply transformations to the referenced value from left to right. Preserve literal text and leave the original Kanidm
attributes unchanged.

| Transformation      | Input     | Output   |
| ------------------- | --------- | -------- |
| `lowercase`         | `Smith`   | `smith`  |
| `uppercase`         | `Smith`   | `SMITH`  |
| `remove_whitespace` | `Sam Lee` | `SamLee` |

For a destination in `managed_aliases` mode, the same template can instead supply an optional alias. Set the primary
template to `{name|lowercase}@example.org`. The provider derives the primary from `userName`. Send only additional
addresses in `emails`. The required flag belongs to Kanidm's mapping and stays out of the SCIM payload.

### Managed aliases based on a person UUID

In 1.14, open the rule under **Provisioning** for a destination that manages
routing aliases. Under **Extra addresses**, choose **Add address** and enter
`{uuid}@aliases.example.org`. Choose an eligible group if only some account
holders should receive the alias. Use a literal domain from the destination's
allowlist. To save, use an active editing session with rule and routing
authority and access to the people and sources used by the rule. Kanidm
rechecks the approval before exporting the address.

`{uuid}` renders the person's built-in UUID in lowercase, hyphenated form. One
example address is `74338d4f-821a-4765-93f1-fc4f510bc6c6@aliases.example.org`.
Use the placeholder only in a managed alias template and write it without
transformations. SCIM carries the alias in `emails`, the primary login in
`userName`, and the [assignment UUID](#assignment-and-identity) in `externalId`.

The address exposes the person's stable directory UUID to the provider and
anyone who sees the address. They can correlate the same person across
destinations that use this pattern. Each address can route to only one account.
If a person qualifies for several accounts at a destination, grant the address
to one account or use distinct patterns for those accounts. Kanidm holds
competing claims. The provider controls later address reuse, including through
direct administrative changes. See [address reuse](#address-reuse).

### Required and optional mappings

**Decision.** The primary address of every mailbox is always required. Operators can mark each alias as required or
optional. Evaluate an alias only when the person qualifies for it. Apply these rules independently to each mailbox
assignment.

| Missing input                     | New mailbox                                                  | Existing mailbox                                                                             |
| --------------------------------- | ------------------------------------------------------------ | -------------------------------------------------------------------------------------------- |
| Primary address or required alias | Block creation and report the missing input.                 | Hold profile updates and report the missing input. Preserve existing addresses.              |
| Optional alias                    | Create the mailbox without that alias and warn the operator. | Continue other updates and warn the operator. Preserve any existing alias from that mapping. |

In the optional alias example, `name=slee` still produces `slee@example.org` without `ext_lastname`. Once the surname is
available, reconciliation can add the alias after checking ownership. If the surname later disappears, the alias stays
in place. Patch only the managed values.

Missing or unreadable inputs never imply removal. When the last grant for an alias ends or its rule is explicitly
removed, remove the alias only if Kanidm manages it under the [ownership policy](#attribute-ownership). Missing inputs
never block a confirmed suspension.

### Attribute ownership

**Decision.** Configure ownership per mapped SCIM attribute. Required inputs determine whether a value can be rendered.
Ownership determines what the worker may change when the provider's value differs.

| Policy        | Reconciliation behaviour                                                                                            |
| ------------- | ------------------------------------------------------------------------------------------------------------------- |
| Authoritative | Write the desired value on creation and correct subsequent differences, subject to validation and ownership checks. |
| Additive      | For a multi-valued attribute, maintain the values Kanidm manages and preserve independently added values.           |
| Initial only  | Supply the value at creation and leave subsequent changes to the provider.                                          |
| Report only   | Report differences without writing the attribute, including on creation.                                            |

Reject mappings that cannot satisfy the provider's required creation fields. Lifecycle operations such as suspension,
reinstatement and deletion are handled separately.

### Directory-wide mandatory attributes

**Decision.** Enforce mapping requirements in outbound SCIM independently of the person schema. A separate enhancement
to the schema manifest will let administrators make selected custom attributes mandatory for every person, including
people without provisioning assignments. The exporter can ship before this enhancement.

For example, a mailbox rule can require `ext_lastname` for an alias while the directory allows people without a surname.
A missing surname then blocks only the affected mailbox. If the manifest later makes `ext_lastname` mandatory, the
directory enforces it on person entries regardless of group membership. Kanidm still checks that it can read and export
the value to this destination and that the rendered address is valid and available.

The [schema rollout plan](https://github.com/andrewreid/kanidm/blob/60a8f5af773c21c74870a78dae4627ce6ebd3f3f/book/src/developers/designs/person_profiles_rollout.md) covers backfill of existing entries, creation and import paths,
permissions to supply required values and activation across replicas. [Person profiles](#person-profiles) can add
requirements for particular people without changing the directory schema.

### Proposed evaluation rules

- Validate the mapping on the server when saving it. Reject malformed placeholders, unknown transformations, disallowed
  source attributes and incompatible target types. Reserve `id`, `externalId` and `active` for the provisioning
  lifecycle. A mapping cannot change assignment or authorisation.
- At reconciliation, read only permitted attributes. Require a single string
  for each text attribute in a template. Render `{uuid}` from the person entry
  UUID in managed alias templates. Apply Rust's Unicode case conversion and
  whitespace rules to text attributes. Build typed SCIM values and serialise
  once. Never interpret attribute contents as template syntax or insert them
  into raw JSON.
- Validate the rendered values against the destination policy before sending them. Check login uniqueness for every
  mode and address syntax and domain constraints for email logins and managed aliases. For example, `Sam Lee` and
  `SamLee` can generate the same alias. Report conflicts for review without changing ownership.
- Never substitute an empty string for an unavailable input. Apply the
  [required and optional mapping rules](#required-and-optional-mappings) before sending a profile update.

## Person profiles

This section specifies the independent directory work. Its examples use provisioning to demonstrate the effect of
activation.

**Decision.** Apply a complete direct profile once its activation checks succeed. Persist assignments that still need
review or activation evidence. A person can complete their own permitted fields. An administrator can enable automatic
activation separately for each approval-controlled group. This is a general directory capability. Outbound SCIM
continues to evaluate committed assignments and validate its mappings.

### Group membership policies

**Decision.** Each group has one of two membership policies.

| Policy              | How people become members                                                                                                                      |
| ------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------- |
| Standard            | Keep Kanidm's existing direct, nested and dynamic membership behaviour.                                                                        |
| Approval-controlled | Admit individual person entries directly through the activation workflow. Reject member groups, service accounts and dynamic membership rules. |

Pending requests stay outside the group's `member` attribute until activation. The group's
[approval mode](#approval-authority) determines how an authorised request can proceed. All modes enforce the same
restrictions on who may initiate a request and who may join.

For example, Staff Mail cannot contain the Employees group or use a filter to enrol all employees. Each new member needs
an individual Staff Mail assignment. Once committed, that membership participates in the existing `MemberOf`
calculation.

Enforce admission on the server for all membership and group policy writes, including bulk replacements. An ordinary
`member` write cannot bypass activation. Checking `DirectMemberOf` alone is insufficient because `do_leaf_memberof` in
`server/lib/src/plugins/memberof.rs` combines `Member` and `DynMember` when building it. Reject a policy change that
would leave incompatible members or a dynamic rule in place. Report the conflict without silently removing members or
converting indirect memberships into direct ones.

### Approval authority

**Decision.** Configure one approval mode per approval-controlled group. All three modes require a valid request,
completed profile requirements and resolution of any staged conflicts.

| Mode                 | Who authorises activation                                                                                                          |
| -------------------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| Automatic            | Kanidm activates the request when all checks pass. An administrator must explicitly enable this mode.                              |
| Manager approval     | A person with effective permission to manage the group's membership approves the request. The initiator may approve if authorised. |
| Independent approval | A designated approver must be a different person from both the initiator and the prospective member.                               |

Manual approval remains the default. Use manager approval unless the administrator configures another mode. For manager
approval, reuse Kanidm's [delegated administration](../../accounts/groups.md#delegated-administration) and effective
access checks. For independent approval, membership management alone cannot authorise approval. Approving a request
grants no additional permission to edit the group, change its policy or view protected fields.

#### Independent approval thresholds

**Decision.** Each group using independent approval can designate individual people, groups or both by UUID. Configure
the minimum number of distinct eligible people who must approve the same request revision. The threshold defaults to
**one** and must be positive. All designated sources contribute to a single pool of approvers.

**Decision.** Only eligible approvals count towards the threshold. Record a rejection in the audit history. It neither
closes the request nor cancels another person's approval. With a threshold of two, two eligible approvals and one
rejection satisfy the approval requirement. All other activation checks still apply.

Use effective `MemberOf` membership to resolve approver groups. Each person approves in their own capacity. Count a
person's UUID once, even if listed directly, eligible through several groups or submitting the same approval twice.
Exclude the initiator and prospective member through every path.

For example, Jo requests Finance membership for Sam. Finance requires two approvals and designates Pat and the Finance
Managers group. Pat also belongs to Finance Managers. Pat's approval counts once. A second eligible manager must
approve, and neither Jo nor Sam can supply that approval.

At activation, count only approvals from people who remain eligible for the current draft. Revising the draft requires
fresh approvals. If there are too few eligible approvals, keep the request pending and show the shortfall to authorised
reviewers. Never lower the threshold automatically.

### Converting an existing group

**Decision.** An authorised administrator can convert a standard group to approval control in place. Preserve the group
UUID, existing direct person memberships and their access. Apply the new admission policy to subsequent additions,
including anyone who leaves and later rejoins.

1. **Preview.** Show how many direct members meet the proposed profile requirements and how many need remediation.
   Report incompatible members and dynamic rules separately. Respect the caller's permissions when showing details.
   Nested groups, service accounts and dynamic rules block conversion until resolved. Incomplete profiles do not.
2. **Confirm.** Require explicit confirmation of the preview. Recheck authority, membership and proposed requirements in
   the conversion transaction. If the reviewed membership or assessment has changed, request a fresh preview. Record the
   administrator, group, policy change and outcome. Flag incomplete profiles for follow-up without moving existing
   members into pending status.
3. **Review optionally.** After conversion, an administrator can start a review of the retained memberships. Record each
   reviewer's decision separately from the conversion. Use the group's approval authority for manual reviews. For
   automatic groups, the proposed reviewer is an authorised membership manager. Starting a review or leaving it
   unfinished preserves access. Any removal requires an explicit, authorised membership change. SCIM then evaluates all
   remaining assignment sources as usual.

For example, Staff Mail has 100 direct person members, 20 of whom lack a required field. With no incompatible members or
rules, the administrator can confirm conversion. All 100 remain members, 20 profiles need attention and no mailbox is
suspended by the conversion. The administrator can review all 100 memberships independently of that remediation work.

### Combining profiles

The schema defines each attribute once. An **attribute set** collects published attributes for reuse. A **profile**
selects sets and defines which fields are available or mandatory, their defaults and their validation constraints.
Reject profile definitions that reference unpublished fields. A published field can still lack a value on a person.
Making a field available in a profile grants no permission to read, edit or export it.

**Proposed resolution.** Combine directly assigned profiles with those from effective group membership. Follow the
pattern of `load_account_policy` in `server/lib/src/idm/group.rs` and `ResolvedAccountPolicy::fold_from` in
`server/lib/src/idm/accountpolicy.rs`. Evaluate a proposed assignment alongside active profiles before applying it.

| Property         | Combined result                                                                                                                                          |
| ---------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Available fields | Include each field once, sharing one value on the person.                                                                                                |
| Mandatory fields | Require a field if any applicable profile or the schema requires it.                                                                                     |
| Constraints      | Enforce all constraints. Intersect allowed values and ranges. Report impossible combinations to administrators.                                          |
| Defaults         | Offer a single valid default for an absent value. If defaults disagree, require explicit input for a mandatory field. Never overwrite an existing value. |

Distinguish missing values, invalid values and conflicting requirements. Show an authorised administrator which profiles
contributed each constraint. Removing a profile preserves stored values by default.

### Applying a profile

1. **Prepare.** Preview the resulting requirements, existing values, proposed defaults and conflicts within the caller's
   permissions. A preview makes no changes.
2. **Apply or save as pending.** A direct profile assignment can commit once its requirements and
   [activation checks](#activation-across-replicas) succeed. Save a pending assignment if more input, review or evidence
   is needed. For an approval-controlled group, persist the request even when all values and approvals are present. It
   stays pending through replication and revalidation. The pending record contributes nothing to `MemberOf`, access,
   OAuth2 eligibility or SCIM selection. Independent existing assignments remain effective.
3. **Complete.** A signed-in person can stage values for fields they are already permitted to edit on themselves. Other
   authorised contributors can stage the remaining values. Check each contributor's identity, target and attribute
   permissions on every write. Never rely on permissions from the requested group to complete its own prerequisites.
4. **Activate.** Apply the target group's [approval mode](#approval-authority). Completion alone cannot initiate
   membership or approve another group. A direct profile assignment has no group setting and follows the manual approval
   path.

For example, an administrator starts a pending assignment to the approval-controlled Staff Mail group. HR supplies
`ext_employeeid` and Sam supplies an authorised `ext_preferredname`. With automatic activation off, the completed
request awaits approval. With it on, Kanidm starts the replication and revalidation checks automatically. The mailbox
rule runs only after membership commits.

### Staged values and conflicts

**Decision.** Store proposed changes, including accepted defaults, on the pending assignment. Only the review and
completion workflow can see those drafts, subject to the caller's permissions. Dynamic groups, other pending requests,
OIDC claims and outbound SCIM continue to use committed person values. Cancelling a request discards its proposed
changes without modifying the person.

For example, Sam proposes `Engineering` for `ext_department` while the live value is `Operations`. HR then changes the
live value to `Finance`. Both manual and automatic activation must stop for review. The administrator sees `Finance`
alongside the proposed `Engineering` if authorised to read both. The request stays pending and Sam retains the live
value and existing memberships.

1. When preparing a change, record the version of each affected live attribute, including whether it was absent.
   Preserve that baseline through draft edits. Bind approval to the exact draft revision reviewed.
2. In the activation transaction, compare each affected attribute with its baseline. A concurrent addition, replacement
   or removal blocks the entire activation. An unrelated edit alone causes no conflict. Revalidate all requirements
   against the current person with the proposed changes applied.
3. An authorised reviewer can keep the current value or revise and explicitly reconfirm the proposal against the new
   baseline. Recheck permissions and validation before retrying. Never silently overwrite a concurrent edit.
4. Commit the approved values, membership or profile assignment, and completion of the request together. Only after
   commit can reconciliation act on the new state.

**Implementation note.** `EntryChangeState` in `server/lib/src/repl/entry.rs` tracks per-attribute change IDs. Its
`get_attr_cid` accessor is currently test-only. Evaluate reusing that state for the comparison. A local transaction
cannot detect a write that has yet to replicate from another server.

### Activation across replicas

**Decision.** Apply the writer acknowledgement, ordering and final revalidation steps below from the first attempt to
activate a direct profile assignment or an approval-controlled admission. This applies to automatic, manager and
independent approval. Standard groups retain their existing direct, nested and dynamic membership behaviour. The
additional checks do not delay removals or reopen memberships retained during group conversion.

Apply the [membership evidence requirement](#membership-evidence-for-activation) to activation of direct profile
assignments and approval-controlled admissions. Unproven dependencies keep the affected request pending.

1. Once the request satisfies its approval mode, seek acknowledgement of that exact revision and its approval state from
   the replicas that can accept relevant changes. Define evidence of receipt and ordering for profile activation
   independently of SCIM. Include every replica that can edit a person or group. A standalone server has no peer to wait
   for.
2. Account for relevant changes committed on those replicas before acknowledgement. Receiving the request on B does not
   prove that A has received B's edits. If evidence is incomplete, keep the request pending and show the reason to
   authorised reviewers. A timeout cannot grant membership.
3. In the final activation transaction, recheck the exact revision, [attribute baselines](#staged-values-and-conflicts),
   [membership evidence](#membership-evidence-for-activation) and
   [activation requirements](#activation-checks-and-existing-memberships). Stop for review on conflict. A revised draft
   needs fresh acknowledgements and any required approvals. Commit membership or the profile assignment, staged values
   and completion together only once.

**Implementation constraint.** Acknowledgement alone cannot prevent a concurrent edit between a replica's response and
the final commit. The first release must close that interval on every replica that can write an input. A successful
standalone test cannot qualify a release. Unknown topology, a missing participant or a lost write fence keeps admission
pending. Ordinary group changes continue under their existing rules.

If a request's owner is permanently replaced, follow the
[orphan cancellation procedure](https://github.com/andrewreid/kanidm/blob/60a8f5af773c21c74870a78dae4627ce6ebd3f3f/book/src/developers/designs/person_profiles_rollout.md#permanent-replacement-of-a-request-owner). A new request
starts with the current values and requires fresh approvals. A temporarily unreachable owner retains its requests.

### Membership evidence for activation

**Decision.** Hold a profile activation when relevant membership inputs cannot be verified across the participating
writers. Allow proven direct, nested static and dynamic paths under the same ordering and authorisation requirements. A
dynamic rule over replicated entry attributes can qualify when its inputs and result are proven. Ordinary group rules,
including rules that read derived membership, keep their existing behaviour. Independent outbound SCIM and DCR keep
their own eligibility and release requirements.

For each proposed activation, trace memberships used for assignment, approval and field authority, the applicable
requirements and the proposed change's effects. Follow group edges and dynamic filters transitively through positive and
negative dependencies. Consider groups and edges that could affect the decision even when the current view lacks them.
For example, a missing dynamic edge can make a negated membership test pass. Require evidence of absence where it
affects the decision. Matching replicated values and replication progress alone are insufficient evidence of derived
membership such as `MemberOf` or `DirectMemberOf`. A rule whose result cannot change any relevant input leaves the
activation eligible for normal checks.

If a reviewer's authority depends on a dynamic rule that reads membership of another group, keep the request pending
when the dependency lacks proof. A request whose reviewer qualifies through a dynamic department rule can proceed when
the writers verify the replicated department input and the result. An authorised administrator can change the relevant
rule through normal directory operations, or the writers can establish the missing evidence. Retry with the usual
ordering and authority checks.

Check the proof before taking exclusion where possible. Recheck it in the owning activation write transaction against
the exact request, protected inputs and current policy at the ordered cut. If a relevant dependency remains unproven or
changes, keep the request pending with its staged values and review history intact. The pending request changes no live
values or memberships and grants no authority. Show a generic reason to authorised viewers using the existing visibility
checks. Protect filter details, group identities and staged values.

If the final recheck fails while exclusion is held, establish that the attempt has no prior outcome before durably
recording non-admission. Use the normal terminal protocol to reconcile and release the exclusion while leaving the
request pending. Treat an uncertain outcome as unresolved and recover it using the original attempt's evidence. An exact
retry of a recorded outcome stays bound to that attempt. Resolve it before starting a new activation attempt.

Every new activation attempt after a hold takes a fresh ordered cut and rechecks the current inputs. On replicated
directories, obtain fresh acknowledgements from every relevant writer even if the request revision is unchanged. On a
standalone server, use a fresh local transaction with no peer acknowledgement. A revised request also needs any fresh
approvals required by the current mode.

### Activation checks and existing memberships

Recheck current requirements, assignment authority, group policy and cancellation in the activation transaction. For
manual approvals, recheck approver eligibility and any independence requirement using account UUIDs. Record who
initiated the assignment, who supplied changes, the approval mode, any applicable threshold and each approver's identity
and reviewed revision. Apply the checks in the server write path shared by clients. The legacy admin view's `add_member`
calls `handle_appendattribute` in `server/core/src/actors/v1_write.rs`. A form check alone would miss other writes.

In standard groups, nested or dynamic membership can change without an explicit request. Re-evaluate profile compliance
on those changes and on profile edits. A newly missing field can hold dependent provisioning. It does not revoke
existing membership or establish grounds to suspend a mailbox. A confirmed removal still takes effect.

### MVP checks for profiles and approvals

Run the [Staff Mail example](#applying-a-profile) under all three approval modes. Test a delegated manager, independent
approval by an eligible third person and rejection of both the initiator and beneficiary in independent mode. Revoke
approval authority before activation and confirm the request stays pending. Verify that completing one request cannot
activate another group awaiting approval. Test a forbidden self-service edit, a cancelled request, a policy change
before activation and duplicate completion events. Check that rejected writes leave state unchanged and successful
activation yields one membership and one mailbox assignment.

Test the default threshold and the [Finance example](#independent-approval-thresholds). Reject a zero threshold. With a
threshold of two, verify that an intervening rejection still permits a second eligible approval to complete the request.
Verify that overlapping eligibility and duplicate submissions count once. Remove one of Pat's eligibility paths, then
the last one, and check the count before activation. Change the draft after the first approval and verify the previous
approval no longer counts. Concurrent final approvals must activate the request only once.

Attempt to add a nested group, a service account and an unapproved person to Staff Mail. Try enabling a dynamic rule and
replacing the member list with a mix of eligible and ineligible entries. Verify each rejection preserves the entire
group and its effective memberships. Confirm nested and dynamic membership still work in standard groups.

Run the [conversion example](#converting-an-existing-group) with and without a subsequent review. Check that an
incompatible member or a stale preview prevents conversion without changing access. Verify that retained members keep
their mailbox links, a new applicant requires activation and a reviewed removal preserves any independent assignment.

Stage a department that would trigger a dynamic group and verify no new membership, claim or mailbox appears before
activation. Exercise the [conflict example](#staged-values-and-conflicts) under all three approval modes. Cover a
previously absent value, deletion, an unrelated edit, a stale approval and two requests changing the same field. Verify
that a conflict commits no partial changes and that resolution triggers a fresh check.

Approve Staff Mail on A while HR changes `ext_employeeid` on B. Deliver the request to B before its change reaches A.
Verify that acknowledgement alone grants no membership, OAuth2 eligibility or mailbox. Repeat with the edit between
acknowledgement and commit, with B unavailable and with automatic activation. Verify an old acknowledgement cannot
activate a revised request. Resolve the conflict and confirm one activation. In parallel, verify standard group changes
continue without waiting for these checks.

#### Membership evidence release tests

Exercise the owning activation transaction on multiple writers. Verify that direct profile assignments and
approval-controlled admissions, including automatic activation, wait for writer evidence on their first attempt. Cover
positive and negative transitive dependencies, including a currently absent path. With incomplete proof or a relevant
filter change between preflight and commit, verify that the request stays pending with staged values and review history
intact. Verify unchanged live values, membership and authority. Check that only authorised viewers see a generic reason
and that it reveals no protected details. For a failed recheck under exclusion with no prior outcome, verify durable
non-admission, reconciliation and release of the exclusion while the request stays pending.

Show successful activation with proven direct, nested static and dynamic paths even when an unrelated unproven rule
exists. Make a held request's inputs provable without changing its revision. Verify it stays pending when offered the
prior cut or acknowledgements and activates once with fresh evidence. Separately verify that retry of an in-flight
outcome resolves the original decision before a new activation attempt. Recheck ordinary group changes, revocations and
independent SCIM and DCR while an affected request is pending.

## Provisioning architecture

**Decision.** Embed the outbound SCIM worker in `kanidmd` on every replica. Each destination has one designated
provisioning replica. Administrators can assign different destinations to different replicas. A standalone server
handles its own destinations. The MVP requires no separate service, automatic leader election or external queue.

All replicas continue accepting directory changes. Replicate destination configuration, the
[destination credential](#destination-credentials), the writer designation and activation generation, rules,
[assignment links](#assignment-and-identity) and last confirmed provisioning status. Only the designated replica sends
SCIM mutations for that destination, including operator-requested retries. Other replicas can display the last known
status with its observation time. The [local activation record](#writer-activation) stays on the designated host.

### Existing boundaries

- **Inbound synchronisation.** `POST /scim/v1/Sync` calls `handle_scim_sync_apply` in
  `server/core/src/actors/v1_scim.rs`. It validates a sync identity, applies incoming changes and commits locally. The
  [sync account](../../sync/concepts.md) controls imported entries. Provisioning an imported person elsewhere must
  preserve that ownership. A destination cannot take over the person's `sync_parent_uuid` or import cursor.
- **Directory visibility.** `GET /scim/v1/Entry` calls `scim_entry_search`. In `server/lib/src/server/mod.rs`,
  `scim_search_filter_ext` excludes hidden entries and calls `search_ext` before pagination. Access controls can remove
  entries or individual attributes. Even a successful search can therefore omit an assigned person.
- **Time and membership.** The member-of plugin maintains direct and transitive memberships separately.
  `Account::check_within_valid_time` in `server/lib/src/idm/account.rs` compares validity bounds with the clock. A
  design driven only by writes to a person's entry can miss expiry and changes to containing groups.
- **Wire format.** `ScimEntryHeader` in `libs/scim_proto/src/lib.rs` requires a UUID. A SCIM provider issues its own
  string `id`, which the client omits on creation. Outbound requests and responses need to accommodate opaque IDs
  without changing the existing Kanidm API. [RFC 7643 §3.1](https://www.rfc-editor.org/rfc/rfc7643.html#section-3.1)

### Assignment and identity

**Decision.** An account rule lists people and groups by UUID. A person qualifies directly or through effective
`MemberOf` membership of any listed group, including nested and dynamic groups. An empty list selects nobody. When
approval is required, use the approval-controlled group as the sole source. An additional direct assignment would
provide an independent path.

Evaluate each rule against committed state. Several paths through the same rule produce one User. Only confirmed loss of
the final path ends eligibility. Distinct rules deliberately produce independent accounts. Reject conflicting target
identifiers instead of merging rules or allowing the last writer to win.

```text
(destination UUID, person UUID, account rule UUID) -> assignment UUID
assignment UUID -> SCIM externalId, provider id, last confirmed managed values and state
```

**Decision.** Derive the assignment UUID deterministically from the ordered tuple above on every replica. Use it as
`externalId`. Persist the link and create intent before the first mutation. The UUID identifies an assignment through
suspension, requalification and handover. It carries no proof of ownership or continuing authorisation. A new person,
destination or rule UUID produces a different assignment. Keep the same destination identity only for the same provider
tenant.

**Proposed encoding.** Use the workspace `uuid` crate's UUIDv5 support with a fixed, dedicated namespace and the three
UUIDs' canonical 16-byte representations concatenated in the order shown. Freeze the namespace, byte order and test
vectors before writing any links. Never include addresses, credential versions or writer generations. Treat changes to
that encoding as a migration.

Keep the provider's opaque `id` separately. Enforce one current link per tuple across retries, recovery and full scans.
A renamed group, person or rule retains its UUID. A recreated rule cannot adopt earlier links by name. Preserve links
through suspension and report unexpected remote disappearance. A missing resource cannot establish an intentional
deletion. It settles an assignment only [after a confirmed suspension](#deletion-at-the-provider-after-suspension).

### Proposed reconciliation rules

1. Evaluate against a complete server-side view of the committed assignment and approved inputs. A caller's filtered
   search cannot establish removal. Apply viewer permissions separately to explanations. Distinguish **assigned**,
   **confirmed removal** and **unknown**. If a read loses permission or a page fails, report the uncertainty and
   preserve the remote account. A missing field alone cannot authorise clearing the remote value.
2. Link each assignment to its destination and provider resource ID. Never take over an account on an email match alone.
   Whenever a provider ID is missing, including on first provision or handover, derive the expected `externalId` and
   look it up before creating. Verify a single candidate against trusted assignment and destination evidence before
   linking it. Preserve unproven aliases as unmanaged. Hold conflicting or ambiguous results. A UUID match alone cannot
   prove that this deployment created a resource. Create only on reliable absence with no outstanding request that could
   still succeed. A repeatable identifier does not guarantee provider uniqueness. Check
   [filter and conflict behaviour](https://stalw.art/docs/auth/scim/) and [handover recovery](#manual-failover) in the
   pilot.
3. Perform network calls outside directory write transactions. A provider outage must leave local account changes
   intact. Before retrying, re-evaluate the current assignment so a delayed create cannot knowingly restore access after
   removal.
4. For confirmed removal, follow the rule's [deprovisioning policy](#deprovisioning-and-retention). Record the evidence
   and last confirmed outcome. Keep the applicable policy and links available while retiring a rule. Losing access to a
   rule or destination cannot by itself authorise a deletion. The provider determines the meaning of `active=false`.
   [RFC 7643 §4.1.1](https://www.rfc-editor.org/rfc/rfc7643.html#section-4.1.1)

### Reconciliation schedule

**Decision.** Combine event-driven provisioning with hourly full reconciliation. Only the designated writer acts on each
destination. These defaults describe when the worker schedules work. Replication lag, provider outages and retries
affect when a change takes effect remotely.

| Trigger                                          | Default behaviour                                                                                                                   |
| ------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------- |
| Person or group membership changes               | Reconcile affected assignments within seconds of the local or replicated commit on the writer.                                      |
| Account expiry, suspension or confirmed deletion | Give all affected suspensions immediate priority over routine updates.                                                              |
| Provisioning rule changes                        | Immediately re-evaluate both previous and potential matches, including assignments that may have ended.                             |
| Worker startup or recovery                       | Run a full reconciliation once authority and directory freshness checks pass.                                                       |
| Scheduled reconciliation                         | Every hour, compare committed assignments and existing links with provider state to catch missed events, expiry and remote changes. |
| Transient failure                                | Retry with exponential backoff. Recheck current intent before each attempt.                                                         |

**Proposed implementation.** Start a background task alongside the scheduled actors in `server/core/src/lib.rs`. Follow
the shutdown and reload handling in `server/core/src/interval.rs`. Local writes and replication already collect changed
entry UUIDs. `QueryServerWriteTransaction::commit` in `server/lib/src/server/mod.rs` currently discards `changed_uuid`.
Use those IDs to wake the worker only after a successful commit. Directory writes must never wait for SCIM requests.

Coalesce repeated notifications and read the latest committed state, including effective group membership. Exclude
changes solely to worker status to avoid triggering another run. If the affected people cannot be determined, reconcile
the destination. Known account expiry times can also wake the worker when validity ends without a directory write. The
hourly scan covers missed wake-ups.

**Pilot checks.** Test a local change, a replicated group removal and a rolled-back write. Drop a notification and
verify the hourly scan repairs the omission. During an outage, revoke an assignment awaiting a create retry. Verify the
stale create is skipped and outstanding suspensions take priority when the provider recovers.

### Operator controls informed by Entra

**Decision.** Include all three controls in the first exporter release. Expose them through the HTTP API to the
[browser client](web_client_api.md) in `server/ui`. Reuse the server access checks, reconciliation logic and designated
writer.

#### Explain provisioning and reconcile now

Entra's [on-demand provisioning](https://learn.microsoft.com/en-us/entra/identity/app-provisioning/provision-on-demand)
shows how it reached a decision and can change the target. Separate those actions in Kanidm.

- **Explain provisioning** evaluates a person against the destination's rules using committed local state and last
  confirmed provider observations. Show the observation time, qualifying paths, mapping issues, managed differences,
  outstanding work and predicted actions within the caller's permissions. Distinguish incomplete evidence from a
  confirmed removal. Hide protected inputs and any derived values or reasons that would reveal them. Never contact the
  destination, allocate a link or enqueue work. The action is what the last confirmed state asks for, such as
  `PendingReinstatement` for a suspended account whose person qualifies again. Every assigned account also has the
  issue `UnknownClaims`, because only the writer can check what else exists at the provider. Logins and aliases that
  earlier requests reserved take part in the decision. If they include those of a live person who is hidden from the
  caller then there is no explanation at all, whether or not they collide.
- **Reconcile now** requires separate retry authority over the target. Ask the designated writer to re-evaluate the
  assignment using current data and permissions. Honour quarantine, writer authority and uncertain outcomes. Report
  queued, blocked or completed status. Never replay a preview or previously failed request.

For example, preview removing Sam's direct Staff assignment while Sam still belongs to Staff Access. An operator with
full visibility should be able to explain the result without issuing a SCIM request.

| Account rule | Current evidence                                               | Predicted action                  |
| ------------ | -------------------------------------------------------------- | --------------------------------- |
| Staff        | Direct assignment would end. Staff Access still qualifies Sam. | Keep the linked User and aliases. |
| Consulting   | Consulting membership is unchanged.                            | No change to this User.           |

Repeat after Sam leaves Staff Access. The same proposed edit now predicts one suspension. No Finance row appears because
Stalwart manages that shared account. A preview cannot authorise later writes.

#### Confirm large changes of scope

Entra's [deletion threshold](https://learn.microsoft.com/en-us/entra/identity/app-provisioning/accidental-deletions)
counts disables. In Kanidm, guard the configuration change **before commit**. Replacing Staff Access with an empty group
could otherwise suspend a whole team.

1. For rule edits, retirement and requests changing multiple rules or direct assignments, compare current and proposed
   effective assignments in the server write path. Count distinct assignments losing their final qualifying path per
   destination across the request, including direct assignments. Count losses even if the account is already suspended.
   Additions cannot offset losses. Block scope reductions if the affected set cannot be established.
2. Show the impact within the caller's authority. Require explicit confirmation when losses exceed the destination
   threshold. **Proposed pilot setting.** Start at zero so any loss from a rule edit requires confirmation. Tune using
   observed change sizes. Protect threshold changes with destination administration rights and evaluate a combined edit
   against the previous threshold.
3. Bind confirmation to the actor, destination, original revision, proposed change and exact affected assignments.
   Recompute in the write transaction and recheck authority. Reject a stale confirmation even if the count is unchanged.
   Require an authorised reviewer with sufficient visibility when the impact cannot be shown. Apply the same checks to
   UI, API and bulk writes. Audit the actor, scope, count and outcome.

This check covers the originating replica's committed view. It cannot predict concurrent edits elsewhere. Replicated
commits do not prompt again. Independent membership changes, revocation, expiry and recycling continue normally. A
general safeguard for mass membership changes remains outside this decision. Display that limitation when approving a
group source.

#### Quarantine a failing destination

Following
[Entra's quarantine model](https://learn.microsoft.com/en-us/entra/identity/app-provisioning/application-provisioning-quarantine-status),
isolate a failing destination while unrelated work continues.

- Keep validation errors and resource conflicts local to the affected assignment. Report actionable errors and
  re-evaluate after correction. Retry transient failures with backoff.
- Automatically quarantine a destination on confirmed credential rejection or persistent service-wide failure. A single
  resource denial is insufficient. Record the reason, first failure, next check and pending suspensions. Stop routine
  requests and coalesce wake-ups. Keep accepting directory changes and enforcing Kanidm revocations. A remote suspension
  remains outstanding until confirmed.
- Only the writer checks recovery with a bounded, read-only provider request and exponential backoff. Recheck promptly
  after credential replacement. Preserve quarantine across restarts and handover. A missing credential or administrative
  pause prevents automatic resumption. On recovery verify authority and freshness, reconcile uncertain outcomes and
  process outstanding suspensions before creates and ordinary updates. Confirm recovery of the affected operation before
  reporting it as successful.

**Acceptance checks.** Explain a partially visible assignment with no writes or outbound requests. Deny a retry without
authority. Test the threshold boundary, duplicate membership paths, a bulk edit and a stale confirmation with different
people but the same count. Verify rejected edits leave configuration and remote state unchanged. During quarantine, test
an independent destination, revocation, restart, manual handover and credential rotation. Verify recovery respects the
latest assignments and reports unresolved suspensions.

### Provisioning status and monitoring

**Decision.** In the browser client, show authorised operators each destination's health, last successful
reconciliation, outstanding work, failure reasons and retry controls. Emit structured provisioning events and metrics
for external monitoring. Keep notification delivery, including native email and webhooks, and broader alerting and
logging changes for a separate platform-wide design outside the MVP.

Report failures when detected and expose how long work has been pending. Group repeated failures for the same operation,
retain the original failure time across retries and report confirmed recovery. Keep credentials, tokens, raw provider
responses and personal data out of monitoring output.

**Illustrative thresholds for external monitoring.** These examples are outside Kanidm's MVP configuration. They do not
delay status updates, retries or suspension attempts.

| Condition                                                                          | Severity | Alert after |
| ---------------------------------------------------------------------------------- | -------- | ----------- |
| Failed suspension or access removal                                                | Critical | Immediately |
| Invalid destination credentials                                                    | Critical | Immediately |
| Designated worker unavailable                                                      | High     | 5 minutes   |
| Failed mailbox creation                                                            | High     | 15 minutes  |
| Address ownership conflict                                                         | Warning  | Immediately |
| Failed attribute update                                                            | Warning  | 1 hour      |
| Unexpected [provisioning and OAuth2 mismatch](#provisioning-and-oauth2-mismatches) | Warning  | 1 hour      |

**Pilot checks.** Fail a suspension, retry it and confirm recovery. Verify a stable first failure time across retries
and a recovery event. Stop the designated worker while idle. Check that an external monitor can distinguish a stopped
worker from one reporting no outstanding work. Notification delivery and deduplication belong to the monitor.

### Destination credentials

**Decision.** Store the provisioning credential as a replicated directory secret on the destination. An authorised
administrator sets or replaces it once in Kanidm. For Stalwart this is the provisioning account's bearer API key. The
designated writer uses the replicated credential, so a handover requires no per-server secret installation. All replicas
and directory backups must be trusted to hold this secret.

**Proposed management flow.** Provide dedicated operations to set, replace, test and clear a credential. Authorise each
operation against the destination. Show whether a credential is configured and when the writer last tested it. Never
return the saved value to the administrator or include it in logs, audit events, errors or attribute mappings. Only the
designated writer tests the credential against the configured provider. Bind it to the approved HTTPS endpoint so an
endpoint change cannot redirect an existing credential.

Kanidm's `ValueSetSecret` in `server/lib/src/valueset/secret.rs` masks ordinary reads and omits the value from SCIM
output. Its database conversion stores a recoverable string. Review protection at rest and in backups separately from
display redaction.

For routine rotation, install the replacement key in Kanidm, verify the writer can use it and retire the old key at the
provider. Replacing a configured credential preserves the destination's enabled state. Clearing the credential disables
provisioning. Setting a credential after a clear leaves dispatch disabled until an operator reviews and enables the
saved configuration. Neither action revokes the old key at the provider.

A directly assigned person may be purged while a suspension is waiting for the provider. A configuration operator can
still review the saved rules and enable that destination if all of the following hold.

- The operator can read the rules, mapped fields and all remaining sources, including alias selectors.
- The directory has no entry for the person's UUID in any state, including recycled entries and tombstones.
- Each affected assignment already records removal for that destination, person and rule against the same linked
  provider ID. A pending suspension qualifies. Missing search results alone cannot justify removal.

The operator confirms the exact configuration revision and local writer generation. This enables normal reconciliation
for the whole destination, including other eligible Users. It neither renews approvals nor grants access to edit a
purged source, explain an assignment or force a retry. If a group or alias selector disappears or a person disappears
before removal was recorded, recovery through this exception is unavailable. Keep dispatch disabled and review the
source and assignment history.

### Writer activation

**Decision.** Require both the committed designation and a matching host-local activation for every destination,
including standalone deployments. A replicated configuration, server UUID, hostname or credential alone cannot authorise
requests. No separate provisioning service or per-host copy of the SCIM credential is needed.

1. An authorised administrator designates a replica through the destination management operation. The status response
   includes `local_replica` only when that host has a writer and the caller can designate it. Check the responding
   replica before entering the target UUID. A load balancer may route the next request elsewhere. Record the
   destination, intended replica and a fresh, never-reused activation generation in replicated state. A change of writer
   or explicit reactivation after restore needs a new generation. Use a unique value per designation so two concurrent
   changes cannot accidentally choose the same generation.
2. Activate only on the designated host after it observes that exact committed designation and the operator verifies
   isolation of any previous writer. Record the matching tuple locally outside the directory database, replication and
   backups. Require destination administration authority. Audit designation, activation and deactivation. Receiving a
   replicated designation never creates the local record.
3. For a disabled destination, review the saved endpoint, rules and outstanding suspensions before enabling it on the
   activated replica. The administrator needs configuration authority, visibility of the rules and their sources, a
   current editing session and a credential bound to this endpoint. The server checks the submitted revision and writer
   generation in the write transaction. Enablement neither grants mapping approvals nor lifts quarantine or recovery
   restrictions. Retired rules can still have pending suspensions.
4. Before each outbound request, including tests, retries and quarantine probes, check the match and applicable pause,
   credential and freshness conditions. On a missing, stale, ambiguous or mismatched activation, send nothing and report
   the cause. Stop dispatch on deactivation. Account for requests already in flight.

**Recovery boundary.** Keep the local record through an ordinary process restart. Invalidate it before database restore
or full replication refresh. A refresh resets the server UUID in `server/lib/src/repl/consumer.rs`. Exclude activation
from image templates and cloning procedures. A complete host snapshot can contain both pieces of state. Restore or start
a clone with provider access blocked until activation has been cleared and authority re-established. Test the restore
procedure as well as the server checks.

#### Full host copy rehearsal

A copied database and its adjacent `<database>.scim-outbound.json` can still authorise the same writer. Treat a host
snapshot as sensitive. Keep the original host isolated and block the copy's provider access outside the restored image
**before boot**. Disable automatic service startup. If isolation is uncertain, stop here.

1. Stop the service and verify the configured database path resolves to the isolated copy. Use the database owner
   account. Run `kanidmd --config-path /path/to/server.toml database mark-scim-restored`. The command takes the daemon
   lock, checks the SQLite file header, clears local activations and verifies the saved restore marker and retained
   retirement history. It leaves the database unchanged. Never delete the activation file to clear an error. Keep the
   fence in place on failure.
2. Start in isolation. Verify `Writer::finish_restore` retires the restored generations, every affected destination
   shows inactive, and an attempted pass records zero dispatches before network I/O as well as zero provider requests.
   Check retained links, login reservations and pending suspensions. Reject reactivation of the old generation.
3. Confirm the original remains isolated, check directory freshness and designate a fresh generation. Pause the
   destination while an authorised operator activates it. Verify silence again. Restore connectivity for controlled
   [recovery](#manual-failover), account for outstanding requests, then reconcile verified suspensions before returning
   to normal service. If any check fails, keep the copy isolated and preserve the recovery evidence.

Run `cargo test --locked -p kanidmd_lib scim_outbound::tests::host_restore` with synthetic data. This exercises the test
schema, a cold on-disk copy, explicit writer passes and a local HTTPS fixture. It simulates the fence inside the client
and reopens the connection while inactive to check dispatch independently. The daemon test `scim_restore` checks that a
running service excludes offline marking and that a stopped copy retains its retirement history. Follow the
[offline ownership procedure](../../backup_and_restore.md#offline-database-access) for the database, lock, activation
record and SQLite files. Rehearse boot and external network controls on independent hosts.

### Automatic recovery

If the designated replica stops, provisioning for its destinations pauses. Other replicas do not take over on a timeout.
Expose overdue suspensions to [monitoring](#provisioning-status-and-monitoring). On a normal restart with matching
activation, verify authority and directory freshness, apply [quarantine rules](#quarantine-a-failing-destination) and
reconcile automatically. A missing peer alone need not stop provisioning. Pause affected writes when authority or
assignment evidence is uncertain.

### Manual failover

Kanidm's [eventual replication](../../repl/) allows replicas to observe different designations. An isolated former
writer may still see a matching local record. Neither the generation nor the shared credential can fence that host.
Serialise handovers operationally. Do not promote competing replacements.

1. **Isolate the previous writer.** Drain outstanding work and deactivate it. If unreachable, verify it is powered off
   or block its access to the provider. Keep it isolated until its local activation is cleared and the replacement
   designation has arrived. If isolation is uncertain, stop the handover.
2. **Transfer responsibility.** Check the replacement's replication state. Designate and [activate](#writer-activation)
   it for the new generation. Start in recovery with provider reads only.
3. **Reconstruct missing links.** Reconcile current assignments, retained links and outstanding intents against provider
   evidence. If the old writer created a User before its link replicated, recompute the assignment UUID and apply the
   [lookup rules](#proposed-reconciliation-rules). An empty result cannot resolve a request still in flight.
4. **Check for lost removals.** If the person stopped qualifying and the link never arrived, the current set alone
   cannot reconstruct the tuple. Compare with reliable previous records or a complete provider inventory for this
   deployment. Report unmatched resources for review. Never infer ownership, delete or suspend solely from absence. Keep
   uncertain work on hold and surface possible overdue suspensions. Do not declare recovery complete without accounting
   for the gap.
5. **Resume verified work.** Prioritise confirmed suspensions. Verify the old writer stays inactive after reconnection.
   Moving responsibility back requires another explicit handover.

**Reviewed resumption.** The existing provisioning page uses the HTTP administration API to review recovery and accept
its exact result. Require configuration authority, visibility of the saved rules and sources, an elevated session, and
matching local activation. The saved-removal exception for a proven-absent direct source applies as described under
[destination credentials](#destination-credentials).

Use `review_recovery` on `POST /v1/scim_outbound` with the current revision and writer generation. The response contains
the destination, revision, generation, opaque inventory evidence and an unresolved-resource count. Accept with
`finish_recovery`, returning that complete review and explicitly confirming both old-writer isolation and accounting for
its in-flight work. Both confirmations are required even when the count is zero. An empty provider lookup cannot
establish that a previously accepted request will never complete.

The writer reads the complete provider inventory again. It revalidates the original caller and exact evidence in the
final write transaction. Changed assignments, qualification, provider state, configuration or authority require a new
review. Partial inventory leaves recovery pending. Acceptance permits other qualifying creates. Resources lacking
sufficient ownership evidence retain their individual holds; subsequently recovered historical intent or confirmed
removal evidence can permit reconciliation through the normal writer checks. Acceptance alone never establishes
ownership. Review resources that remain unknown at the provider separately.

The browser clears the review and confirmations on relevant state or session changes and explicit refresh. Identical
background observations preserve the operator's input and keyboard focus. The opaque evidence supplies freshness checks;
the server still authorises every operation.

**Pilot checks.** Assign Stalwart to A and a second destination to B. Exercise normal restart, a missing or stale
activation, a restored database, full refresh and an isolated clone. Confirm zero outbound calls from an inactive host.
Stop A after Stalwart accepts a create but before the link reaches B. Fail over and verify one User and the original
`externalId`. Repeat after removal of the final qualifying path before promotion. Confirm recovery finds the outstanding
suspension or reports unresolved ownership. Reconnect A with stale state. Verify only B writes and the second
destination continues operating.

Rotate a test credential and confirm the activated replacement can use it after replication without installing a local
secret. Verify that unauthorised changes leave the destination unchanged and that status, errors and audit records
reveal no credential. Test that changing the endpoint cannot forward the saved credential to a different provider.

## First integration: Stalwart

The pilot starts with new mailboxes. Kanidm manages primary addresses and the aliases it provisions. Kanidm OpenID
Connect (OIDC) is the preferred authentication path, subject to an end-to-end pilot. Importing existing mailboxes is out
of scope. The destination is independent of the OAuth2 client. This lets an operator provision mail before first sign-in
and change authentication settings without implicitly removing mailboxes.

Stalwart exposes [SCIM 2.0](https://stalw.art/docs/auth/scim/) at `/scim/v2` in the Enterprise edition. Use a dedicated
provisioning account and bearer API key. No user passwords or OAuth2 client secrets go into SCIM resources. Create the
pilot domains and enable [SCIM authority](https://stalw.art/docs/auth/scim/provisioning/) before assigning users.
Sign-in will no longer create missing accounts. Report a pending or failed provision so the operator can distinguish it
from invalid credentials.

### How many accounts does one person need?

**Requirement.** One human may need several independent mailboxes in the same Stalwart deployment. Each mailbox has its
own primary address, set of aliases, message store and provisioning lifecycle. Each individual alias delivers to one
mailbox. Removing an alias must leave the mailbox and the person's other mailboxes intact.

**Decision.** Keep one person per human. Provision a User for each independently authorised account. A single User with
aliases has a single inbox. Creating extra Kanidm people would duplicate enrolment, recovery and offboarding. For shared
accounts use [Stalwart groups](https://stalw.art/docs/auth/accounts/group/). They have storage and membership without an
independent login. Do not export Kanidm groups or manage their Stalwart counterparts. An assignment group named Finance
must never implicitly create a Finance mailbox.

### Stalwart address policy

**Example policy.** The pilot uses `email` usernames, the two enabled domains, `managed_aliases` and
`one_per_person_per_domain: true`. Count only primary addresses towards this limit. A mailbox can have several
aliases in its own domain and in other allowed domains, including a domain where the person already owns a mailbox.
Each exact address must have a single owner.

| Mailbox    | Primary address              | Aliases                                                 |
| ---------- | ---------------------------- | ------------------------------------------------------- |
| Staff      | `sam@example.org`            | `s.smith@example.org`, `team@consulting.example.org`    |
| Consulting | `sam@consulting.example.org` | `s.smith@consulting.example.org`, `project@example.org` |

In this example `team@consulting.example.org` delivers to Staff. The domain alone cannot identify the owning mailbox.
Adding `sam@consulting.example.org` as another Staff alias would conflict with Consulting's primary. Report disputed
addresses and leave existing routing intact. An assignment change cannot transfer an address.

**Proposed mapping.** Provision one [Stalwart User](https://www.stalw.art/docs/auth/scim/mapping/) per independent
account. Set `userName` to its primary address and use additional `emails` entries for its aliases. Each domain must
allow SCIM and belong to the same tenant where tenancy applies. Use individual account aliases. A
[domain alias](https://stalw.art/docs/email/addresses/) would mirror addresses across a whole domain. Keep assignment
groups inside Kanidm.

Stalwart also returns a primary entry in `emails` derived from `userName`. Exclude that entry when tracking managed
aliases. Never try to remove it or rename the mailbox through an alias update. Use targeted `PATCH` with `If-Match`. A
type filter such as `emails[type eq "work"]` can select multiple addresses. Verify exact value selection. A full `PUT`
can clear omitted aliases or lift a suspension. On a version conflict, read again and recompute. Hold unsafe updates.
[Stalwart mapping](https://www.stalw.art/docs/auth/scim/mapping/) and
[conditional requests](https://stalw.art/docs/auth/scim/endpoints/)

Each mailbox rule has a stable UUID, a primary address rule and its own alias rules. An alias may apply to all holders
of that mailbox or have an additional eligibility list using the same user and group semantics. An alias grant alone
cannot create or retain a mailbox. Use [attribute mapping](#attribute-mapping) to construct each address.

If distinct rules assign two primary mailboxes in the same domain to one person, report a policy conflict and preserve
existing assignments. Apply this check to Stalwart's pilot policy only. The underlying identity supports a later
relaxation without changing resource IDs. Use the [assignment UUID](#assignment-and-identity) for `externalId`. A person
UUID alone would collide for Staff and Consulting. Record the last confirmed primary and aliases per link.

#### Address ownership

**Decision.** Use these [attribute ownership](#attribute-ownership) defaults for Stalwart.

| Stalwart field               | Default       | If changed directly in Stalwart                                                       |
| ---------------------------- | ------------- | ------------------------------------------------------------------------------------- |
| Primary address (`userName`) | Initial only  | Hold unexpected changes for review and withhold access through a disputed address.    |
| Display name (`displayName`) | Authoritative | Restore the mapped value.                                                             |
| Aliases (`emails`)           | Additive      | Restore missing managed aliases and preserve aliases added independently in Stalwart. |

Record the aliases Kanidm has successfully provisioned on each assignment link separately from the full set observed in
Stalwart. An existing alias that happens to match a rule is insufficient evidence that Kanidm created it. If ownership
is uncertain, preserve the alias and flag it for review. If an update requires list replacement, merge against a fresh
provider read and preserve unmanaged values.

Preserve administrator-imposed suspensions. If a previously linked mailbox unexpectedly disappears, retain its link and
require administrator review before recreating it. An incomplete provider read cannot establish deletion.

Check the complete proposed set of primary addresses and aliases for conflicts within and across rules, including across
people. Check remote ownership too, including [groups and mailing lists](https://stalw.art/docs/auth/accounts/user/).
Block all competing changes to a disputed address. A conflict never authorises clearing or transferring an address. Do
not infer ownership from an address match. A concurrent provider conflict requires a fresh read before retrying.

Apply the [delegated control checks](#validating-delegated-control) to every address source. A change of Kanidm name can
affect several mailboxes at once. Prevent reuse while an old address can still reach the previous mailbox.

#### Mailbox renaming

**Pilot decision.** Fix the login address at creation. If Sam changes surname, only independent display and alias rules
may update those fields. Show any newly rendered primary as a difference. Never follow it during authentication. An
unexpected provider rename invalidates the confirmed mapping. Withhold access until ownership is verified.

Defer automatic renames, preserving the previous primary as an alias and administrator-approved renames. A future rename
must keep the same assignment and provider ID and recover safely after a lost response.

#### Address reuse

**Exporter boundary.** [RFC 7643](https://www.rfc-editor.org/rfc/rfc7643.html#section-3.1) defines a stable,
non-reassignable resource `id` and requires unique current [user names](https://www.rfc-editor.org/rfc/rfc7643.html#section-4.1.1).
The receiver controls how it reuses former addresses. Kanidm retains its own links and conflicting or uncertain
claims independently of the person and rule. It never transfers an existing link based on an address match.
Keep provider-specific reuse checks separate from generic SCIM acceptance.

**Mail sign-in boundary.** If access tokens identify mailboxes by address, the receiver must prevent an old grant
from resolving to a new owner, including through aliases, renames, suspension or deletion. Verify all administrative
paths before enabling this sign-in mode. Provisioning can run while address-based access stays disabled.

A stable provider ID protects a SCIM update. It cannot prevent an old introspection result from opening a new owner's
inbox when Stalwart looks up the returned address. Defer transfers and configurable immediate or delayed reuse. Removing
a managed delivery alias does not authorise a transfer.

[SCIM deletion](https://www.rfc-editor.org/rfc/rfc7644.html#section-3.6) provides no permanent reservation of former
usernames. In the lab a suspended account retained its primary, but an administrative rename freed the address for
another account. [Stalwart OIDC](https://stalw.art/docs/auth/directories/oidc/#mapping-tokens-to-accounts) still
resolves an address. An opaque local part would also be the primary and could still be reassigned. Keep ordinary
addresses. Verify administrative restrictions in the deployed configuration, including changes outside SCIM. An operator
convention alone is insufficient. If enforcement fails, keep address-based grants disabled. Do not implement a
cross-replica transfer protocol or require changes to Stalwart.

The HTTPS fixture exercises reassignment as either a login or an alias. On confirmed loss of eligibility the writer
suspends only the original linked ID. If it is already inactive, the writer records that observation without a PATCH. A
changed login remains disputed. A replacement with matching names cannot inherit a link. Without a proven ID, suspension
can remain pending and require operator action. These checks establish SCIM behaviour only.

### Address sources

- **Existing `mail`.** The
  [self-service mail permission](../../accounts/people_accounts.md#allowing-people-accounts-to-change-their-mail-attribute)
  allows selected users to edit contact addresses. Removing the primary can promote a different value
  (`ValueSetEmailAddress::remove` in `server/lib/src/valueset/address.rs`). Do not turn every contact address into a
  delivery alias. Consider [write-back](#directory-contact-and-oidc-email) when using `mail` as an input.
- **Dedicated person attributes.** The [person schema manifest in PR #3](https://github.com/andrewreid/kanidm/pull/3) at
  downstream commit `acc62c80` provides up to 64 optional, single-valued `ext_` text fields in
  `server/lib/src/schema/manifest.rs`. Review [mandatory declarations](#directory-wide-mandatory-attributes) separately.
  A published local part still needs export permission, address validation and an ownership check.

### Directory contact and OIDC email

**Follow-up scope.** The pilot uses Disabled. The policies below describe the intended extensions. Resolve the
[contact decisions](#decisions-for-follow-up) before enabling write-back or overriding OIDC claims.

**Decision.** A person's primary Kanidm `mail` address is independent of their mailboxes. It can be hosted outside
Stalwart. Each provisioning rule controls how it writes the mailbox's confirmed primary address back to the profile.
Mailbox aliases are excluded.

| Write-back mode    | Effect on the person's `mail` attribute                                          |
| ------------------ | -------------------------------------------------------------------------------- |
| Disabled (default) | Leave the profile unchanged.                                                     |
| Secondary          | Add the address as a secondary contact and preserve the existing primary.        |
| Primary            | Make the address primary and retain the previous primary as a secondary contact. |

If multiple applicable rules request Primary for the same person, preserve the current profile primary and warn the
administrator. Evaluate all matching rules across destinations before promotion so provisioning order cannot select a
winner. Continue provisioning the mailboxes independently. There are no rule priorities.

**Open case.** When `mail` is empty, `ValueSetEmailAddress::insert_checked` in `server/lib/src/valueset/address.rs`
makes the first address primary even if marked secondary. Decide how to handle Secondary in this case before attempting
the write.

**Decision.** As a separate OAuth2 enhancement, allow each resource server to select the primary address of a
provisioned mailbox for the standard OIDC `email` claim. Identify the assignment by destination and rule UUIDs for the
signed-in person. This works even when that rule has write-back disabled. Resource servers without an override keep
using the directory primary. Both paths require the `email` scope.

For example, Sam starts with a personal contact address. Staff uses Secondary and Consulting uses Disabled. The
Consulting application selects the Consulting mailbox.

| Consumer                                 | Address after both mailboxes are provisioned |
| ---------------------------------------- | -------------------------------------------- |
| Kanidm primary contact                   | `sam@personal.example.org`                   |
| Kanidm secondary contact                 | `sam@example.org`                            |
| Application using the default OIDC email | `sam@personal.example.org`                   |
| Application selecting Consulting         | `sam@consulting.example.org`                 |

#### Proposed safeguards

- Wait for confirmation from the provider before publishing an address. Recheck the assignment, write permission and
  current contact values before a local change. Preserve unrelated addresses and respect inbound sync ownership. Record
  which assignment added or promoted an address and whether it was already present. Retry a failed local write without
  recreating the mailbox.
- Check for feedback loops. A rule that derives its address from `mail` could change its own input. A dynamic group
  based on `mail` could also change assignment after write-back. Test both cases before enabling such rules.
- Use the same selection logic for ID tokens and UserInfo. Both call `s_claims_for_account` in
  `server/lib/src/idm/oauth2.rs`. It currently emits `email_verified=true` for a scoped primary address. Define when a
  provisioned address qualifies for that assertion on both paths before enabling either feature. Keep the OIDC subject
  unchanged. Selecting an email claim grants no mailbox access.

#### Separate checks for contact write-back and OIDC claims

Test the Staff and Consulting example, then switch Staff to Primary and verify the personal address remains as a
secondary contact. Starting from the original profile, set both rules to Primary and process them in both orders. Verify
that both mailboxes are provisioned, the personal primary remains unchanged and the administrator sees a conflict. Check
ID tokens and UserInfo with and without the `email` scope. Repeat after a failed create and a failed local write. Verify
that an unconfirmed address is never published and that retries preserve other contact addresses.

### Assignment and OAuth2

A destination represents one provider tenant and can evaluate several mailbox rules. Configure the association between
the mail OAuth2 resource server and the destination explicitly. Resolve it on the server. Client metadata and address
hints cannot select a different tenant. Changing the association cannot transfer existing grants.

An operator can reuse a qualifying group in an OAuth2 scope map. A scope map change alone has no provisioning side
effects. An individual provisioning assignment grants neither OAuth2 scopes nor permission to authorise a dynamically
registered client.

[DCR eligibility](https://github.com/andrewreid/kanidm/blob/60a8f5af773c21c74870a78dae4627ce6ebd3f3f/book/src/developers/designs/oauth2_dynamic_registration.md#explicit-eligibility) is a separate decision for each OAuth2 resource
server. Sam can qualify individually or through effective membership of a pilot group, including nested and dynamic
membership. Removing Sam's last qualifying DCR path ends access through dynamic grants while leaving both mailboxes
provisioned. Removing only the Consulting mailbox assignment leaves Staff available if Sam remains eligible.

#### Provisioning and OAuth2 mismatches

**Decision.** Configure provisioning and OAuth2 eligibility independently. Warn authorised administrators about
unexpected mismatches for the destination and resource server. A warning never blocks configuration, changes an
assignment or grants access. Provisioning can precede first sign-in.

| Observed state                                        | Behaviour                                                                                                                                       |
| ----------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------- |
| Active mailbox but no eligible OAuth2 path            | Keep the mailbox and report which access requirement is missing. Distinguish DCR restrictions from restrictions on manually configured clients. |
| Eligible for the mail service but no eligible mailbox | Report the missing assignment. Deny [mailbox authorisation](#mailbox-selection) until an eligible mailbox is confirmed.                         |

Show known lifecycle states such as pending provisioning, scheduled account activation and suspension separately. Keep
underlying provisioning failures visible. Report incomplete evidence as unknown. Never infer a mismatch from an
operator's limited visibility or the absence of a grant. Show details only within the operator's delegated scope.

At sign-in, enforce the actual requested scopes via `process_requested_scopes_for_identity` in
`server/lib/src/idm/oauth2.rs` and check the selected assignment independently. Re-evaluate warnings when either
configuration changes or provisioning completes.

**Pilot checks.** Give Sam mail access eligibility while provisioning is pending. Verify the waiting state and deny
mailbox authorisation. Once provisioned, withhold the required mail scope and verify a warning without suspension.
Restore the scope and confirm the warning clears. Remove the last mailbox assignment while retaining OAuth2 eligibility.
Verify that sign-in cannot grant a mailbox or trigger its creation.

### Client pilot

Use the [client matrix and setup procedure](https://github.com/andrewreid/kanidm/blob/60a8f5af773c21c74870a78dae4627ce6ebd3f3f/book/src/developers/designs/mail_client_pilot.md) for Apple Mail on macOS and iOS, Outlook on Mac,
Windows (classic and new) and iOS, and other IMAP, SMTP and JMAP clients. Start with a single account. Measure manual
steps and verify background reconnection after failover. No native client has passed this pilot. Keep address-based
OAuth disabled while
[provider login reservation](scim_outbound_implementation.md#disposable-provider-evidence-on-26-december-2026) remains
unresolved.

### Access to independent mailboxes

The [RC3 protocol pilot](scim_outbound_implementation.md#two-mailboxes-with-one-kanidm-subject) found that
a single grant could reach either account through IMAP and SMTP OAUTHBEARER with per-domain directories.
That configuration gives the grant access to both accounts. It cannot enforce independent consent or revocation.
XOAUTH2 and JMAP continued to open the default account. Keep the following checks for independent sessions
and test Stalwart folder sharing separately.

#### Separate accounts in one mail client

Try this first. Configure both accounts in a client that can keep two sessions. The client may combine inboxes locally.
Each session retains its own sender identities, folders and credentials. Test replies and the location of sent copies
for every address. Stalwart exposes account addresses as [JMAP identities](https://www.stalw.art/docs/email/jmap/mail/)
and checks the SMTP envelope sender against the account's addresses by default.
[Address and sender rules](https://stalw.art/docs/email/addresses/)

For clients unable to use external OAuth, Stalwart documents
[app passwords](https://www.stalw.art/docs/install/directory/). These credentials are issued and checked by Stalwart.
They need a way to enrol each account, separate revocation and a test of what happens after suspension and
reinstatement. Do not assume revoking a Kanidm session revokes a local credential. Keep credential issuance outside
outbound SCIM. Stalwart documents both
[self-service and administrator issuance](https://stalw.art/docs/auth/authentication/app-password/). Prove that a user
can enrol a second mailbox without routine administrator intervention before selecting this path.

Kanidm application passwords are a different mechanism. Stalwart's
[LDAP bind mode](https://stalw.art/docs/auth/directories/ldap/) searches for an entry and binds using its DN. Kanidm's
application bind expects an `app=` component, as shown in `server/testkit/tests/testkit/ldap_basic.rs`. The search
response uses the server base DN (`server/lib/src/idm/ldap.rs`, `Entry::to_ldap` in `server/lib/src/entry.rs`). An
application search base alone therefore does not establish a compatible bind. Verify DN handling before considering LDAP
as an alternative directory for a domain.

#### Shared mailboxes

Stalwart administrators create shared accounts, choose their aliases, manage membership and review access on departure.
Test [group sending](https://stalw.art/docs/faq/accounts/), IMAP shared folders and JMAP account visibility. A
[folder share](https://stalw.art/docs/email/mailboxes/sharing/) alone gives no assurance of send-as rights. Verify
whether existing applications can see newly shared mail and whether access survives suspension or returns on
reinstatement. Do not share Staff with Consulting to implement independent accounts. Keep shared access out of the SCIM
User mapping and the Kanidm account chooser.

#### Mailbox selection

**First deployment.** Test one issuer, one manually registered client and one confirmed, eligible assignment per person.
Deny ambiguity. A second provisioned User does not grant access. The
[controlled experiment](scim_outbound_implementation.md#disposable-provider-evidence-on-26-december-2026) observed
inconsistent routing with two issuers. Repeat the single-issuer test with real Kanidm tokens before relying on it.

**Follow-up only.** If the single-account checks pass, test explicit selection during authorisation on the same issuer.
List only active, confirmed assignments for this person permitted for the client and destination. An alias in another
domain cannot select a rule. This chooser belongs to the mail integration.

| Eligible mailboxes | Client supplies no mailbox hint | Client supplies a valid mailbox hint |
| ------------------ | ------------------------------- | ------------------------------------ |
| None               | Deny access.                    | No valid hint is possible.           |
| One                | Select it automatically.        | Select the matching mailbox.         |
| Several            | Ask the person to choose.       | Preselect the matching mailbox.      |

A client may supply an address, for example through `login_hint`. Treat a mailbox hint as untrusted input. If it does
not resolve to exactly one eligible assignment, refuse the request even when only one mailbox is available. Do not
reveal who owns the address. Show the selected primary address at consent. Automatic selection never skips required
[consent](https://github.com/andrewreid/kanidm/blob/60a8f5af773c21c74870a78dae4627ce6ebd3f3f/book/src/developers/designs/oauth2_dynamic_registration.md#consent-and-permissions).

Bind the grant to the assignment UUID. Sam can authorise Staff and Consulting separately in the same application.
Recheck the binding at approval, code exchange, refresh and introspection. Refresh keeps the original assignment.
Switching mailboxes requires a new authorisation. If the assignment is no longer eligible or ownership is uncertain,
deny issuance and refresh and return `active=false` at introspection. Never substitute another mailbox.

#### Kanidm OIDC pilot

**Decision.** Use OAuth2 token introspection for Stalwart. For each active mailbox grant, Kanidm returns the selected
mailbox's confirmed primary address in the introspection response's `username` claim. Resolve the assignment UUID to the
linked Stalwart User's last confirmed SCIM `userName` on each check. Never fall back to an alias, profile address or
another assignment.

The mail client presents its access token to Stalwart. Configure the
[Stalwart OIDC directory](https://stalw.art/docs/auth/directories/oidc/) with `opaqueTokenValidation=introspection` and
`claimUsername=username`. Leave `usernameDomain` unset.

**Decision.** Stalwart must use a
[dedicated introspection credential](https://github.com/andrewreid/kanidm/blob/60a8f5af773c21c74870a78dae4627ce6ebd3f3f/book/src/developers/designs/oauth2_dynamic_registration.md#authenticated-introspection) for its Kanidm resource
server. For the pilot, set `introspectionAuthMethod=clientSecretBasic` and configure `introspectionClientId` and
`introspectionClientSecret` in Stalwart. Mail applications receive neither credential. The
[SCIM provisioning credential](#destination-credentials) authenticates Kanidm to Stalwart in the opposite direction.

An excerpt from the response for Sam's Consulting grant follows.

```json
{ "active": true, "username": "sam@consulting.example.org" }
```

Stalwart uses the address to find the existing SCIM account. Keep the person as the OAuth subject. Neither SCIM
`externalId` nor the person's profile `mail` participates in sign-in. This path requires no contact write-back, OIDC
`email` override or custom client scope.

Today `oauth2_token_introspect_jwe` in `server/lib/src/idm/oauth2.rs` returns the person's short name or SPN. Change
`username` only for grants bound to a mailbox. Require online validation for those grants, even if the client omits
`openid`. A locally validated token must never bypass the assignment or freshness checks. If the provider cannot
introspect Kanidm's token format, hold the integration for review. Do not fall back to the profile address, UserInfo or
a less restrictive validation mode. Retain issuer, audience, client, expiry and scope checks.

1. Test Staff alone with real Kanidm tokens over IMAP, SMTP, WebUI and HTTP/JMAP with and without a protocol username
   where supported. Verify `urn:ietf:params:oauth:scope:mail`, issuer, audience and credential isolation.
2. Verify initial access, refresh, mismatched protocol usernames, suspension and revocation. Measure residual access
   through cached results and established sessions. Re-qualification must never revive old grants.
3. Only in the follow-up, use the [chooser](#mailbox-selection) to obtain two independent grants under the same issuer.
   Revoke Consulting and verify Staff still works.
4. Remove the introspection credential and verify that a fresh mailbox sign-in fails without falling back to profile
   claims or anonymous introspection. Configure a replacement and verify the existing valid grant works again without
   changing the SCIM credential or registering the mail application again.
5. Test the WebUI and each required mail client separately. See [OAuth discovery](#oauth-discovery-for-mail-clients).

#### Mailbox introspection across replicas

**Decision.** Any Kanidm replica that passes local replication freshness checks may answer authenticated introspection
for mailbox grants. Only the designated provisioning replica writes to Stalwart. Its outage pauses provisioning while
other eligible replicas can continue checking existing grants.

Check the age of the last provider observation separately from replication health. Successful peer exchanges cannot
refresh a Stalwart observation. Before enabling this flow, specify and test both maximum ages, required suppliers and
the procedure for removing a retired peer. Withhold active results if either bound is unknown or exceeded. Before
returning `active=true`, check the grant, assignment and confirmed address. If replication is unhealthy or freshness
cannot be established, refuse access without returning mailbox claims. Keep the grant intact so another eligible replica
can validate it. Resume service after recovery checks pass. A standalone server has no replication peers to check. The
ordinary grant and ownership checks still apply.

**Proposed implementation.** Track successful incremental exchanges by supplier in `repl_run_consumer_inner`
(`server/core/src/repl/mod.rs`). Count committed changes and an explicit `NoChangesAvailable` response. A quiet
directory can be current. The consumer returns a separate `ConsumerState::UnwillingToSupply` when the supplier refuses.
Never count that response as a successful exchange or as a request to refresh the local consumer. A successful exchange
alone cannot prove that a grant or admission is safe to commit. Discard stale evidence on restart, refresh or restore.
Require fresh evidence for the current topology before serving.

Kanidm's [eventual replication](../../repl/) leaves a window in which an apparently healthy replica can miss a recent
revocation. Measure that window separately from Stalwart caching and session lifetime. Apply the stronger
[address reuse checks](#address-reuse) before transferring an address.

**Pilot checks.**

1. Immediately after B synchronises, delay replication to B and revoke Consulting on A. Test both replicas before and
   after B loses freshness. Verify B stops returning active results and A can still validate Staff while eligible.
2. Suspend Consulting and attempt to assign its login to someone else, including as an alias. Verify rejection after
   failover. Check direct edits in Stalwart independently. Withhold the affected authentication path if the provider can
   silently redirect a still-valid login.

#### OAuth discovery for mail clients

Kanidm will support [dynamic client registration](https://github.com/andrewreid/kanidm/blob/60a8f5af773c21c74870a78dae4627ce6ebd3f3f/book/src/developers/designs/oauth2_dynamic_registration.md) as a generic OAuth2 capability enabled
per resource server. Review OAuth interoperability separately from outbound SCIM. With an external OIDC directory,
Stalwart checks the provider metadata before listing OAuth in the domain's
[automatic configuration document (PACC)](https://stalw.art/docs/server/autoconfig/). The client discovers the issuer,
registers itself, obtains the user's authorisation and presents an access token to Stalwart.
[Stalwart's public client flow](https://stalw.art/docs/auth/oauth/mail-clients/)

Compare the [provider checklist](https://stalw.art/docs/auth/directories/oidc/) with `server/lib/src/idm/oauth2.rs` and
`proto/src/oauth2.rs` on the implementation baseline.

| Requirement                          | Kanidm baseline and proposed proof                                                                                                                                                                                                                     |
| ------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Discovery                            | Verify an HTTPS issuer with a lowercase host and no user information, query or fragment, JSON metadata, and reachable authorisation and token endpoints.                                                                                               |
| Public clients                       | Both discovery builders support code and refresh grants, public client authentication method `none` and PKCE `S256` for appropriately configured clients.                                                                                              |
| Dynamic client registration          | Base discovery omits `registration_endpoint`. The experimental effective discovery methods in `idm/oauth2/dynamic/mod.rs` add it for enabled parents. Test registration without pre-issued credentials.                                                |
| Issuer in the authorisation response | The DCR experiment advertises [RFC 9207](https://www.rfc-editor.org/rfc/rfc9207.html) for eligible HTTPS issuers. Both dynamic and manual clients sharing that issuer receive `iss` on success and error redirects. Manual-only issuers are unchanged. |
| Service scopes                       | Discovery derives scopes from the client's group maps. Check `urn:ietf:params:oauth:scope:mail` and, for enabled DAV services, `calendars`, `contacts` and `files`. Test the actual grants and enforcement.                                            |

**Decision.** Discover the parent issuer before registration. Preserve that issuer and the Stalwart service audience
across installations. Follow the
[client and audience rules](https://github.com/andrewreid/kanidm/blob/60a8f5af773c21c74870a78dae4627ce6ebd3f3f/book/src/developers/designs/oauth2_dynamic_registration.md#identity-and-token-audiences) for dynamic clients. A
per-installation Kanidm resource server would change the issuer. Keep audience validation enabled and verify that a
dynamic client never receives the WebUI's first-party permissions.

**Pilot configuration.** Start with mail services only. If DAV services are enabled, verify that discovery covers their
required scopes even when client testing is limited to mail. Do not advertise unsupported scopes to pass discovery.
Check the [Stalwart provider requirements](https://stalw.art/docs/auth/directories/oidc/) for the deployed version.

First verify that Stalwart advertises the intended issuer in each domain's PACC document. Then test registration,
sign-in, account selection, refresh and removal on real clients. Record the OS, client version and protocol. Outlook
Autodiscover and Exchange client authentication are separate paths. Retain the app-password pilot for clients without
compatible OAuth support.

### Deprovisioning and retention

**Pilot decision.** Automate suspension only. Require operator review for reinstatement and deletion. Keep the link and
last confirmed outcome visible even when no rule currently selects the person. Send no SCIM `DELETE`. A Stalwart
administrator reviews deletion, retention, local holds, shared access and delivery separately. Defer configurable
deletion timers (including the proposed seven-day assignment grace period) and manual-only rules.

| Evidence                                          | Action                                                                                                                                                                               |
| ------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Confirmed loss of the last qualifying path        | Suspend only that account using `active=false`. End grants for that assignment even if the writer is offline.                                                                        |
| Person expired or recycled                        | Suspend all linked accounts. Preserve the links and protect mail throughout the [recycle bin](../../recycle_bin.md) period.                                                          |
| Confirmed purge                                   | Keep the suspension. Flag the account for operator review in Stalwart.                                                                                                               |
| Validity or eligibility restored                  | Re-evaluate all conditions. Require operator review of the original link, suspension and independent holds before reinstatement. Require fresh authorisation after grant revocation. |
| Unknown person, incomplete scope or provider read | Withhold unverified access, preserve remote state and report the uncertainty. Process any independently confirmed suspension.                                                        |

Check person state before interpreting lost group references. Keep historical UUIDs independently of live references
cleaned by `server/lib/src/plugins/refint.rs`. In `server/lib/src/server/recycle.rs`, `purge_recycled` converts entries
to tombstones. A missing search result alone never proves purge.

Record suspension intent before sending it. Record confirmed eligibility loss independently in the directory
authorisation path, covering local commits, replication merges and clock-driven expiry. A worker that sees only the
final state after removal and re-addition cannot detect the intervening revocation. Verify this history survives
replication and recovery. The pilot cannot distinguish a later local hold from Kanidm's suspension through SCIM alone.
Require Stalwart review before reinstatement. Show outstanding work until the provider confirms the result.

[Stalwart SCIM deletion](https://www.stalw.art/docs/auth/scim/mapping/) removes the account and schedules data
destruction. Stalwart's [account archive](https://stalw.art/docs/storage/deleted-items/) can delay destruction via
`archiveDeletedAccountsFor`. Recovery is partial and requires action in Stalwart. Kanidm cannot undo a completed
`DELETE` by sending `active=true`.

#### Deletion at the provider after suspension

**Decision.** Once a suspension is confirmed, an administrator may delete the User at the provider. The assignment then
counts as settled and needs no action in Kanidm. This requires all of the following.

- The directory confirms that the person no longer qualifies, and that removal is recorded for the linked provider ID.
- The User had `active=false` when it was last seen, and no suspension is due since. Seeing it active makes the
  suspension due again, also in an inventory or during a recovery, and even if a direct read then fails.
- The last request for the assignment used the current endpoint. Another endpoint could belong to another provider.
- The writer needs no [recovery](#manual-failover). After a restore or an unplanned handover, its records can be older
  than what an earlier writer saw. Finishing the recovery accepts them as they are, so check `MissingLinkedUser`
  assignments first.
- A direct read does not find the linked provider ID. A complete inventory has neither that ID nor another User with the
  assignment's `externalId`.

Every pass and every manual Retry decides this again. The link, attempts and login reservations stay as they are, and
nothing records that the deletion was intentional. If the User returns, reconciliation suspends it again if it is
active. If the person qualifies again, the assignment is held with `MissingLinkedUser` and no replacement is created.

Reconciliation can't know about a User that was activated and deleted again between two passes. The same applies if it
was only seen by a credential test, by a list that failed, or by a request during which the configuration changed. The
assignment then counts as settled, because no User is left that could be suspended.

A User that disappears while its person qualifies, or before its suspension is confirmed, also stays held with
`MissingLinkedUser`. Delete a User at the provider only after its suspension is confirmed, when it is no longer in
`pending_suspensions`, and before changing the endpoint.

Versions up to 1.14.0-rc.3 also held assignments that meet these conditions. No migration or change to their records is
needed. After an upgrade, the designated writer's next complete pass settles them and updates the `held` count.

### Incoming mail during suspension

[Stalwart SCIM suspension](https://stalw.art/docs/auth/scim/provisioning/) disables authentication and preserves stored
mail. Keep incoming delivery enabled during suspension. The Stalwart administrator controls `emailReceive`. Verify
delivery, app passwords, established sessions and group access separately. A successful SCIM response cannot establish
that all access has ended.

### Lifecycle and pilot checks

Verify each assignment source alone and in combination. Change a nested group and a dynamic group's qualifying attribute
without editing the provisioning rule. Check that the remote ID stays stable until the last match ends. Repeat with an
incomplete directory read and verify that no mailbox is suspended or alias removed.

Test fixed and direct values, chained transformations, Unicode whitespace, literal braces in source data and missing or
unreadable fields. Verify that a collision after transformation cannot redirect mail. Repeat the missing surname example
with the alias optional, required and ineligible. Check warnings, recovery when the value appears, preservation of an
existing alias during other updates and suspension while the input is missing.

| Event                                             | Expected outcome                                                                                                                       |
| ------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------- |
| Both rules match                                  | Create two Users with distinct IDs. Send to each primary and alias before first sign-in and check delivery only to its intended store. |
| The second create times out                       | Reconcile that assignment by its own `externalId`. Preserve the first mailbox.                                                         |
| Last grant for a managed alias ends               | Remove only that alias. Verify delivery to independently added aliases continues.                                                      |
| Administrator edits Stalwart directly             | Correct the display name and restore a removed managed alias. Preserve an additional local alias and any manual suspension.            |
| Linked mailbox unexpectedly disappears            | Report the loss and verify that reconciliation does not create a replacement.                                                          |
| Suspended mailbox is deleted at the provider      | Settle the assignment and keep its link. Verify that it is held again if the person requalifies, and never replaced.                   |
| Person changes their name                         | Preserve the login and provider ID. Check an approved new alias and the updated display name.                                          |
| Local administrator changes a login               | Detect the discrepancy, stop using the disputed mapping and check address reservations.                                                |
| Consulting assignment ends                        | Suspend Consulting only. Keep Staff working and verify unrelated Stalwart group membership is unchanged.                               |
| Recycle, revive, expire, extend validity or purge | Check eligibility and holds independently. Confirm no automatic deletion, including after failover.                                    |
| Remove and re-add while the writer is down        | Verify old grants stay unusable after convergence. Measure exposure through app passwords, open connections and caches.                |
| Concurrent alias change                           | Exercise a version conflict and retry. Preserve independently managed addresses, including across domains.                             |

## Remaining decisions and verification

### Decisions for the pilot

The exporter can begin with the provider contract and synthetic fixtures. Use pilot evidence to settle the following
before rollout.

- What threshold should this destination use for [rule changes](#confirm-large-changes-of-scope)? Exercise the proposed
  zero threshold before tuning it.
- Which setup works for each client? Require [New Outlook on Windows](https://github.com/andrewreid/kanidm/blob/60a8f5af773c21c74870a78dae4627ce6ebd3f3f/book/src/developers/designs/mail_client_pilot.md#which-path-to-try-first)
  including Microsoft Cloud handling where used. Test sending and receiving on every listed platform, recording classic
  Outlook separately. Verify any Stalwart app password fallback on the target deployment. Require a separate successful
  native DCR flow before claiming that capability.
- What residual access window is acceptable during replication lag, writer outages and cached sessions? Measure each
  path before accepting it. Decide who reviews suspended accounts and shared memberships in Stalwart.

### Evidence required before enabling features

- For SCIM, prove writer authority after restart, refresh and restore. Hold ambiguous links and writes. Preserve
  administrative suspensions. For Stalwart address-based access, prove enforcement of login reservations.
- Verify single-account routing, issuer and audience checks and replication freshness bounds. Verify distinct grants and
  account isolation before enabling the multi-account follow-up. Run
  [mail compatibility checks](https://github.com/andrewreid/kanidm/blob/60a8f5af773c21c74870a78dae4627ce6ebd3f3f/book/src/developers/designs/oauth2_dynamic_registration.md#mail-profile-compatibility).
- For the directory work, identify every replica that can edit approval inputs. Test concurrent updates and partitions.
  Keep admissions pending where activation cannot be ordered safely.

### Decisions for follow-up

Before enabling [contact write-back and OIDC overrides](#directory-contact-and-oidc-email), decide how Secondary behaves
without a primary, which managed values survive manual edits or suspension, and whether to omit an unavailable
application-specific email claim or refuse sign-in. These choices cannot change the mailbox selected for introspection.
Keep broader alerting and logging policy in the platform-wide discussion.
