# Server Updates

## Supported Version Upgrades

When upgrading, Kanidm requires you to upgrade through each server version in sequence. For example, if you have a 1.5
instance, and you want to upgrade to 1.7, you must upgrade from 1.5 to 1.6, and then 1.6 to 1.7. Skip upgrades such as
1.5 to 1.7 are not supported.

More details about supported versions of Kanidm can be found in our [support](support.md) page.

## General Update Notes

During some upgrades the Kanidm project must apply new constraints or limits on your data. If we are unable to migrate
these without disruption, we rely on administrators to make informed choices before the upgrade can proceed.

When these are required, we will give you one release cycle ahead of time to make changes. To check for changes that
will affect your instance you should run.

```bash
kanidmd domain upgrade-check

# Running domain upgrade check ...
# domain_name            : localhost
# domain_uuid            : 7dcc7a71-b488-4e2c-ad4d-d89fc49678cb
# ------------------------
# upgrade_item           : gidnumber range validity
# status                 : PASS
```

If _any_ task yields a `FAIL` then a future upgrade will also fail. A `FAIL` status will provide you a list of actions
and affected entries that must be resolved before the next upgrade can complete successfully. If all tasks yield a
`PASS` status then you can begin the upgrade process.

## Replacement of the Web UI

This fork replaces the earlier web UI with a new one at the same address. No data is changed. Old addresses of the
earlier UI are not redirected, so do the following when you upgrade.

Before you upgrade:

1. If people sign in through an external provider, register `https://idm.example.com/oauth2/callback` with every such
   provider, using the origin of your server. The earlier address, `/ui/login/oauth2_landing`, is no longer served, and
   sign-in through a provider fails until the new one is registered. Keep the earlier address registered until you are
   sure that you don't need to go back.
2. Find the applications in which someone entered the authorisation address by hand, and change it from
   `https://idm.example.com/ui/oauth2` to `https://idm.example.com/oauth2/authorise`. Version `1.14.0-rc.2` of this fork
   already accepts the new address, so you can do this before you upgrade from it. If you upgrade from an earlier
   version or from upstream, do it straight after the upgrade instead. After it, people can't sign in to an application
   that has the earlier address. Applications that use the discovery document need no change.
3. Check that people can use a recent browser with JavaScript. Every way of signing in requires it.
4. If you mount a file at `/hpkg/override.css`, remove the mount. It
   [no longer has any effect](customising.md#custom-css). The site display name and image still work.

If you have several servers, upgrade all of them before you let people sign in again. The discovery document of a server
that is not upgraded has the earlier address, which the new version does not serve. After the last server is upgraded,
restart applications that use the discovery document, so that they read it again.

Update bookmarks and links to pages of the earlier UI. Links in emails, for example to reset credentials, continue to
work.

A request to sign in to an application must now fit in a cookie of 4 KB, which leaves about 2 KB for `state`, `nonce`
and its other parameters. An application that sends more shows people that it can't sign them in, and the log of the
server says that the request is too large. Shorten what the application stores in `state`.

Scripts that called `/oauth2/authorise` for its JSON response, or `/oauth2/authorise/permit` and
`/oauth2/authorise/reject`, must change. These no longer exist, and only a browser can authorise an application.

The method `oauth2_image_get` of the Python package `kanidm_openapi_client` no longer returns an image, because its
address was a part of the earlier UI. Use `GET /v1/oauth2/{name}/_image` instead.

With the role `WriteReplicaNoUI`, a server has no pages. It also no longer serves `/oauth2/authorise`, so send browsers
to a server with another role.

To go back to the earlier UI, run the previous version of the server. If it is earlier than `1.14.0-rc.2`, also change
the authorisation addresses back. If the upgrade also raised the domain level or patch level, follow the rollback steps
for that change.

## 1.14 Pilot Patch Level 11

Patch level 11 adds domain UI branding at domain level 1.14 (18). The upgrade leaves the site unbranded until a
publisher sets a theme. Members of `domain_admins`, including inherited members of `system_admins`, can publish or reset
the theme after upgrade. Review membership before upgrading.

Follow the [patch level 4 operator steps](#114-pilot-patch-level-4) and the
[branding upgrade and rollback procedure](developers/designs/ui_branding.md#upgrade-and-rollback). If you upgrade from
before patch level 10, also read the notes for every patch level you skip. Startup logs
`Domain patch level has been raised to 11`.

Pause traffic and replication and upgrade every replica before publishing. Keep older peers isolated, including from
full refresh. A full refresh from a patch 10 peer can leave a newer server at patch 10 until restart. Branding publish
is disabled in that state. Never start an older build on an upgraded database.

## 1.14 Pilot Patch Level 10

Patch level 10 lets a client with ADFS compatibility issue
[access tokens of another client](integrations/oauth2.md#access-tokens-of-another-client), at domain level 1.14 (18). No
client does this after the upgrade, until an administrator sets it.

Follow the steps for [patch level 4](#114-pilot-patch-level-4) to upgrade and roll back, and the notes about replicas
for [patch level 6](#114-pilot-patch-level-6). If you upgrade from before patch level 9, one upgrade makes all of these
changes, so also read the notes for each level that you skip. The first replica logs
`Domain patch level has been raised to 10`.

Upgrade every replica before you use the setting. An earlier build doesn't know that another client got such an access
token, so it doesn't check that client when a service asks about the token. Before you return to an earlier build,
remove the setting from every client and wait 15 minutes, until these access tokens have expired.

Existing sessions and tokens continue to work.

The upgrade gives the built-in OAuth2 administrators access to the attribute `oauth2_rs_adfs_token_client`. They can
then let applications with the relaxed checks of the ADFS endpoints use the services of another client, so check who is
a member of `idm_oauth2_admins`.

## 1.14 Pilot Patch Level 9

Patch level 9 lets people
[sign in with an email address](accounts/authentication_and_credentials.md#sign-in-with-an-email-address), at domain
level 1.14 (18). This is off after the upgrade, and people still need their username until an administrator turns it on.

Follow the steps for [patch level 4](#114-pilot-patch-level-4) to upgrade and roll back, and the notes about replicas
for [patch level 6](#114-pilot-patch-level-6). If you upgrade from before patch level 8, one upgrade makes all of these
changes, so also read the notes for each level that you skip. The first replica logs
`Domain patch level has been raised to 9`.

Existing sessions and tokens continue to work.

The upgrade gives the built-in domain administrators access to the attribute `domain_allow_email_login`. They can then
let anyone who can open the sign-in page check whether an email address has an account, so check who is a member of
`domain_admins`.

## 1.14 Pilot Patch Level 8

Patch level 8 lets
[replaced refresh tokens of an OAuth2 client](integrations/oauth2.md#applications-that-use-old-refresh-tokens) work for
some time, at domain level 1.14 (18). No client has this after the upgrade, and an old refresh token still ends the
access of the client until an administrator sets a time.

Follow the steps for [patch level 4](#114-pilot-patch-level-4) to upgrade and roll back, and the notes about replicas
for [patch level 6](#114-pilot-patch-level-6). If you upgrade from before patch level 7, one upgrade makes all of these
changes, so also read the notes for each level that you skip. The first replica logs
`Domain patch level has been raised to 8`.

Existing sessions and tokens continue to work. The server only records what it needs for this when a client that has the
setting gets new tokens.

The upgrade gives the built-in OAuth2 administrators access to the attribute `oauth2_refresh_token_reuse`. They can then
make it harder to detect a stolen refresh token, so check who is a member of `idm_oauth2_admins`.

## 1.14 Pilot Patch Level 7

Patch level 7 lets the [access of an OAuth2 client](integrations/oauth2.md#keeping-people-signed-in) last longer than
the login session, at domain level 1.14 (18). Nothing lasts longer after the upgrade, until an administrator sets a time
for both the client and the account policy.

Follow the steps for [patch level 4](#114-pilot-patch-level-4) to upgrade and roll back, and the notes about replicas
for [patch level 6](#114-pilot-patch-level-6). If you upgrade from before patch level 6, one upgrade makes all of these
changes, so also read the notes for each level that you skip. The first replica logs
`Domain patch level has been raised to 7`.

A server now accepts an authorisation code only once, also for clients that an administrator configured. If such a
client uses it again before it expires, the session from the first time ends. As always, a service that validates access
tokens itself can accept one for up to 15 minutes after that. Two replicas that haven't replicated since can both accept
a code. They then share one session, which ends once a server that knows about both gets a refresh token that is no
longer valid. If a client got its code before the upgrade and didn't exchange it, the person has to sign in to that
client again.

The upgrade gives access to these attributes in the built-in profiles:

- OAuth2 administrators can set `oauth2_grant_lifetime` of a client.
- Account policy administrators can set `oauth2_grant_lifetime_limit` of a group.
- People can end their own OAuth2 sessions. Before, they could only end the login session. This also withdraws the
  [remembered consent](integrations/oauth2.md#remembered-consent) for that client.

## 1.14 Pilot Patch Level 6

Patch level 6 adds [ADFS compatibility](integrations/oauth2.md#adfs-compatibility) for OAuth2 clients at domain level
1.14 (18). No client has it enabled after the upgrade, and existing clients, grants and tokens continue to work.

Follow the steps for [patch level 4](#114-pilot-patch-level-4) to upgrade and roll back. If you upgrade from before
patch level 5, one upgrade makes both changes, so also read [its notes](#114-pilot-patch-level-5). Upgrade all replicas
together, and keep replication paused until then. Don't rely on the server to refuse another patch level: release builds
do so for changes but not for a full replication refresh, and development builds such as `1.13.0-dev` never do. The
first start of each replica rebuilds the indexes, which can take a while for a large database. The first replica logs
`Domain patch level has been raised to 6`. One that gets the patch level by replication first can start without this
message, and only rebuilds the indexes.

The upgrade gives the built-in OAuth2 administrators access to the attributes `oauth2_rs_adfs_compat` and
`oauth2_rs_adfs_client_id`. They can then weaken a client, so check who is a member of `idm_oauth2_admins`. The built-in
access control profile can't be changed.

## 1.14 Pilot Patch Level 5

Patch level 5 changes how Kanidm [remembers OAuth2 consent](integrations/oauth2.md#remembered-consent). It adds the
attribute `oauth2_consent` to people and service accounts. People can read and remove their own, and
[some administrators](integrations/oauth2.md#remembered-consent) can do so for them.

- **Everybody is asked once more** for each application, unless you disabled its consent prompt. The earlier records in
  `oauth2_consent_scope_map` don't have the redirect address, so they no longer count.
- **Public clients with their own URI scheme or an `http` address now ask every time.** Clients that ask for a resource
  at a registered `https` address now ask only once for the same access. This excludes `localhost` and loopback IP
  addresses.
- **Upgrade all replicas together, with replication paused.** Pilot builds with a `-dev` version don't compare patch
  levels, so they don't refuse to replicate with an earlier build, which can't read the new attribute. Follow steps 2
  and 3 of [patch level 4](#114-pilot-patch-level-4), but look for `Domain patch level has been raised to 5` in the
  logs. If you upgrade from before patch level 4, also follow its step 4. Until then, applications that ask for a
  resource can't sign people in.

To roll back, [restore each pre-upgrade backup](backup_and_restore.md) with the build that created it.

## 1.14 Pilot Patch Level 4

Patch level 4 adds OAuth2 resource indicators at domain level 1.14 (18). Earlier builds ignored `resource` from manually
configured OAuth2 clients. The pilot build checks it against the client's allowlist and issues an access token for that
audience. Grants without an explicit resource keep the default audience.

1. Identify the target build by source commit or image digest. The functional review build reports `1.13.0-dev` and
   targets domain level 18. A pilot RC build can have the same package version as an earlier RC with a different schema.
2. Before upgrading, run the upgrade check and inventory the `resource` values your manually configured clients send.
   Pause client traffic and replication, then [back up each replica](backup_and_restore.md) and keep the original builds
   for rollback. Keep every old peer isolated, including peers that already report domain level 18. Avoid a full
   replication refresh between builds.
3. Start every replica on the target build with traffic and replication still paused. Startup migrates each local
   database. Check `kanidmd domain show` for domain level 18 and look for `Domain patch level has been raised to 4` in
   the startup logs on replicas that needed the patch migration. Resume replication once all peers have upgraded.
4. Before reopening client traffic, [allowlist each exact resource URI](integrations/oauth2.md#resource-indicators) the
   client intends to use, or remove the parameter from the client to keep the default audience. For clients using the
   authorization-code flow, obtain a fresh grant with `resource` in the authorization request. Confirm the allowlist has
   replicated and check the expected token audience against each issuer that will serve the client.

To roll back, [restore each pre-upgrade backup](backup_and_restore.md) with the build that created it. Logical backups
are checked against the package's major and minor version (`1.13` for `1.13.0-dev`, `1.14` for `1.14.0-rc.1`). Builds
with matching package versions can have different schemas. On replicas that served dynamic registration, complete
[DCR recovery](backup_and_restore.md#dcr-recovery-after-restore-or-a-physical-copy) before reopening DCR traffic.

### Host Names and Several Resources

A later build of 1.14 accepts [host names](integrations/oauth2.md#mail-servers) as resources, and grants for more than
one resource. This changes neither the domain level nor the patch level, and existing resources, grants and tokens
continue to work. Clients that ask for one resource, or for none, need no change.

- Upgrade every replica before you add a host name. A replica with an earlier build doesn't accept the OAuth2 client
  that has it. Replication puts that client into conflict there, and a full replication refresh of that replica fails.
- Also upgrade every replica before clients ask for several resources in one grant. An earlier build refuses such a
  grant. If it changes another OAuth2 session of the same person, it also removes the resources from its copy, and the
  grant then stops working on every replica. The person has to authorise the application again. Grants for one URI work
  everywhere.
- To return to an earlier build, first remove every host name and let the change replicate. Also set the applications to
  ask for one URI or for no resource, as the earlier build refuses anything else. Grants for several resources stop
  working, and people have to authorise the application again.
- The resources of a connected app are now in the array `resources` in the dynamic registration API and the output of
  `kanidm system oauth2 dcr grants`. This replaces the string `resource`. The consent steps of the browser API have the
  same change. Use the command line tool of the same build as the server, and reload pages that were open during the
  upgrade.

## Docker Update Procedure

Docker doesn't follow a "traditional" method of updates. Rather you remove the old version of the container and recreate
it with a newer version. This document will help walk you through that process.

> [!TIP]
>
> You should have documented and preserved your Kanidm container create / run command from the server preparation guide.
> If not, you'll need to use `docker inspect` to work out how to recreate these parameters.

### Upgrade Check

Perform the pre-upgrade check.

```bash
docker exec -i -t <container name> \
  kanidmd domain upgrade-check

# Running domain upgrade check ...
# domain_name            : localhost
# domain_uuid            : 7dcc7a71-b488-4e2c-ad4d-d89fc49678cb
# ------------------------
# upgrade_item           : gidnumber range validity
# status                 : PASS
```

### Updating a 1.13 Development Build

Servers now keep a record of each API token, synchronisation token and application password that was revoked, deleted or
replaced. Without it, one of these could become usable again after replication. The record has the ID and the time, but
no other details. Tokens and passwords that are in use are stored as before, and the update itself changes no data.

Earlier 1.13 development builds can't read these records. If you use one of those builds:

- Take a [backup](backup_and_restore.md) before you update.
- Update all servers in the replication topology together. When a record is sent to a server that still has an earlier
  build, replication to that server stops until it is updated.
- Don't return to an earlier build while a record exists. That build can't use the database, or a backup that has a
  record. To go back, restore the backup from before the update, and [refresh](repl/administration.md) the other servers
  from it. Changes since that backup are lost, so revoke again what was revoked in that time.

A record is removed when its account changes more than 7 days after the revocation. If the account doesn't change, the
record stays.

OAuth2 tokens that a service account got in exchange for an API token now end when that API token is revoked or expires.
Tokens from an exchange before the update have no record of their API token, so they are refused. The service account
must exchange its API token again. No data is changed for this.

### Preserving the Previous Image

You may wish to preserve the previous image before updating. This is useful if an issue is encountered in upgrades.

```bash
docker tag kanidm/server:latest kanidm/server:<DATE>
docker tag kanidm/server:latest kanidm/server:2022-10-24
```

### Update your Image

Pull the latest version of Kanidm.

```bash
docker pull kanidm/server:latest
docker pull kanidm/radius:latest
docker pull kanidm/tools:latest
```

### Perform a backup

See [backup and restore](backup_and_restore.md)

### Update your Instance

> [!WARNING]
>
> Downgrades are not possible. It is critical you know how to backup and restore before you proceed with this step.

Docker updates operate by deleting and recreating the container. All state that needs to be preserved is within your
storage volume.

```bash
docker stop <previous instance name>
```

You can test that your configuration is correct with the new version, and the server should correctly start.

```bash
docker run --rm -i -t -v kanidmd:/data \
    kanidm/server:latest /sbin/kanidmd configtest
```

You can then follow through with the upgrade by running the create / run command with your existing volume.

```bash
docker run [Your Arguments Here] -v kanidmd:/data \
    OTHER_CUSTOM_OPTIONS \
    kanidm/server:latest
```

Once you confirm the upgrade is successful you can delete the previous instance

```bash
docker rm <previous instance name>
```

If you encounter an issue you can revert to the previous version. Upgrades are performed in a single transaction and no
changes to your data are made unless the upgrade was successful.

```bash
docker stop <new instance name>
docker start <previous instance name>
```

If you deleted the previous instance, you can recreate it from your preserved tag instead.

```bash
docker run [Your Arguments Here] -v kanidmd:/data \
    OTHER_CUSTOM_OPTIONS \
    kanidm/server:<DATE>
```

In rare and exceptional cases, if the server from your previous version fails to start, you will need to restore from
backup.
