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

To roll back, [restore each pre-upgrade backup](backup_and_restore.md) with the build that created it.
Logical backups are checked against the
package's major and minor version (`1.13` for `1.13.0-dev`, `1.14` for `1.14.0-rc.1`). Builds with matching package
versions can have different schemas. On replicas that served dynamic registration, complete
[DCR recovery](backup_and_restore.md#dcr-recovery-after-restore-or-a-physical-copy) before reopening DCR traffic.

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
