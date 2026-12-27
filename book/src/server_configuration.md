# Server Configuration

In this section we will configure your server and create its container instance.

## Configuring server.toml

There are two methods for configuration:

1. Providing a configuration file in the volume named `server.toml`. (Within the container it should be
   `/data/server.toml`)
2. Using environment variables to specify supported configuration options (uppercased, prefixed with `KANIDM_`).

You can use one or both methods, but environment variables take precedence over options specified in files.The full
options and explanations are in the
[kanidmd_core::config::ServerConfig](https://kanidm.github.io/kanidm/master/rustdoc/kanidmd_core/config/struct.ServerConfig.html)
docs page for your particular build.

> [!WARNING]
>
> You MUST set the `domain`, `origin`, `tls_chain` and `tls_key` options via one method or the other, or the server
> cannot start!

The following is a commented example configuration.

```toml
{{#rustdoc_include ../../examples/server_container.toml}}
```

This example is located in
[examples/server_container.toml](https://github.com/kanidm/kanidm/blob/master/examples/server_container.toml).

> [!WARNING]
>
> You MUST set the "domain" name correctly, aligned with your "origin", else the server may refuse to start or some
> features (e.g. WebAuthn, OAuth2) may not work correctly!

### Check the configuration is valid

You should test your configuration is valid before you proceed. This defaults to using `-c /data/server.toml`. The
`kanidmd` volume was created in the [evaluation quickstart](evaluation_quickstart.md)

```bash
docker run --rm -i -t -v kanidmd:/data \
    kanidm/server:latest /sbin/kanidmd configtest
```

### Web UI and server role

The `role` option decides whether a server has the web UI. It is a top-level option of `server.toml`:

| `role`             | Web UI and sign-in to applications |
| ------------------ | ---------------------------------- |
| `WriteReplica`     | Yes. This is the default           |
| `ReadOnlyReplica`  | Yes                                |
| `WriteReplicaNoUI` | No                                 |

A `WriteReplicaNoUI` server serves the APIs only. It has no pages under `/ui`, does not serve `/oauth2/authorise`, and
can't receive people who return from an external provider at `/oauth2/callback`. Send browsers to another server. The
addresses under `/.well-known` that password managers use also lead to `/ui`, so they need a server that has it.

The web UI needs a browser with JavaScript. If it is missing from the installation, a server with one of the other roles
refuses to start. You can change [the site name and image](customising.md), but not its styles.

### Outbound SCIM with a private CA

Outbound SCIM destinations use the platform trust store by default. For a destination served by a private CA, add a
top-level `[scim_outbound_ca]` table to the version 2 or unversioned `server.toml` file.

```toml
[scim_outbound_ca]
"00000000-0000-4000-8000-000000000001" = "/etc/kanidm/scim-ca/mail-ca.pem"
```

Replace the example UUID with the destination ID from its detail page URL under **Provisioning**, or the
`applied.destination` field in the API response when you create it. Use an absolute path accessible to `kanidmd`.
The bundle must consist of one or more PEM `CERTIFICATE` blocks containing trusted CA certificates. Whitespace is
allowed between and around the blocks. Kanidm uses only that bundle to establish trust for that destination,
including credential tests and provisioning requests. TLS certificate and hostname verification still apply.

For containers, mount the CA directory read-only outside `/data`. Add the same mount to the server and `configtest`
container commands. With the example path above, use `-v /etc/kanidm/scim-ca:/etc/kanidm/scim-ca:ro`.

1. Create the destination and leave it disabled while you obtain its ID and configure trust.
2. Install the entry and bundle on every server that might write to this destination, including planned failover
   servers. The setting and bundle are local to each server. Protect both from modification by the service account.
   Compare the configured UUID with the destination ID and compare the bundle's SHA-256 checksum across writers.
3. On each server, stop `kanidmd` and run `kanidmd --config-path /path/to/server.toml configtest` using its runtime
   user and mounts. Both `configtest` and normal startup fail if the table has invalid or duplicate destination IDs
   or a listed bundle is unreadable, empty or invalid. For this table, `configtest` checks UUID syntax and bundle
   validity. A syntactically valid UUID typo can leave the intended destination on platform trust. Start the server
   after the check passes. Changes to the table or PEM files require a restart.
4. Configure the destination's credential and [designate and activate the writer](developers/designs/scim_outbound.md#writer-activation).
   Enable the destination and use **Connection > Test** on the active writer to verify the provider connection and
   credential. Before [failover](developers/designs/scim_outbound.md#manual-failover), confirm the replacement has
   loaded the same trust bundle for the destination.

To rotate CAs, add the new CA to the bundle alongside the current CA. Compare checksums, validate and restart every
eligible writer with the combined bundle before changing the provider's TLS certificate. Verify the connection on
the active writer after the provider switches. Once all provider endpoints for the destination serve certificates
issued under the new CA, remove the previous CA, then repeat the checksum, validation and restart steps.

## Run the Server

Now we can run the server so that it can accept connections. The container defaults to using a configuration file in
`/data/server.toml`.

```bash
docker run -p 443:8443 -v kanidmd:/data kanidm/server:latest
```

### Using the `NET_BIND_SERVICE` capability

If you plan to run without using docker port mapping or some other reverse proxy, and your `bindaddress` or
`ldapbindaddress` port is less than `1024` you will need the `NET_BIND_SERVICE` in docker to allow these port binds. You
can add this with `--cap-add` in your docker run command.

```bash
docker run --cap-add NET_BIND_SERVICE \
  --network [host OR macvlan OR ipvlan] \
  -v kanidmd:/data \
  kanidm/server:latest
```

> [!TIP]
>
> However you choose to run your server, you should document and keep note of the docker run / create command you chose
> to start the instance. This will be used in the upgrade procedure.

### Default Admin Accounts

Now that the server is running, you can initialise the default admin accounts. There are two parallel admin accounts
that have separate functions. `admin` which manages Kanidm's configuration, and `idm_admin` which manages accounts and
groups in Kanidm.

You should consider these as "break-glass" accounts. They exist to allow the server to be bootstrapped and accessed in
emergencies. They are not intended for day-to-day use.

These commands will generate a new random password for the admin accounts. You must run the commands as the same user as
the kanidmd process or as root. This defaults to using `-c /data/server.toml`.

```bash
docker exec -i -t <container name> \
  kanidmd recover-account admin
#  new_password: "xjgG4..."
```

```bash
docker exec -i -t <container name> \
  kanidmd recover-account idm_admin
#  new_password: "9Eux1..."
```
