# Deployment

## Node Setup

On the servers that you wish to participate in the replication topology, you must enable replication in their
server.toml to allow identity certificates to be generated.

```toml
# server.toml

[replication]
# The hostname and port of the server that other nodes will connect to.
origin = "repl://localhost:8444"
# The bind address of the replication port.
bindaddress = "127.0.0.1:8444"
```

Once configured, deploy this config to your servers and restart the nodes.

> [!NOTE]
>
> The example uses localhost as the bindaddress. You need to change it accordingly if you want to have it reachable over
> the network. If you want to test replication locally, use different ports on each server.toml config file.

## Manual Node Configurations

> [!NOTE]
>
> In the future we will develop a replication coordinator so that you don't have to manually configure this. But for
> now, if you want replication, you have to do it the hard way.

Each node has an identify certificate that is internally generated and used to communicate with other nodes in the
topology. This certificate is also used by other nodes to validate this node.

Let's assume we have two servers - A and B. We want B to consume (pull) data from A initially as A is our "first
server".

First display the identity certificate of A.

```bash
# Server A
docker exec -i -t <container name> \
  kanidmd show-replication-certificate
# certificate: "MII....."
```

Now on node B, configure the replication node config.

```toml
[replication]
# ...

[replication."repl://origin_of_A:port"]
type = "mutual-pull"
partner_cert = "MII... <as output from A show-replication-cert>"
```

Now we must configure A to pull from B.

```bash
# Server B
docker exec -i -t <container name> \
  kanidmd show-replication-certificate
# certificate: "MII....."
```

Now on node A, configure the replication node config.

```toml
[replication]
# ...

[replication."repl://origin_of_B:port"]
type = "mutual-pull"
partner_cert = "MII... <as output from B show-replication-cert>"
```

Then restart both servers. Initially the servers will refuse to synchronise as their databases do not have matching
`domain_uuids`. To resolve this you can instruct B to manually refresh from A with:

```bash
# Server B
docker exec -i -t <container name> \
  kanidmd refresh-replication-consumer
```

## Partially Automated Node Configurations

> [!NOTE]
>
> In the future we will develop a replication coordinator so that you don't have to manually configure this. But for
> now, if you want replication, you have to do it the hard way.

This is the same as the manual process, but a single server is defined as the "primary" and the partner server is the
"secondary". This means that if database issues occur the content of the primary will take precedence over the
secondary. For our example we will define A as the primary and B as the secondary.

First display the identity certificate

```bash
# Server A
docker exec -i -t <container name> \
  kanidmd show-replication-certificate
# certificate: "MII....."
```

Now a secondary, configure the replication node config.

```toml
[replication]
# ...

[replication."repl://origin_of_A:port"]
type = "mutual-pull"
partner_cert = "MII... <as output from A show-replication-cert>"
automatic_refresh = true
```

Now we must configure A to pull from B.

```bash
# Server B
docker exec -i -t <container name> \
  kanidmd show-replication-certificate
# certificate: "MII....."
```

Now on node A, configure the replication node config. It is critical here that you do NOT set `automatic_refresh`.

```toml
[replication]
# ...

[replication."repl://origin_of_B:port"]
type = "mutual-pull"
partner_cert = "MII... <as output from B show-replication-cert>"
# automatic_refresh = false
```

Then restart both servers. B (secondary) will automatically refresh from A (primary) and then replication will continue
bi-directionally from that point.

## Explicit public OAuth relay peers (downstream development)

The narrow public OAuth relay has a separate, explicit peer directory. It reuses
an existing replication transport, including its listener, origin and local
certificate. It adds no port, service or entry replication link. At domain level 18,
[dynamic registration](../developers/designs/oauth2_dynamic_registration.md)
requires explicit opt-in on each OAuth2 resource server. Configuring relay
peers alone leaves registration disabled.

```toml
[replication]
origin = "repl://a.example.test:8444"
bindaddress = "0.0.0.0:8444"
# Ordinary pull/allow-pull/mutual-pull tables can follow as before.

[[oauth2_relay.peers]]
endpoint = "repl://c.example.test:8444"
peer_cert = "<exact public replication leaf from c show-replication-certificate>"
```

Each row permits sending narrow public relay requests to that endpoint and
receiving them from that exact leaf. Configure the reciprocal row on C for A.
Relay peers are independent of entry replication roles. Omitting `oauth2_relay`
or using `[oauth2_relay]` with `peers = []` disables relay, including when
replication has `mutual-pull` peers. A nonempty directory requires a replication
transport; its ordinary peer map may be empty. A singleton executing local DCR
does not need relay or replication transport.

The directory allows at most 32 peers. Endpoints require `repl://`, a DNS name
and an explicit nonzero port, with no credentials, query, fragment or path beyond
`/`. When peers are nonempty, the local `replication.origin` must follow these
same DNS, explicit port and URL component rules. DNS case and IDNA are normalized,
a final DNS dot is removed, and empty and root paths are equivalent. IP literals, duplicate canonical endpoints, duplicate
exact leaves and the local canonical replication endpoint are rejected. Invalid
certificate encoding and unsuitable TLS key usages are configuration errors.
An expired or not-yet-valid remote certificate emits a warning; normal TLS
validity and hostname checks still reject that peer at runtime. Exact leaf pins
remain mandatory. Unknown fields, including a misspelled top-level table, are
configuration errors in both supported TOML versions. Validation runs after
file, environment and CLI merges for both `configtest` and server startup.

Relay permission does not grant entry reads, general writes, profile membership
or privileged client authentication. Entry replication permission does not grant
relay permission. TLS trust is separate from both operation permissions. When
relay trust is enabled, connections without relay ALPN must present an exact
configured entry-consumer leaf before any ordinary replication frame is decoded,
including Ping. This also rejects child certificates issued by a trusted peer's
key. Enabling relay therefore removes legacy Ping access for TLS-authenticated
certificates that lack an exact entry-consumer pin. When no relay trust is
configured, legacy Ping behavior is unchanged. If one endpoint has different pins
in the two sections, a warning identifies the endpoint without printing the certificates; the sections retain their separate
authority. Relay request processing revalidates the original public client
request, including PKCE and DPoP. A peer's asserted original client address must
not supply authorization context; the receiver uses the actual peer source
address for authorization.

Relay replaces the need for an entry replication full mesh, not state
propagation. Every serving ingress still needs directed entry replication paths
from every writer whose sessions, revocations and key state it serves. For
example, use a one-way ring (B pulls A, C pulls B, A pulls C) with independent
direct relay reachability to the possible approval and nonce owners. Each
configured endpoint is a possible direct destination, not a complete writer
roster or quorum. Relay does not forward through intermediate peers. Missing,
unreachable or non-reciprocal routes retain the existing unavailable result;
unrelated offline candidates do not require a majority.

This configuration is a startup snapshot. SIGHUP rebuilds credentials and relay
state from that snapshot; it does not reparse `server.toml`. Editing or removing
peers and updating remote certificate pins require process restart. To revoke
both permissions, remove the leaf from both the replication and relay sections
where applicable, then restart every receiver that trusted it. SIGHUP alone can
restore the old startup permission. Already authorized operations cannot be
retracted. Ordinary replication connections retain their existing connection
lifetime authorization snapshot. Remove `oauth2_relay` before downgrading to a
binary that does not recognize the table.
