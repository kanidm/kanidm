# Kanidm for Heretics - Simple and Secure Identity Management

![Kanidm Logo](artwork/logo-small.png)

Kanidm is a simple and secure identity management platform. It stores your people and groups and handles signing in, so
your other applications and services don't have to.

This is a fork of [Kanidm](https://github.com/kanidm/kanidm) that **explicitly allows and endorses AI-assisted
development**. It keeps everything that makes Kanidm good, and adds the features I wanted.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="book/src/images/web-ui/people-dark.webp">
  <img alt="The People page of the web UI, listing people with their email addresses and status" src="book/src/images/web-ui/people-light.webp">
</picture>

## Why a fork?

I wanted features that Kanidm doesn't have, and I have neither the time nor the inclination to improve my Rust enough to
build them by hand. With AI tools, I can build them anyway.

Upstream
[doesn't accept AI-generated code or documentation](https://github.com/kanidm/kanidm/blob/master/book/src/developers/ai_llm_policy.md).
It's their project and their call, but it means that this work can't go there. So it lives here, where the policy is:

> **Go for it. Use AI. Just say that you did.**

I'll go first: assume that everything this fork adds was built with AI assistance. If that rules it out for you, use
[upstream](https://github.com/kanidm/kanidm). It's excellent, and this fork wouldn't exist without it.

My goal is to keep this at least up to date with upstream, plus the features below.

## What's different here

### A new web UI, including administration

The earlier web UI is gone. Its replacement covers self-service and day-to-day administration: people, groups, OAuth2
clients, service accounts, custom fields and provisioning. It has light and dark themes, and uses only the HTTP API, so
anything it does can be scripted too.

<table>
  <tr>
    <td width="50%">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="book/src/images/web-ui/login-dark.webp">
  <img alt="The sign-in page" src="book/src/images/web-ui/login-light.webp">
</picture>

Signing in

</td>
    <td width="50%">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="book/src/images/web-ui/applications-dark.webp">
  <img alt="The applications page, with a tile for each application" src="book/src/images/web-ui/applications-light.webp">
</picture>

The application portal

</td>
  </tr>
  <tr>
    <td>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="book/src/images/web-ui/custom-fields-dark.webp">
  <img alt="The custom fields page, showing who can see and change each field" src="book/src/images/web-ui/custom-fields-light.webp">
</picture>

Custom fields

</td>
    <td>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="book/src/images/web-ui/provisioning-rule-dark.webp">
  <img alt="A provisioning rule that gives every member of the staff group an account on a mail server" src="book/src/images/web-ui/provisioning-rule-light.webp">
</picture>

A provisioning rule

</td>
  </tr>
</table>

### Outbound SCIM provisioning

Kanidm can create, update and suspend accounts in your other applications. Rules decide who gets an account and what
it's called there. It's built on the SCIM standard and isn't tied to one application, but [Stalwart](https://stalw.art)
is the only one I've tried it with so far. [Read the design](book/src/developers/designs/scim_outbound.md).

### Custom fields

Add your own fields to people, such as a desk or a cost centre, and choose who can see and change each one. It needs one
setting on the server first.
[Read how](book/src/accounts/people_accounts.md#operator-defined-person-fields-in-the-downstream-fork).

### More OAuth2

- **Dynamic client registration**, so that apps can register themselves. It's off until you turn it on for a client, and
  you choose who can approve those apps. [Read the design](book/src/developers/designs/oauth2_dynamic_registration.md).
- **Resource indicators** (RFC 8707), so that a token only works for the service it was meant for.
  [Read how](book/src/integrations/oauth2.md#resource-indicators).

<details>
  <summary>Everything that comes from upstream</summary>

- Passkeys (WebAuthn) for secure cryptographic authentication
  - Attested passkeys for high security environments
- Application Portal allowing easy access to linked applications
- OAuth2/OIDC authentication provider for SSO
- OAuth2/OIDC service access with token exchange services
- Linux/Unix integration with TPM protected offline authentication
- SSH key distribution to Linux/Unix systems
- RADIUS for network and VPN authentication
- Read-only LDAPs gateway for Legacy Systems
- Complete CLI tooling for Administration
- Two node high availability using database replication

</details>

## Should you use it?

It seems to work well for me, but might not for you. Best of luck.

Before you try it:

- Releases so far are release candidates, meant for evaluation. Read the
  [release notes](https://github.com/andrewreid/kanidm/releases) first. They list what hasn't been tested.
- Back up before you switch from upstream. This fork changes the database schema, and the way back is to
  [restore that backup](book/src/backup_and_restore.md) with the version that made it.
- There's no support, but feel free to open an [issue](https://github.com/andrewreid/kanidm/issues) or a PR. Please
  don't take this fork's problems to the upstream project.

## Getting started

Images for AMD64 and ARM64 are on GitHub. There is no `latest` tag, so choose a version from the
[releases](https://github.com/andrewreid/kanidm/releases):

- `ghcr.io/andrewreid/kanidmd:<version>` is the server.
- `ghcr.io/andrewreid/kanidm:<version>` has the command-line tools.

Setup works as it does upstream. Follow the documentation, and use these images in place of the upstream ones:

- [This fork's docs](book/src/SUMMARY.md), which cover everything above
- [Kanidm book (latest stable)](https://kanidm.github.io/kanidm/stable/), which is upstream's and easier to read, but
  doesn't know about this fork

Maintainers can [build development images and publish releases](.github/release/README.md) from GitHub Actions.

## Contributing

PRs are welcome, whoever or whatever typed them. Read the short [AI policy](book/src/developers/ai_llm_policy.md) and
[how to contribute](CONTRIBUTING.md), then set up your environment with the
[developer guide](book/src/developers/readme.md). The [web client](server/ui/README.md) has its own guide, including a
disposable server to try things on.

If you also contribute upstream, follow
[their AI policy](https://github.com/kanidm/kanidm/blob/master/book/src/developers/ai_llm_policy.md) there. Code from
this fork doesn't meet it.

Found a security problem? [Report it privately](SECURITY.md).

Everybody here is covered by the [code of conduct](CODE_OF_CONDUCT.md), and features follow upstream's guidelines on
[rights and ethics](book/src/developers/developer_ethics.md).
