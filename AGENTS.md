# Agent instructions for andrewreid/kanidm

These instructions apply to the independently governed downstream fork. Confirm the repository owner, current branch and target release before editing. Read [CONTRIBUTING.md](CONTRIBUTING.md) for contribution, security and licensing requirements.

## Implementation

- Trace behaviour from its user entry point through the actor, authorisation checks, query transaction and affected clients. Reuse existing components and test helpers.
- Put access decisions and data invariants in the server path that owns the operation. Preserve the caller's identity and the existing scope, delegation, target and attribute checks. Use effective access to render controls and verify authorisation on every mutation.
- Build web UI work, including administration, as the browser client in `server/ui`, following the [web client and HTTP API design](book/src/developers/designs/web_client_api.md). The client uses only the HTTP API. Add missing operations to the API through the existing actors. `server/core` serves the built client and has no pages of its own. Upstream still has its views in `server/core/src/https/views`, which this fork removed: when merging, keep the deletion and review each upstream change to them for security fixes or behaviour that the client or API also needs.
- Outside the changes specified in that design, preserve login, self-service, reauthentication and protocol behaviour. Keep changes to endpoints, schema, migrations, cryptography and deployment boundaries explicit and separately reviewable.
- Keep patches easy to merge with upstream. Record the exact upstream commit for imports and any backport. Preserve upstream history, licensing and notices. Use fork-owned release and support channels.
- Use synthetic identities and disposable, isolated instances. Keep production credentials, user data, keys, tokens, session material, embargoed details and confidential source outside unapproved tools and artifacts.

## Verification

- Use the target branch's toolchain, development guide and Makefile. Start with `cargo fmt --all -- --check` and the smallest relevant `cargo test --locked` command. Use `cargo build --locked --workspace` and the required CI jobs for integration changes.
- Reuse server and testkit integration tests. For admin changes, verify a permitted workflow, denied action with unchanged state, and session expiration or reauthentication when relevant. Verify accessible controls, error rendering and operation results in a browser.
- Document the commands run and their results, gaps, and affected contracts in the PR. For security-sensitive changes, include the maintainer's security review, invariant and threat summary, negative cases, audit and recovery evidence described in [CONTRIBUTING.md](CONTRIBUTING.md).
- Keep the maintainer accountable for review, merge, publication and deployment. Obtain explicit authorisation for production actions or external submissions. Route sensitive findings through the fork's private security intake.
