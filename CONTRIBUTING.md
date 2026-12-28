# Contributing to the andrewreid/kanidm downstream fork

Contributions are welcome, and so is AI. **Go for it, use it, just say that you did.** The [AI policy](book/src/developers/ai_llm_policy.md) is short and has the details.

This applies to this fork only. Upstream Kanidm requires human-authored code and documentation, so follow [their policy](https://github.com/kanidm/kanidm/blob/master/book/src/developers/ai_llm_policy.md) there.

## Submitting a change

1. Open a PR, or an issue if you'd like to talk first. Small fixes can go straight to a PR. Please do talk first about changes to protocols, the data model, migrations, privileges or deployment, because they are hard to undo.
2. Say what problem it solves and what changes for people who use it. Keep it to one thing if you can. If you import a fix from upstream, link the commit.
3. If you used AI, name the tool and roughly what it did. One line is enough.
4. Try it. Say what you ran, what happened, and what you didn't check. Gaps are fine if we know about them.
5. Keep secrets, real user data and unpublished security problems out of AI tools, PRs and issues. Use made-up data in tests and examples.

## Verification and review

All PRs require applicable CI and human maintainer review. Before opening a PR, run the relevant formatting, build and test commands and record results. Existing Cargo, testkit, JS, Python and docs checks are the starting point. For browser changes, verify keyboard and focus behaviour, empty and error states, and user-visible results on the actual route. Use the existing server and browser test harnesses where applicable.

Treat changes to authentication, authorisation, session and browser trust boundaries, credential or token handling, PKI, privileged administrative actions, synchronisation, schema, migrations, replication, or build and release trust as security-sensitive. Require approval from one human maintainer. A maintainer may approve their own change after a dedicated security review of the final diff, separate from writing it, with the result recorded in the PR. Seek an independent human review where one is available, particularly for authentication, OAuth2, cryptography and migrations. Automated checks and AI-assisted reviews support the maintainer's decision and do not replace it.

For security-sensitive PRs, document the actor, assets, trust boundary and invariants. Provide targeted tests that prove allowed and denied behaviour, including delegated and stale sessions where relevant. Verify transaction outcome, audit attribution and secret redaction. For operational changes, document compatibility, rollback or restore, and evidence from a representative rehearsal. Keep confidential details in the private record. Emergency security releases still require a maintainer's security review and a durable decision and follow-up record.

## Security reports and releases

Report suspected vulnerabilities privately through the fork's published security intake. Maintainers must publish a monitored private reporting route and name a primary and backup owner before releasing artifacts. Provide affected versions, observed impact and sanitised evidence. Maintainers coordinate disclosure with affected parties and upstream where relevant, following the receiving project's policy. Human maintainers verify and approve security reports and external submissions.

Release maintainers publish the upstream base, downstream commit, tested compatibility, source location, release notes and immutable artifact identifiers. Build and promotion jobs use separate privileges. Release notes document support windows and upgrade and restore paths.

## Licensing and attribution

Submit contributions under MPL 2.0 unless maintainers agree on compatible terms for separately licensed material. You confirm that you have sufficient rights to submit the material under the applicable terms. Preserve the inherited licence, copyright notices and attribution, and comply with third-party licences. Document the source and licence of imported code, dependencies and assets. Rework or omit material whose origin or distribution rights cannot be established.

When distributing binaries or container images, provide recipients with access to the corresponding MPL-covered source, including changes to covered files, and how to obtain it. Include the relevant notices and identify any separately licensed components and their terms. Use fork branding and identify Kanidm as the upstream project. The MPL's trademark limitations apply separately from its source licence. [Repository licence](https://github.com/andrewreid/kanidm/blob/master/LICENSE.md) · [MPL 2.0](https://www.mozilla.org/en-US/MPL/2.0/) · [Mozilla MPL FAQ](https://www.mozilla.org/en-US/MPL/2.0/FAQ/)
