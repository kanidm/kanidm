# Downstream image builds and releases

In [Actions](https://github.com/andrewreid/kanidm/actions), select **Development images** or
**Release Kanidm**, then **Run workflow** on `master`. The fork owner starts these jobs.
Both workflows publish **public** images. Use reviewed, publishable source only. A push or PR
does not publish anything. Check the [fork's release requirements](../../CONTRIBUTING.md#security-reports-and-releases)
first, including the private reporting route, primary and backup owners, and human review.

The optional `commit` field takes a full or unambiguous 8–40 character commit SHA. Blank selects
the exact `master` tip when the run starts. The packaging recipe always comes from the dispatch
commit. Selected sources need the packaged web client, `make build/web-client`, and the current
server and tools layout. Older upstream sources are unsupported.

## Development images

Select a commit reachable from a branch or tag in this fork. The application keeps its Cargo
version. The image tag `dev-<full SHA>-<run ID>` allows multiple builds from the same source.
The run summary lists immutable digests. This workflow creates no Git tag or GitHub Release.

```sh
gh workflow run development.yml -R andrewreid/kanidm --ref master
gh workflow run development.yml -R andrewreid/kanidm --ref master -f commit=7c057654
```

## Release Kanidm

1. Choose a tested commit on `master` and confirm the upstream base SHA. Update the default in
   `release.yml` when importing a new upstream baseline.
2. Enter a new version without a leading `v`. `1.14.0-rc.3` produces a GitHub prerelease.
   `1.14.0` produces a stable release. Include compatibility tested, known limits, support window,
   upgrade, backup and restore steps in the notes.
3. Confirm that the run summary, release source, checksums and registry digests agree. Keep the
   previous release and matching data backups available for rollback.

```sh
gh workflow run release.yml -R andrewreid/kanidm --ref master \
  -f version=1.14.0-rc.3 -f commit="$(git rev-parse origin/master)" \
  -f upstream=41018fad2b2d2c00177d61dda3280fae23e5055f -F notes=@operator-notes.md
```

When a version bump is needed, the workflow creates `release/v<version>` with only the Cargo
manifest and lockfile changes, leaving `master` untouched. It reuses a matching preparation
commit on retry. The release tag `v<version>` points to the source used for both builds. GitHub
receives the four Docker archives, `SHA256SUMS`, notes and immutable image references.

## Builds and recovery

Native Linux AMD64 and ARM64 runners build the UI and locked Rust workspace packages. They test
the server with disposable TLS and data, check served assets and run the CLI and helper tools.
The build jobs have read-only repository access. A separate runner validates checksums,
platforms and source labels before publishing the following multi-platform tags to GHCR.

- `ghcr.io/andrewreid/kanidmd:<tag>` contains the server. Mount configuration and data at `/data`.
- `ghcr.io/andrewreid/kanidm:<tag>` contains the CLI, IPA sync, LDAP sync and mail sender.

Neither workflow moves `latest`. The publisher also pushes `image-<config digest>` staging tags.
Only the version or development tag selects a platform automatically. The repository token needs
write access to both GHCR packages. Release preparation and GitHub Release creation separately
need repository contents write access. No personal access token is required.

If publication stops partway through, use **Re-run failed jobs** within five days while the original
archives are available. A full rebuild can change image digests. Existing version tags with
different content are rejected. The release job accepts a matching Git tag left by a failed upload.
Inspect any remaining draft and the source and registry digests before recovery. If the original
archives are unavailable, use a new version. Never move a published release tag. To roll back a
deployment, pin the previous digests and follow the matching release's restore instructions.

Run `bash .github/release/test.sh` with Python 3.11+, Bash, Git, jq and sha256sum to exercise source
selection, version preparation, checksum enforcement and release arguments offline. The script
uses a temporary Git remote and a stub GitHub CLI.
