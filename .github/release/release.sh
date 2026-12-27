#!/usr/bin/env bash
set -euo pipefail

tag="v$VERSION"
url="https://github.com/$GITHUB_REPOSITORY"
for digest in "$SERVER_DIGEST" "$TOOLS_DIGEST"; do
    [[ "$digest" =~ ^sha256:[a-f0-9]{64}$ ]] || { echo "Missing registry digest" >&2; exit 1; }
done

cd images
archives=()
for arch in amd64 arm64; do
    for name in kanidm kanidmd; do
        archives+=("$name-$VERSION-linux-$arch.docker.tar.gz")
    done
done
sha256sum "${archives[@]}" > SHA256SUMS
# Tie the release assets to the four files the promotion job actually verified.
checksums=$(sha256sum < SHA256SUMS)
[[ "sha256:${checksums%% *}" == "$CHECKSUMS_DIGEST" ]] || { echo "Release archives changed" >&2; exit 1; }

cat > notes.md <<EOF_NOTES
$NOTES

## Linux images

Both tags select the native linux/amd64 or linux/arm64 image. The four Docker archives below contain the same builds. Verify them with \`sha256sum -c SHA256SUMS\` before loading them with \`docker load -i FILE\`.

| Image | Multi-platform digest |
| --- | --- |
| \`ghcr.io/andrewreid/kanidmd:$VERSION\` | \`ghcr.io/andrewreid/kanidmd@$SERVER_DIGEST\` |
| \`ghcr.io/andrewreid/kanidm:$VERSION\` | \`ghcr.io/andrewreid/kanidm@$TOOLS_DIGEST\` |

## Source and support

- [Upstream Kanidm base](https://github.com/kanidm/kanidm/commit/$UPSTREAM) · [Downstream base]($url/commit/$BASE) · [Exact versioned source]($url/tree/$SOURCE)
- [Packaging recipe]($url/tree/$GITHUB_SHA/.github/release) · [Native builds and smoke checks]($url/actions/runs/$GITHUB_RUN_ID)
- [MPL 2.0]($url/blob/$SOURCE/LICENSE.md). Dependency notices are in \`/usr/share/doc/kanidm\` and the server includes browser notices under \`/hpkg/web-client/licenses\`.
- Independently maintained by the [andrewreid fork]($url). [Report a problem]($url/issues) or [send a private security report]($url/security/advisories/new).
EOF_NOTES

# Create only. A retry after a failed upload may find our own tag already in place.
refs="repos/$GITHUB_REPOSITORY/git"
current=$(gh api "$refs/matching-refs/tags/$tag" | jq -r --arg ref "refs/tags/$tag" '.[] | select(.ref == $ref) | .object.sha')
if [[ -z "$current" ]]; then
    gh api --method POST "$refs/refs" -f ref="refs/tags/$tag" -f sha="$SOURCE" --silent
elif [[ "$current" != "$SOURCE" ]]; then
    echo "The release tag already points elsewhere" >&2
    exit 1
fi

flags=()
if [[ "$VERSION" == *-rc.* ]]; then
    flags+=(--prerelease --latest=false)
fi
gh release create "$tag" --repo "$GITHUB_REPOSITORY" --verify-tag "${flags[@]}" \
    --title "Kanidm $VERSION · andrewreid downstream" --notes-file notes.md \
    SHA256SUMS "${archives[@]}" | tee -a "$GITHUB_STEP_SUMMARY"
