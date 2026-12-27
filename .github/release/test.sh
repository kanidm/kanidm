#!/usr/bin/env bash
# Local rehearsal. Only the temporary bare repository receives pushes.
set -euo pipefail
recipe=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -r -- "$work"' EXIT
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 GIT_ALLOW_PROTOCOL=file
export GIT_AUTHOR_NAME=fixture GIT_AUTHOR_EMAIL=fixture@example.invalid
export GIT_COMMITTER_NAME=$GIT_AUTHOR_NAME GIT_COMMITTER_EMAIL=$GIT_AUTHOR_EMAIL
# Verify that operator notes remain literal.
# shellcheck disable=SC2016
export COMMIT='' VERSION=1.14.0-rc.3 NOTES='Literal $(exit 1) and `text`.'
export GITHUB_OUTPUT="$work/output" GITHUB_STEP_SUMMARY="$work/summary"
export GITHUB_REPOSITORY=example/fixture GITHUB_RUN_ID=1234

fail_if_success() {
    if "$@" >"$work/log" 2>&1; then
        echo "Unexpected success: $*" >&2
        exit 1
    fi
}

git init -q --bare -b master "$work/origin"
git init -q -b master "$work/source"
cp "$recipe"/../../Cargo.{toml,lock} "$work/source/"
cd "$work/source"
git remote add origin "$work/origin"
git commit -q --allow-empty -m legacy
legacy=$(git rev-parse HEAD)
mkdir -p server/ui
touch server/ui/package.json
git add Cargo.* server
git commit -qm base
UPSTREAM=$(git rev-parse HEAD)
git commit -q --allow-empty -m tip
GITHUB_SHA=$(git rev-parse HEAD)
export UPSTREAM GITHUB_SHA
git push -q origin master

select_source() {
    python3 "$recipe/source.py" "$1"
    SOURCE=$(tail -1 "$GITHUB_OUTPUT" | cut -d= -f2)
    export SOURCE
}
select_source development
test "$SOURCE" = "$GITHUB_SHA"
COMMIT="${UPSTREAM:0:10}" select_source development
test "$SOURCE" = "$UPSTREAM"
COMMIT=$legacy fail_if_success python3 "$recipe/source.py" development
COMMIT=master fail_if_success python3 "$recipe/source.py" development
VERSION=latest fail_if_success python3 "$recipe/source.py" release
select_source release
first=$SOURCE
test "$(git rev-parse "$SOURCE^")" = "$GITHUB_SHA"
test "$(git diff --name-only "$GITHUB_SHA" "$SOURCE")" = $'Cargo.lock\nCargo.toml'
git show "$SOURCE:Cargo.toml" | grep -Fx "version = \"$VERSION\""
test "$(git --git-dir="$work/origin" rev-parse master)" = "$GITHUB_SHA"
select_source release
test "$SOURCE" = "$first"
COMMIT=$UPSTREAM fail_if_success python3 "$recipe/source.py" release
COMMIT=$first fail_if_success python3 "$recipe/source.py" release
git tag "v$VERSION" "$SOURCE"
fail_if_success python3 "$recipe/source.py" release

# Exercise GitHub release creation with fixture files and a stub CLI.
mkdir images
export BASE=$GITHUB_SHA
printf -v TOOLS_DIGEST 'sha256:%064d' 1
printf -v SERVER_DIGEST 'sha256:%064d' 2
export TOOLS_DIGEST SERVER_DIGEST
cat >"$work/gh" <<'EOF'
#!/usr/bin/env bash
set -eu
case "$1 $2" in
    'api --method') echo "$*" >>../calls ;;
    'api repos/'*) echo '[]' ;;
    'release create') echo "$*" >>../calls ;;
    *) exit 1 ;;
esac
EOF
chmod +x "$work/gh"
export PATH="$work:$PATH"
for VERSION in 1.14.0-rc.3 1.14.0; do
    for arch in amd64 arm64; do
        for name in kanidm kanidmd; do
            echo "$name-$arch" >"images/$name-$VERSION-linux-$arch.docker.tar.gz"
        done
    done
    hash=$(cd images && for arch in amd64 arm64; do sha256sum {kanidm,kanidmd}-"$VERSION-linux-$arch.docker.tar.gz"; done | sha256sum)
    export CHECKSUMS_DIGEST="sha256:${hash%% *}"
    bash "$recipe/release.sh"
    grep -Fq -- "sha=$SOURCE" calls
    grep -Fq -- "$NOTES" images/notes.md
    grep -Fq -- "$SERVER_DIGEST" images/notes.md
    test "$(wc -l <images/SHA256SUMS)" -eq 4
    echo changed >>"images/kanidm-$VERSION-linux-arm64.docker.tar.gz"
    fail_if_success bash "$recipe/release.sh"
done
grep -q 'release create v1.14.0-rc.3 .*--prerelease --latest=false' calls
grep -q 'release create v1.14.0 .*--verify-tag --title' calls
echo 'Source selection, release retries, checksums and GitHub release arguments passed.'
