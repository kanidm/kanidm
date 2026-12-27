#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C

die() {
    printf '%s\n' "$*" >&2
    exit 1
}

[[ ${SOURCE:-} =~ ^[0-9a-f]{40}$ ]] || die 'SOURCE must be a full commit SHA.'
[[ ${TAG:-} == "dev-$SOURCE-$GITHUB_RUN_ID" || ${TAG:-} =~ ^[0-9]+\.[0-9]+\.[0-9]+(-rc\.[0-9]+)?$ ]] || die 'TAG must be a commit-specific dev tag or a release version.'
(( ${#TAG} <= 128 )) || die 'TAG exceeds the Docker tag length limit.'
: "${GH_TOKEN:?}" "${GITHUB_ACTOR:?}" "${GITHUB_OUTPUT:?}" "${GITHUB_STEP_SUMMARY:?}"

names=(kanidm kanidmd)
arches=(amd64 arm64)
registry=ghcr.io/andrewreid
declare -A config_digests platforms
scratch=$(mktemp -d)
logged_in=false
cleanup() {
    if "$logged_in"; then docker logout ghcr.io >/dev/null || true; fi
    rm -rf -- "$scratch"
}
trap cleanup EXIT

file_digest() {
    local sum
    sum=$(sha256sum < "$1") || return
    printf 'sha256:%s\n' "${sum%% *}"
}

staging_ref() {
    printf '%s/%s:image-%s\n' "$registry" "$1" "${config_digests[$1/$2]#sha256:}"
}

shopt -s nullglob
archives=(images/*.docker.tar.gz)
[[ ${#archives[@]} == 4 ]] || die 'Expected exactly four Docker archives in images/.'
for arch in "${arches[@]}"; do
    expected=$(cd images && sha256sum -- "kanidm-$TAG-linux-$arch.docker.tar.gz" "kanidmd-$TAG-linux-$arch.docker.tar.gz")
    provided=$(sort -k2 "images/SHA256SUMS-$arch")
    [[ $expected == "$provided" ]] || die "Archive checksums differ for linux/$arch."
    printf '%s\n' "$expected" >> "$scratch/SHA256SUMS"
done

# Validate the Docker save metadata and the imported references before logging in.
for name in "${names[@]}"; do
    ref="$registry/$name:$TAG"
    for arch in "${arches[@]}"; do
        archive="images/$name-$TAG-linux-$arch.docker.tar.gz"
        config=$(tar -xOf "$archive" manifest.json | jq -ers --arg ref "$ref" '
            select(length == 1) | .[0] |
            select(type == "array" and length == 1 and .[0].RepoTags == [$ref]) |
            .[0].Config | select(test("^([a-f0-9]{64}\\.json|blobs/sha256/[a-f0-9]{64})$"))
        ') || die "Expected a single image with tag $ref in $archive."
        tar -xOf "$archive" "$config" > "$scratch/config"
        jq -e --arg arch "$arch" --arg source "$SOURCE" --arg tag "$TAG" '
            .os == "linux" and .architecture == $arch and
            .config.Labels["org.opencontainers.image.revision"] == $source and
            .config.Labels["org.opencontainers.image.version"] == $tag
        ' "$scratch/config" >/dev/null || die "Invalid platform or source labels in $archive."
        config_digests[$name/$arch]=$(file_digest "$scratch/config")

        docker image load --input "$archive"
        metadata=$(docker image inspect --format '{{.Os}}/{{.Architecture}} {{index .Config.Labels "org.opencontainers.image.revision"}} {{index .Config.Labels "org.opencontainers.image.version"}}' "$ref")
        [[ $metadata == "linux/$arch $SOURCE $TAG" ]] || die "Loaded metadata differs for $archive."
        docker image tag "$ref" "$(staging_ref "$name" "$arch")"
        docker image rm "$ref" >/dev/null
    done
done

printf '%s\n' "$GH_TOKEN" | docker login ghcr.io --username "$GITHUB_ACTOR" --password-stdin
logged_in=true
unset GH_TOKEN

check_config() {
    local name=$1 arch=$2
    jq -e --arg config "${config_digests[$name/$arch]}" '.schemaVersion == 2 and .config.digest == $config' >/dev/null
}

# A retry may adopt an existing index only if both platforms match the input images.
read_index() {
    local name=$1 repo="$registry/$1" arch child error
    local ref="$repo:$TAG" index="$scratch/$name.index"
    if ! docker buildx imagetools inspect --raw "$ref" > "$index" 2> "$scratch/error"; then
        error=$(<"$scratch/error")
        [[ $error == "ERROR: $ref: not found" ]] || die "Cannot inspect $ref. $error"
        rm -- "$index"
        return
    fi

    jq -e '[.manifests[].platform | .os + "/" + .architecture] | sort == ["linux/amd64", "linux/arm64"]' "$index" >/dev/null ||
        die "Existing $ref must contain one image per expected platform."
    for arch in "${arches[@]}"; do
        child=$(jq -er --arg arch "$arch" '.manifests[] | select(.platform.architecture == $arch) | .digest | select(test("^sha256:[a-f0-9]{64}$"))' "$index")
        docker buildx imagetools inspect --raw "$repo@$child" | check_config "$name" "$arch" ||
            die "Existing $ref differs from the checked archive for linux/$arch."
    done
}

# Check both target tags before touching the registry, then upload the child manifests.
for name in "${names[@]}"; do read_index "$name"; done
for name in "${names[@]}"; do
    [[ ! -f $scratch/$name.index ]] || continue
    for arch in "${arches[@]}"; do
        stage=$(staging_ref "$name" "$arch")
        docker image push --platform "linux/$arch" "$stage"
        docker buildx imagetools inspect --raw "$stage" > "$scratch/child"
        check_config "$name" "$arch" < "$scratch/child" || die "Unexpected registry config for $stage."
        platforms[$name/$arch]=$(file_digest "$scratch/child")
    done
done

# The workflow serializes publishers of the same release tag.
for name in "${names[@]}"; do
    if [[ ! -f $scratch/$name.index ]]; then
        read_index "$name"
        if [[ ! -f $scratch/$name.index ]]; then
            repo="$registry/$name"
            docker buildx imagetools create --tag "$repo:$TAG" \
                "$repo@${platforms[$name/amd64]}" "$repo@${platforms[$name/arm64]}"
            read_index "$name"
            [[ -f $scratch/$name.index ]] || die "Published index $repo:$TAG is missing."
        fi
    fi
done

checksums=$(file_digest "$scratch/SHA256SUMS")
printf 'checksums_digest=%s\n' "$checksums" >> "$GITHUB_OUTPUT"
printf "### GHCR images for \`%s\`\n\nSource commit \`%s\`\n\n" "$TAG" "$SOURCE" >> "$GITHUB_STEP_SUMMARY"
for name in "${names[@]}"; do
    digest=$(file_digest "$scratch/$name.index")
    printf '%s_digest=%s\n' "$name" "$digest" >> "$GITHUB_OUTPUT"
    printf -- "- \`%s/%s@%s\`\n" "$registry" "$name" "$digest" >> "$GITHUB_STEP_SUMMARY"
done
