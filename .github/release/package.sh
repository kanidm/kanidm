#!/usr/bin/env bash
set -euo pipefail

context=$(mktemp -d "$RUNNER_TEMP/image-context.XXXXXXXX")
dist="$RUNNER_TEMP/release-images"
packaging=$(dirname -- "${BASH_SOURCE[0]}")
repository=https://github.com/andrewreid/kanidm
registry=ghcr.io/andrewreid
tools=(kanidm kanidm-ipa-sync kanidm-ldap-sync kanidm-mail-sender)

mkdir "$context/tools" "$context/notices"
cp "$packaging/Dockerfile" "$context/"
cp -R server/core/static "$context/hpkg"
test -s "$context/hpkg/web-client/index.html"
test -s "$context/hpkg/web-client/licenses/packages.md"
cp LICENSE.md "$context/notices/"
printf 'Kanidm downstream build by andrewreid. MPL-2.0. Source: %s/tree/%s\n' \
    "$repository" "$SOURCE" > "$context/notices/SOURCE"
host=$(rustc -vV | sed -n 's/^host: //p')
cargo metadata --locked --filter-platform "$host" --format-version 1 > "$RUNNER_TEMP/metadata.json"
python3 "$packaging/notices.py" "$RUNNER_TEMP/metadata.json" "$context/notices"

install -m755 target/release/kanidmd "$context/"
for tool in "${tools[@]}"; do
    install -m755 "target/release/$tool" "$context/tools/"
done
for target in tools server; do
    name=kanidm
    if [[ "$target" == server ]]; then name=kanidmd; fi
    image="$registry/$name:$TAG"
    docker build --target "$target" --tag "$image" \
        --label "org.opencontainers.image.title=Kanidm downstream $target" \
        --label "org.opencontainers.image.source=$repository" \
        --label "org.opencontainers.image.revision=$SOURCE" \
        --label "org.opencontainers.image.version=$TAG" \
        --label 'org.opencontainers.image.licenses=MPL-2.0' \
        --label "com.kanidm.git-commit=$SOURCE" \
        --label "com.kanidm.version=$TAG" "$context"
    test "$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$image")" = "linux/$ARCH"
    reported_version=$(docker run --rm --network none "$image" "/sbin/$name" version)
    expected_version="$name $CARGO_VERSION ${SOURCE:0:10}"
    if [[ "$reported_version" != "$expected_version" ]]; then
        printf 'Expected %s but got %s\n' "$expected_version" "$reported_version" >&2
        exit 1
    fi
done
for tool in "${tools[@]:1}"; do
    docker run --rm --network none "$registry/kanidm:$TAG" "/sbin/$tool" --help >/dev/null
done

# Synthetic TLS and state live outside the Docker context and artifact directory.
smoke=$(mktemp -d "$RUNNER_TEMP/image-smoke.XXXXXXXX")
mkdir "$smoke/migrations.d"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -sha256 -days 1 \
    -subj /CN=localhost -addext subjectAltName=DNS:localhost \
    -keyout "$smoke/key.pem" -out "$smoke/chain.pem"
chmod 600 "$smoke/key.pem" "$smoke/chain.pem"
cat > "$smoke/server.toml" <<'TOML'
version = "2"
bindaddress = "127.0.0.1:39443"
adminbindpath = "/data/kanidmd.sock"
migration_path = "/data/migrations.d"
domain = "localhost"
origin = "https://localhost:39443"
schema_manifest_publisher = "https://localhost:39443"
db_path = "/data/kanidm.db"
tls_chain = "/data/chain.pem"
tls_key = "/data/key.pem"
TOML
server="$registry/kanidmd:$TAG"
docker run --rm --network none -v "$smoke:/data" "$server" /sbin/kanidmd configtest >"$smoke/bootstrap.log" 2>&1 || {
    cat "$smoke/bootstrap.log" >&2
    exit 1
}
test -s "$smoke/kanidm.db"

cid=$(docker run -d --network host -v "$smoke:/data" "$server")
trap 'docker rm -f "$cid" >/dev/null' EXIT
request=(curl -fsS --max-time 10 --cacert "$smoke/chain.pem" --resolve localhost:39443:127.0.0.1)
if ! "${request[@]}" --retry 15 --retry-connrefused --retry-delay 2 -o /dev/null https://localhost:39443/status; then
    docker logs "$cid" >&2
    exit 1
fi
for route in /ui/authorise /ui/authorise/failed /ui/login/external-failed; do
    "${request[@]}" -o "$smoke/page" "https://localhost:39443$route"
    cmp "$smoke/page" "$context/hpkg/web-client/index.html"
done
script_pattern='src="(/ui/assets/[^" ]+\.js)"'
[[ $(< "$smoke/page") =~ $script_pattern ]]
asset=${BASH_REMATCH[1]}
"${request[@]}" -o "$smoke/script" "https://localhost:39443$asset"
cmp "$smoke/script" "$context/hpkg/web-client/assets/${asset##*/}"

mkdir "$dist"
for name in kanidmd kanidm; do
    docker save "$registry/$name:$TAG" | gzip -1 > "$dist/$name-$TAG-linux-$ARCH.docker.tar.gz"
done
(cd "$dist" && sha256sum -- *.docker.tar.gz > "SHA256SUMS-$ARCH")
