#!/bin/sh

set -e

# This script based on the developer readme and allows you to run a test server.

# Empty if this uses the default configuration and build.
OVERRIDES="${CONFIG_FILE}${KANI_CARGO_OPTS}"

if [ -z "$KANI_CARGO_OPTS" ]; then
    KANI_CARGO_OPTS="--profile dev"
fi

# also where the files are stored
if [ -z "$KANI_TMP" ]; then
    KANI_TMP=/tmp/kanidm/
fi

if [ ! -d "${KANI_TMP}" ]; then
    echo "Creating temp kanidm dir: ${KANI_TMP}"
    mkdir -p "${KANI_TMP}"
fi

mkdir -p "${KANI_TMP}"/client_ca

CONFIG_FILE=${CONFIG_FILE:="./scripts/insecure_server.toml"}

if [ ! -f "${CONFIG_FILE}" ]; then
    echo "Couldn't find configuration file at ${CONFIG_FILE}, please ensure you're running this script from the project root directory."
    exit 1
fi

if [ -n "${1}" ]; then
    COMMAND=$*
    #shellcheck disable=SC2086
    cargo run ${KANI_CARGO_OPTS} --bin kanidmd -- ${COMMAND} -c "${CONFIG_FILE}"
else
    # Check this before compiling, which can take minutes. With overrides, only kanidmd knows if its role needs the web
    # client, and it checks this when it starts.
    if [ -z "${OVERRIDES}" ] &&
        { [ ! -f ./server/core/static/web-client/index.html ] || [ ! -d ./server/core/static/web-client/assets ]; }; then
        echo "The web client isn't built completely, and kanidmd doesn't start without it. Run 'make build/web-client' first, which needs pnpm."
        exit 1
    fi
    #shellcheck disable=SC2086
    cargo run ${KANI_CARGO_OPTS} --bin kanidmd -- cert-generate -c "${CONFIG_FILE}"
    #shellcheck disable=SC2086
    cargo run ${KANI_CARGO_OPTS} --bin kanidmd -- server -c "${CONFIG_FILE}"
fi
