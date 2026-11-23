#!/bin/bash
#=======================================================================
# FILE:         entrypoint.sh
# USAGE:        entrypoint.sh [--help] [--version]
# DESCRIPTION:  Container entrypoint of the sys-inspector server role. On the
#               first start writes /etc/sys-inspector/config.yaml from the
#               template, with a random ingestion token, then starts the
#               server in the foreground.
# OPTIONS:      see function 'usage' below
# REQUIREMENTS: python3 with cryptography and PyYAML (installed in the image)
# BUGS:         ---
# NOTES:        The token is written to the config file (mode 0600) and is
#               never printed to the log.
# AUTHOR:       Mario Luz
# VERSION:      1.0
# CREATED:      2026-11-23
# REVISION:     ---
#=======================================================================

set -e

SCRIPT_VERSION="1.0"
CONFIG_DIR="/etc/sys-inspector"
CONFIG_FILE="${CONFIG_DIR}/config.yaml"
TEMPLATE="/opt/sys-inspector/containers/server/config.yaml.template"
APP_DIR="/opt/sys-inspector"

#=== FUNCTION ==========================================================
# NAME:         usage
# DESCRIPTION:  Prints the help text.
#=======================================================================
usage() {
    echo "Usage: $(basename "$0") [--help] [--version]"
    echo "Starts the sys-inspector server. Without ${CONFIG_FILE}, writes it"
    echo "from the template with a random ingestion token (server.auth_token)."
}

#=== FUNCTION ==========================================================
# NAME:         write_config
# DESCRIPTION:  Writes the server config from the template on first start,
#               with a random token, readable only by the server user.
#=======================================================================
write_config() {
    local token
    token="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
    umask 077
    sed "s/__AUTH_TOKEN__/${token}/" "${TEMPLATE}" > "${CONFIG_FILE}"
    echo "--- First start: ${CONFIG_FILE} written; the ingestion token is in server.auth_token ---"
}

case "${1:-}" in
    --help) usage; exit 0 ;;
    --version) echo "${SCRIPT_VERSION}"; exit 0 ;;
esac

echo "--- Checking configuration ---"
if [ ! -f "${CONFIG_FILE}" ]; then
    write_config
fi

echo "========================================"
echo " --- script concluido. --- "
echo "========================================"
cd "${APP_DIR}"
exec python3 main.py --mode server --config "${CONFIG_FILE}"
