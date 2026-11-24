#!/bin/bash
#=======================================================================
# FILE:         entrypoint.sh
# USAGE:        entrypoint.sh [--help] [--version]
# DESCRIPTION:  Container entrypoint of the sys-inspector server role. On the
#               first start writes /etc/sys-inspector/config.yaml from the
#               template, with a random ingestion token and a random
#               dashboard password (panel auth on), then starts the server
#               in the foreground.
# OPTIONS:      see function 'usage' below
# REQUIREMENTS: python3 with cryptography, PyYAML and Werkzeug (installed in
#               the image)
# BUGS:         ---
# NOTES:        The token and the password are written to files of mode 0600
#               and are never printed to the log. umask 077 holds for every
#               start, so a database or key created on a later start is not
#               readable by other users either.
# AUTHOR:       Mario Luz
# VERSION:      1.1
# CREATED:      2026-11-23
# REVISION:     2026-11-24 1.1: panel auth on by default (random password in
#               dashboard-password), umask 077 on every start (AUD-066)
#=======================================================================

set -e

SCRIPT_VERSION="1.1"
CONFIG_DIR="/etc/sys-inspector"
CONFIG_FILE="${CONFIG_DIR}/config.yaml"
PASSWORD_FILE="${CONFIG_DIR}/dashboard-password"
TEMPLATE="/opt/sys-inspector/containers/server/config.yaml.template"
APP_DIR="/opt/sys-inspector"

umask 077

#=== FUNCTION ==========================================================
# NAME:         usage
# DESCRIPTION:  Prints the help text.
#=======================================================================
usage() {
    echo "Usage: $(basename "$0") [--help] [--version]"
    echo "Starts the sys-inspector server. Without ${CONFIG_FILE}, writes it"
    echo "from the template with a random ingestion token (server.auth_token)"
    echo "and a random dashboard password (user admin, in ${PASSWORD_FILE})."
}

#=== FUNCTION ==========================================================
# NAME:         write_config
# DESCRIPTION:  Writes the server config from the template on first start,
#               with a random token and the hash of a random dashboard
#               password, readable only by the server user.
#=======================================================================
write_config() {
    python3 - "${TEMPLATE}" "${CONFIG_FILE}" "${PASSWORD_FILE}" <<'PYEOF'
import secrets
import sys
from werkzeug.security import generate_password_hash

template, config_file, password_file = sys.argv[1:4]
token = secrets.token_hex(32)
password = secrets.token_urlsafe(18)
digest = generate_password_hash(password, method="pbkdf2:sha256")
with open(template) as src:
    text = src.read()
# Only the quoted values: the template comments name the placeholders too.
text = text.replace('"__AUTH_TOKEN__"', '"%s"' % token)
text = text.replace('"__PASSWORD_HASH__"', '"%s"' % digest)
with open(config_file, "w") as dst:
    dst.write(text)
with open(password_file, "w") as dst:
    dst.write(password + "\n")
PYEOF
    echo "--- First start: ${CONFIG_FILE} written; ingestion token in server.auth_token ---"
    echo "--- Dashboard user admin; password in ${PASSWORD_FILE} ---"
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
