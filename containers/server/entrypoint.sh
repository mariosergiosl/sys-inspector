#!/bin/bash
#=======================================================================
# FILE:         entrypoint.sh
# USAGE:        entrypoint.sh [--help] [--version]
#               entrypoint.sh --bundle-out FILE --server-name NAME
#                             [--server-port PORT] [--ca FILE]
# DESCRIPTION:  Container entrypoint of the sys-inspector server role. On the
#               first start writes /etc/sys-inspector/config.yaml from the
#               template, with a random ingestion token and a random
#               dashboard password (panel auth on), then starts the server
#               in the foreground. With --bundle-out (run through podman exec
#               in the running container) it writes the entry bundle of the
#               agents from the existing configuration and exits.
# OPTIONS:      see function 'usage' below
# REQUIREMENTS: python3 with cryptography, PyYAML, Werkzeug and psycopg2
#               (installed in the image)
# BUGS:         ---
# NOTES:        The token and the password are written to files of mode 0600
#               and are never printed to the log. umask 077 holds for every
#               start, so a database or key created on a later start is not
#               readable by other users either.
# AUTHOR:       Mario Luz
# VERSION:      1.5
# CREATED:      2026-11-23
# REVISION:     2026-11-24 1.1: panel auth on by default (random password in
#               dashboard-password), umask 077 on every start (AUD-066)
#               2026-11-24 1.2: PostgreSQL storage when SI_POSTGRESQL_DSN is
#               set (docker-compose.yml); the password comes from the file in
#               SI_POSTGRESQL_PASSWORD_FILE and goes to a pgpass file 0600
#               2026-11-25 1.3: pgpass with the fields of the address and the
#               format escapes, address checked before use, warning when the
#               volume keeps an earlier storage (AUD-088, AUD-089)
#               2026-12-17 1.4: --bundle-out writes the entry bundle of the
#               agents as the server user, without rewriting the
#               configuration (init-server needs root and rewrote
#               config.yaml as root 0640, which the server can no longer
#               read); SI_TLS_SAN puts the names and addresses of the host
#               in the certificate on the first start
#               2026-12-18 1.5: an option of --bundle-out without its
#               value stops with 2 and the usage instead of a shift
#               error; --server-port only from 1 to 65535 (AUD-248)
#=======================================================================

set -e

SCRIPT_VERSION="1.5"
CONFIG_DIR="/etc/sys-inspector"
CONFIG_FILE="${CONFIG_DIR}/config.yaml"
PASSWORD_FILE="${CONFIG_DIR}/dashboard-password"
# PostgreSQL (optional): address without the password, and the file that
# holds the password (a compose secret). Empty DSN keeps SQLite.
PG_DSN="${SI_POSTGRESQL_DSN:-}"
PG_PASSWORD_FILE="${SI_POSTGRESQL_PASSWORD_FILE:-}"
PGPASS_FILE="/var/lib/sys-inspector/pgpass"
# Names and addresses (comma separated) the agents use to reach this server,
# added to the self-signed certificate on the first start (server.tls_san).
TLS_SAN="${SI_TLS_SAN:-}"
TEMPLATE="/opt/sys-inspector/containers/server/config.yaml.template"
APP_DIR="/opt/sys-inspector"

umask 077

#=== FUNCTION ==========================================================
# NAME:         usage
# DESCRIPTION:  Prints the help text.
#=======================================================================
usage() {
    echo "Usage: $(basename "$0") [--help] [--version]"
    echo "       $(basename "$0") --bundle-out FILE --server-name NAME [--server-port PORT] [--ca FILE]"
    echo "Starts the sys-inspector server. Without ${CONFIG_FILE}, writes it"
    echo "from the template with a random ingestion token (server.auth_token)"
    echo "and a random dashboard password (user admin, in ${PASSWORD_FILE})."
    echo "With SI_POSTGRESQL_DSN set, the first start writes storage.type"
    echo "postgresql; the password is read from SI_POSTGRESQL_PASSWORD_FILE."
    echo "SI_TLS_SAN (comma separated) adds names and addresses of the host to"
    echo "the self-signed certificate written on the first start."
    echo "--bundle-out writes the entry bundle of the agents (server certificate"
    echo "or --ca, analyst public key, token, NAME and PORT, default 8443) and"
    echo "exits; NAME must be in the certificate. Run it with podman exec in the"
    echo "running container and copy the file out with podman cp."
}

#=== FUNCTION ==========================================================
# NAME:         write_pgpass
# DESCRIPTION:  Checks SI_POSTGRESQL_DSN and writes the pgpass file (mode
#               0600) from the password file, on every start, so a changed
#               password applies on restart. The line names the host, port,
#               database and user of the address (no wildcards), with ':' and
#               '\' escaped as the pgpass format requires. The address is
#               refused when it carries a password, a passfile= of its own,
#               or a quote, backslash or line break (it goes to the YAML).
#               The password never goes to the configuration or to the log.
#=======================================================================
write_pgpass() {
    if [ -z "${PG_PASSWORD_FILE}" ] || [ ! -r "${PG_PASSWORD_FILE}" ]; then
        echo "--- SI_POSTGRESQL_DSN set, but SI_POSTGRESQL_PASSWORD_FILE is not readable ---"
        exit 1
    fi
    python3 - "${PG_DSN}" "${PG_PASSWORD_FILE}" "${PGPASS_FILE}" <<'PGPASSEOF'
import os
import sys
from urllib.parse import unquote, urlsplit

dsn, password_file, pgpass = sys.argv[1:4]


def refuse(reason):
    print("--- SI_POSTGRESQL_DSN refused: %s ---" % reason)
    sys.exit(1)


if any(c in dsn for c in ('"', "\\", "\n", "\r")):
    refuse("quote, backslash or line break in the address")
parts = urlsplit(dsn)
if parts.scheme not in ("postgresql", "postgres"):
    refuse("the address must start with postgresql://")
names = [p.partition("=")[0].strip().lower() for p in parts.query.split("&") if p]
if parts.password is not None or "password" in names:
    refuse("the password must come from SI_POSTGRESQL_PASSWORD_FILE")
if "passfile" in names:
    refuse("passfile= is written by this entrypoint")
if not parts.hostname or not parts.username:
    refuse("the address needs user@host")


def field(value):
    return value.replace("\\", "\\\\").replace(":", "\\:")


with open(password_file) as src:
    secret = src.readline().rstrip("\r\n")
if not secret:
    refuse("empty password file")
line = ":".join(field(v) for v in (
    parts.hostname, str(parts.port or 5432),
    unquote(parts.path.lstrip("/")) or unquote(parts.username),
    unquote(parts.username), secret))
fd = os.open(pgpass, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w") as dst:
    dst.write(line + "\n")
os.chmod(pgpass, 0o600)
PGPASSEOF
}

#=== FUNCTION ==========================================================
# NAME:         write_config
# DESCRIPTION:  Writes the server config from the template on first start,
#               with a random token and the hash of a random dashboard
#               password, readable only by the server user.
#=======================================================================
write_config() {
    python3 - "${TEMPLATE}" "${CONFIG_FILE}" "${PASSWORD_FILE}" "${PG_DSN}" "${PGPASS_FILE}" "${TLS_SAN}" <<'PYEOF'
import json
import secrets
import sys
from werkzeug.security import generate_password_hash

# The PostgreSQL arguments and the certificate names are optional: empty keeps
# SQLite and the certificate with the container names only.
template, config_file, password_file, pg_dsn, pgpass, tls_san = (sys.argv[1:] + ["", "", ""])[:6]
names = [n.strip() for n in tls_san.split(",") if n.strip()]
for name in names:
    if any(c in name for c in ('"', "\\", "\n", "\r", " ")):
        print("--- SI_TLS_SAN refused: quote, backslash, space or line break in %r ---" % name)
        sys.exit(1)
token = secrets.token_hex(32)
password = secrets.token_urlsafe(18)
digest = generate_password_hash(password, method="pbkdf2:sha256")
with open(template) as src:
    text = src.read()
# Only the quoted values: the template comments name the placeholders too.
text = text.replace('"__AUTH_TOKEN__"', '"%s"' % token)
text = text.replace('"__PASSWORD_HASH__"', '"%s"' % digest)
if pg_dsn:
    sep = "&" if "?" in pg_dsn else "?"
    text = text.replace('  type: "sqlite"\n',
                        '  type: "postgresql"\n'
                        '  postgresql_dsn: "%s%spassfile=%s"\n'
                        % (pg_dsn, sep, pgpass), 1)
if names:
    text = text.replace("  tls_san: []\n", "  tls_san: %s\n" % json.dumps(names), 1)
with open(config_file, "w") as dst:
    dst.write(text)
with open(password_file, "w") as dst:
    dst.write(password + "\n")
PYEOF
    echo "--- First start: ${CONFIG_FILE} written; ingestion token in server.auth_token ---"
    echo "--- Dashboard user admin; password in ${PASSWORD_FILE} ---"
}

#=== FUNCTION ==========================================================
# NAME:         write_bundle
# DESCRIPTION:  Writes the entry bundle of the agents from the existing
#               configuration, as the user running this script, and exits.
#               Nothing in the configuration is written. Refuses a server
#               name that the certificate does not carry, because the agents
#               check it and would refuse the connection.
# PARAMETER 1:  the options after --bundle-out (see usage)
#=======================================================================
write_bundle() {
    local out="" name="" port="8443" ca=""
    while [ $# -gt 0 ]; do
        case "$1" in
            --bundle-out|--server-name|--server-port|--ca)
                # [AUD-248] Without the value, shift 2 fails and set -e ended
                # the script with an error of the shell, not the usage.
                if [ $# -lt 2 ] || [ -z "$2" ]; then
                    echo "--- Option $1 needs a value ---"
                    usage
                    exit 2
                fi
                case "$1" in
                    --bundle-out) out="$2" ;;
                    --server-name) name="$2" ;;
                    --server-port) port="$2" ;;
                    --ca) ca="$2" ;;
                esac
                shift 2 ;;
            *) echo "--- Unknown option: $1 ---"; usage; exit 2 ;;
        esac
    done
    case "${port}" in
        ''|*[!0-9]*)
            echo "--- --server-port must be a number from 1 to 65535: ${port} ---"
            usage
            exit 2 ;;
    esac
    if [ "${#port}" -gt 5 ] || [ "${port}" -lt 1 ] || [ "${port}" -gt 65535 ]; then
        echo "--- --server-port must be a number from 1 to 65535: ${port} ---"
        usage
        exit 2
    fi
    if [ -z "${out}" ] || [ -z "${name}" ]; then
        echo "--- --bundle-out and --server-name are required ---"
        usage
        exit 2
    fi
    if [ ! -r "${CONFIG_FILE}" ]; then
        echo "--- ${CONFIG_FILE} not found: start the server once before writing the bundle ---"
        exit 1
    fi
    python3 - "${APP_DIR}" "${CONFIG_FILE}" "${out}" "${name}" "${port}" "${ca}" <<'BUNDLEEOF'
import argparse
import ipaddress
import os
import sys

app_dir, config_file, out, name, port, ca = sys.argv[1:7]
sys.path.insert(0, app_dir)
import yaml  # noqa: E402
from cryptography import x509  # noqa: E402
from cryptography.hazmat.backends import default_backend  # noqa: E402
from src.core import provisionamento as prov  # noqa: E402


def fail(reason, code=1):
    print("--- Bundle not written: %s ---" % reason)
    sys.exit(code)


try:
    port = int(port)
except ValueError:
    fail("--server-port must be a number", 2)
with open(config_file) as src:
    config = yaml.safe_load(src) or {}
server = config.get("server") or {}
security = config.get("security") or {}
token = str(server.get("auth_token") or "").strip()
cert = server.get("ssl_cert") or "/etc/sys-inspector/server_cert.pem"
public = security.get("public_key_path") or "/etc/sys-inspector/public_key.pem"
if not token or token in ("CHANGE_ME", "__AUTH_TOKEN__"):
    fail("server.auth_token is not set in %s" % config_file)
for path in (cert, public) + ((ca,) if ca else ()):
    if not os.path.isfile(path):
        fail("%s not found (start the server once to create it)" % path)
with open(cert, "rb") as src:
    certificate = x509.load_pem_x509_certificate(src.read(), default_backend())
try:
    san = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    dns = [n.lower() for n in san.get_values_for_type(x509.DNSName)]
    ips = [str(i) for i in san.get_values_for_type(x509.IPAddress)]
except x509.ExtensionNotFound:
    dns, ips = [], []
try:
    covered = str(ipaddress.ip_address(name)) in ips
except ValueError:
    covered = name.lower() in dns
if not ca and not covered:
    fail("%s is not in the server certificate (%s); set SI_TLS_SAN before the first start, "
         "or remove server_cert.pem and server_key.pem from the configuration volume, add the "
         "name to server.tls_san in %s and restart the container"
         % (name, ", ".join(dns + ips), config_file))
args = argparse.Namespace(server_name=name, server_port=port)
prov.exportar_pacote_do_agente(out, public, cert, token, args, ca=ca or None)
print("--- Entry bundle of the agents in %s (0600; carries the token) ---" % out)
print("--- Server for the agents: %s:%d ---" % (name, port))
BUNDLEEOF
}

case "${1:-}" in
    --help) usage; exit 0 ;;
    --version) echo "${SCRIPT_VERSION}"; exit 0 ;;
    --bundle-out|--server-name|--server-port|--ca) write_bundle "$@"; exit 0 ;;
esac

echo "--- Checking configuration ---"
if [ -n "${PG_DSN}" ]; then
    write_pgpass
fi
if [ ! -f "${CONFIG_FILE}" ]; then
    write_config
elif [ -n "${PG_DSN}" ] && ! grep -q '^  type: "postgresql"' "${CONFIG_FILE}"; then
    # The volume already holds a configuration from an earlier start; storage
    # is decided there, not by the environment (AUD-089).
    echo "--- SI_POSTGRESQL_DSN is set, but ${CONFIG_FILE} keeps its own storage ---"
    echo "--- (written on an earlier start); edit storage.type there to change it ---"
fi

echo "========================================"
echo " --- script concluido. --- "
echo "========================================"
cd "${APP_DIR}"
exec python3 main.py --mode server --config "${CONFIG_FILE}"
