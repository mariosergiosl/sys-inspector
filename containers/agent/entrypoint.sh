#!/bin/bash
#=======================================================================
# FILE:         entrypoint.sh
# USAGE:        entrypoint.sh [--help] [--version]
# DESCRIPTION:  Container entrypoint of the sys-inspector agent role
#               (F-082, part 2). Checks that the container sees the host
#               (PID namespace, BTF), provisions the agent on the first start
#               from the entry bundle of init-server (/config/agent-bundle.tar.gz),
#               forces the CO-RE engine and starts the daemon in the
#               foreground.
# OPTIONS:      see function 'usage' below
# REQUIREMENTS: python3 with cryptography and PyYAML, libbpf1 and the CO-RE
#               object (installed in the image)
# BUGS:         ---
# NOTES:        SI_CONFIG_DIR, SI_APP_DIR and SI_BTF override the paths (tests).
#               The configuration lives in /config, not in /etc: /etc is the
#               host /etc, mounted read-only so the collectors read the host.
#               umask 077 holds for every start: token, keys and database are
#               readable only by root.
# AUTHOR:       Mario Luz
# VERSION:      1.0
# CREATED:      2026-12-01
# REVISION:     ---
#=======================================================================

set -e

SCRIPT_VERSION="1.0"
CONFIG_DIR="${SI_CONFIG_DIR:-/config}"
CONFIG_FILE="${CONFIG_DIR}/config.yaml"
BUNDLE="${SI_AGENT_BUNDLE:-${CONFIG_DIR}/agent-bundle.tar.gz}"
APP_DIR="${SI_APP_DIR:-/usr/share/sys-inspector}"
TEMPLATE="${APP_DIR}/conf/config.yaml"
BTF="${SI_BTF:-/sys/kernel/btf/vmlinux}"

umask 077

#=== FUNCTION ==========================================================
# NAME:         usage
# DESCRIPTION:  Prints the help text.
#=======================================================================
usage() {
    echo "Usage: $(basename "$0") [--help] [--version]"
    echo "Starts the sys-inspector agent against the HOST. Run privileged, with"
    echo "--pid=host and --network=host and the host paths mounted read-only"
    echo "(containers/agent/run-agent.sh). On the first start, without"
    echo "${CONFIG_FILE}, provisions the agent from ${BUNDLE}, the entry"
    echo "bundle written by 'sys-inspector init-server --bundle-out'."
}

#=== FUNCTION ==========================================================
# NAME:         check_host_view
# DESCRIPTION:  Refuses to start when the container does not see the host:
#               own PID namespace (the agent would inspect only itself) or
#               no kernel BTF (the image carries only the CO-RE engine).
#=======================================================================
check_host_view() {
    if [ "$$" = "1" ]; then
        echo "--- Refused: the container has its own PID namespace; run with --pid=host ---"
        exit 1
    fi
    if [ ! -r "${BTF}" ]; then
        echo "--- Refused: ${BTF} not readable; the image runs the CO-RE engine only ---"
        echo "--- (kernel with BTF, 5.8 or newer); on older kernels install the agent package ---"
        exit 1
    fi
}

#=== FUNCTION ==========================================================
# NAME:         provision
# DESCRIPTION:  First start: copies the default configuration to /config and
#               runs init-agent with the entry bundle, writing the server
#               address, the token (0600), the server CA and the analyst
#               public key under /config.
#=======================================================================
provision() {
    if [ ! -r "${BUNDLE}" ]; then
        echo "--- No ${CONFIG_FILE} and no entry bundle at ${BUNDLE} ---"
        echo "--- Copy the bundle of 'sys-inspector init-server --bundle-out' to the /config volume ---"
        exit 1
    fi
    install -m 0640 "${TEMPLATE}" "${CONFIG_FILE}"
    python3 - "${CONFIG_DIR}" "${BUNDLE}" "${APP_DIR}" <<'PYEOF'
import sys
sys.path.insert(0, sys.argv[3])
from src.core import provisionamento as prov

pasta, bundle = sys.argv[1:3]
args = prov.parser().parse_args(["init-agent", "--bundle", bundle])
sys.exit(prov.init_agent(args, pasta=pasta))
PYEOF
    echo "--- First start: agent provisioned in ${CONFIG_DIR} ---"
}

#=== FUNCTION ==========================================================
# NAME:         force_core_engine
# DESCRIPTION:  Sets daemon.probe_engine to core and keeps the state paths on
#               the /var/lib/sys-inspector volume, on every start.
#=======================================================================
force_core_engine() {
    python3 - "${CONFIG_FILE}" "${APP_DIR}" <<'PYEOF'
import sys
sys.path.insert(0, sys.argv[2])
from src.core import provisionamento as prov

config = sys.argv[1]
texto = prov.ler(config)
for caminho, valor in ((["daemon", "probe_engine"], "core"),
                       (["storage", "sqlite_path"], "/var/lib/sys-inspector/sys_inspector.db")):
    texto = prov.definir(texto, caminho, valor)
prov.gravar(config, texto, modo=0o640)
PYEOF
}

case "${1:-}" in
    --help) usage; exit 0 ;;
    --version) echo "${SCRIPT_VERSION}"; exit 0 ;;
esac

echo "--- Checking the view of the host ---"
check_host_view

echo "--- Checking configuration ---"
if [ ! -f "${CONFIG_FILE}" ]; then
    provision
fi
force_core_engine

echo "========================================"
echo " --- script concluido. --- "
echo "========================================"
cd "${APP_DIR}"
exec python3 main.py --mode daemon --config "${CONFIG_FILE}"
