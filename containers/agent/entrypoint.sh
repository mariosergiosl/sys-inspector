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
# VERSION:      1.3
# CREATED:      2026-12-01
# REVISION:     2026-12-02 1.1: provisioning retried until it succeeds
#               (marker file), config 0600, bundle removed after use
#               (AUD-135, AUD-140)
#               2026-12-17 1.2: the analyst public key goes to /config; the
#               template points it to /etc/sys-inspector, which is the host
#               /etc mounted read-only, and provisioning failed with
#               "Read-only file system" on every start
#               2026-12-18 1.3: usage lists the capabilities of
#               run-agent.sh instead of --privileged (AUD-248)
#=======================================================================

set -e

SCRIPT_VERSION="1.3"
CONFIG_DIR="${SI_CONFIG_DIR:-/config}"
CONFIG_FILE="${CONFIG_DIR}/config.yaml"
BUNDLE="${SI_AGENT_BUNDLE:-${CONFIG_DIR}/agent-bundle.tar.gz}"
APP_DIR="${SI_APP_DIR:-/usr/share/sys-inspector}"
TEMPLATE="${APP_DIR}/conf/config.yaml"
# Written only after a provisioning that succeeded (AUD-135).
MARKER="${CONFIG_DIR}/.provisioned"
BTF="${SI_BTF:-/sys/kernel/btf/vmlinux}"

umask 077

#=== FUNCTION ==========================================================
# NAME:         usage
# DESCRIPTION:  Prints the help text.
#=======================================================================
usage() {
    echo "Usage: $(basename "$0") [--help] [--version]"
    echo "Starts the sys-inspector agent against the HOST. Run with --pid=host,"
    echo "--network=host, the capabilities BPF, PERFMON, SYS_ADMIN, SYS_PTRACE,"
    echo "SYS_RESOURCE and DAC_READ_SEARCH, seccomp, SELinux label and AppArmor"
    echo "turned off for this container, and the host paths mounted read-only"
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
        echo "--- Agent not provisioned and no entry bundle at ${BUNDLE} ---"
        echo "--- Copy the bundle of 'sys-inspector init-server --bundle-out' to the /config volume ---"
        exit 1
    fi
    # The template is copied again on every attempt, and init-agent runs with
    # --force: a first start that failed is retried from scratch on the next
    # start, instead of keeping a config.yaml with CHANGE_ME (AUD-135).
    install -m 0600 "${TEMPLATE}" "${CONFIG_FILE}"
    if ! python3 - "${CONFIG_DIR}" "${BUNDLE}" "${APP_DIR}" <<'PYEOF'
import os
import sys
sys.path.insert(0, sys.argv[3])
from src.core import provisionamento as prov

pasta, bundle = sys.argv[1:3]
# The template keeps the key in /etc/sys-inspector, which here is the host
# /etc, read-only: init-agent writes the key where public_key_path points.
config = os.path.join(pasta, "config.yaml")
texto = prov.definir(prov.ler(config), ["security", "public_key_path"],
                     os.path.join(pasta, "public_key.pem"))
prov.gravar(config, texto, modo=0o600, guardar_anterior=False)
args = prov.parser().parse_args(["init-agent", "--bundle", bundle, "--force"])
sys.exit(prov.init_agent(args, pasta=pasta))
PYEOF
    then
        echo "--- Provisioning failed; it is retried on the next start ---"
        exit 1
    fi
    chmod 0600 "${CONFIG_FILE}"
    touch "${MARKER}"
    # The bundle carries the agent token: it does not stay in the volume
    # once the token is in ${CONFIG_DIR}/agent_token (AUD-140).
    if [ "${BUNDLE}" = "${CONFIG_DIR}/agent-bundle.tar.gz" ]; then
        /usr/bin/rm -f "${BUNDLE}"
    fi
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
prov.gravar(config, texto, modo=0o600)
PYEOF
}

case "${1:-}" in
    --help) usage; exit 0 ;;
    --version) echo "${SCRIPT_VERSION}"; exit 0 ;;
esac

echo "--- Checking the view of the host ---"
check_host_view

echo "--- Checking configuration ---"
if [ ! -f "${MARKER}" ]; then
    provision
fi
force_core_engine

echo "========================================"
echo " --- script concluido. --- "
echo "========================================"
cd "${APP_DIR}"
exec python3 main.py --mode daemon --config "${CONFIG_FILE}"
