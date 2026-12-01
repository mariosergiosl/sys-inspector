#!/bin/bash
#=======================================================================
# FILE:         run-agent.sh
# USAGE:        run-agent.sh [-h] [-v] [-n] [-e podman|docker] [-i image] [-b bundle]
# DESCRIPTION:  Starts the sys-inspector agent container against this host
#               (F-082, part 2): privileged, host PID and network namespaces,
#               kernel interfaces of the host, and the host paths the
#               collectors read mounted read-only on the same paths.
# OPTIONS:      see function 'usage' below
# REQUIREMENTS: podman or docker; the image built from
#               containers/agent/Containerfile
# BUGS:         ---
# NOTES:        The list of host paths is HOST_PATHS below; a path missing on
#               this host is skipped (Debian has no /var/lib/rpm, SUSE no
#               /var/lib/dpkg). Nothing of the host is mounted read-write.
# AUTHOR:       Mario Luz
# VERSION:      1.0
# CREATED:      2026-12-01
# REVISION:     ---
#=======================================================================

set -e

SCRIPT_VERSION="1.0"
ENGINE="podman"
IMAGE="sys-inspector-agent"
NAME="sys-inspector-agent"
BUNDLE=""
DRY_RUN=0
# Host paths read by the collectors (inventory, packages, persistence,
# accounts, logs, kernel modules), mounted read-only on the same path.
HOST_PATHS="/etc /boot /lib/modules /usr/lib/modules /usr/lib/systemd/system
/var/lib/rpm /usr/lib/sysimage/rpm /var/lib/dpkg /var/log /var/spool/cron
/home /root /tmp /var/tmp /dev/shm /usr/share/xml/scap"
# Kernel interfaces: BTF and tracing for the CO-RE engine, bpf filesystem.
KERNEL_PATHS="/sys/kernel/btf /sys/kernel/debug /sys/kernel/tracing /sys/fs/bpf"

#=== FUNCTION ==========================================================
# NAME:         usage
# DESCRIPTION:  Prints the help text.
#=======================================================================
usage() {
    echo "Usage: $(basename "$0") [-h] [-v] [-n] [-e podman|docker] [-i image] [-b bundle]"
    echo "  -e  container engine (default: podman)"
    echo "  -i  image name (default: sys-inspector-agent)"
    echo "  -b  entry bundle of 'init-server --bundle-out', copied to the /config"
    echo "      volume on the first start"
    echo "  -n  prints the command without running it"
    echo "  -h  this help; -v  version"
}

#=== FUNCTION ==========================================================
# NAME:         mount_args
# DESCRIPTION:  Prints one -v option per existing host path, read-only for
#               the paths of HOST_PATHS.
#=======================================================================
mount_args() {
    local p
    for p in ${HOST_PATHS}; do
        if [ -e "${p}" ] && [ ! -L "${p}" ]; then
            echo "-v ${p}:${p}:ro"
        fi
    done
    for p in ${KERNEL_PATHS}; do
        if [ -d "${p}" ]; then
            echo "-v ${p}:${p}"
        fi
    done
}

while getopts "hvne:i:b:" opt; do
    case "${opt}" in
        h) usage; exit 0 ;;
        v) echo "${SCRIPT_VERSION}"; exit 0 ;;
        n) DRY_RUN=1 ;;
        e) ENGINE="${OPTARG}" ;;
        i) IMAGE="${OPTARG}" ;;
        b) BUNDLE="${OPTARG}" ;;
        *) usage; exit 1 ;;
    esac
done

echo "--- Preparing the volumes ---"
if [ -n "${BUNDLE}" ]; then
    if [ ! -r "${BUNDLE}" ]; then
        echo "--- Bundle ${BUNDLE} not readable ---"
        exit 1
    fi
    if [ "${DRY_RUN}" = "0" ]; then
        "${ENGINE}" volume inspect si-agent-config >/dev/null 2>&1 \
            || "${ENGINE}" volume create si-agent-config >/dev/null
        "${ENGINE}" run --rm -v si-agent-config:/config -v "$(readlink -f "${BUNDLE}"):/b.tgz:ro" \
            --entrypoint /bin/sh "${IMAGE}" -c 'install -m 0600 /b.tgz /config/agent-bundle.tar.gz'
    fi
fi

echo "--- Starting the agent container ---"
# shellcheck disable=SC2046
set -- run -d --name "${NAME}" --privileged --pid=host --network=host \
    --restart=unless-stopped \
    -v si-agent-config:/config -v si-agent-data:/var/lib/sys-inspector \
    $(mount_args) "${IMAGE}"
if [ "${DRY_RUN}" = "1" ]; then
    echo "${ENGINE} $*"
else
    "${ENGINE}" "$@"
fi

echo "========================================"
echo " --- script concluido. --- "
echo "========================================"
