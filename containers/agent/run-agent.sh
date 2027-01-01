#!/bin/bash
#=======================================================================
# FILE:         run-agent.sh
# USAGE:        run-agent.sh [-h] [-v] [-n] [-P] [-e podman|docker] [-i image] [-b bundle]
# DESCRIPTION:  Starts the sys-inspector agent container against this host
#               (F-082, part 2): eBPF capabilities, host PID and network namespaces,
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
# VERSION:      1.2
# CREATED:      2026-12-01
# REVISION:     2026-12-02 1.1: capabilities instead of --privileged (-P
#               keeps it), BTF read-only, label=disable for the bundle
#               copy under SELinux, arguments in an array (AUD-137, AUD-140)
#               2026-12-31 1.2: limit of open files, as in the systemd unit
#=======================================================================

set -e

SCRIPT_VERSION="1.2"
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
# Kernel interfaces of the CO-RE engine: BTF is only read (AUD-137); tracing
# and the bpf filesystem are where the probes are attached.
KERNEL_RO_PATHS="/sys/kernel/btf"
KERNEL_PATHS="/sys/kernel/debug /sys/kernel/tracing /sys/fs/bpf"
# [AUD-137] Capabilities instead of --privileged: BPF and PERFMON load and
# attach the probes (kernel 5.8 or newer, the CO-RE minimum), SYS_ADMIN covers
# kprobes on kernels that still ask for it, SYS_PTRACE and DAC_READ_SEARCH
# read /proc/<pid> of every process, SYS_RESOURCE raises the locked memory.
# The default seccomp profile blocks bpf(2), and SELinux labels would block
# the host files: both are turned off for this container only. -P falls back
# to --privileged.
PRIVILEGE_MODE="caps"
CAPS="BPF PERFMON SYS_ADMIN SYS_PTRACE SYS_RESOURCE DAC_READ_SEARCH"

#=== FUNCTION ==========================================================
# NAME:         usage
# DESCRIPTION:  Prints the help text.
#=======================================================================
usage() {
    echo "Usage: $(basename "$0") [-h] [-v] [-n] [-P] [-e podman|docker] [-i image] [-b bundle]"
    echo "  -e  container engine (default: podman)"
    echo "  -i  image name (default: sys-inspector-agent)"
    echo "  -b  entry bundle of 'init-server --bundle-out', copied to the /config"
    echo "      volume on the first start"
    echo "  -n  prints the command without running it"
    echo "  -P  runs with --privileged instead of the list of capabilities"
    echo "  -h  this help; -v  version"
}

#=== FUNCTION ==========================================================
# NAME:         mount_args
# DESCRIPTION:  Prints one -v option per existing host path, read-only for
#               the paths of HOST_PATHS.
#=======================================================================
mount_args() {
    local p
    for p in ${HOST_PATHS} ${KERNEL_RO_PATHS}; do
        if [ -e "${p}" ] && [ ! -L "${p}" ]; then
            ARGS+=(-v "${p}:${p}:ro")
        fi
    done
    for p in ${KERNEL_PATHS}; do
        if [ -d "${p}" ]; then
            ARGS+=(-v "${p}:${p}")
        fi
    done
}

while getopts "hvnPe:i:b:" opt; do
    case "${opt}" in
        h) usage; exit 0 ;;
        v) echo "${SCRIPT_VERSION}"; exit 0 ;;
        n) DRY_RUN=1 ;;
        P) PRIVILEGE_MODE="privileged" ;;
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
        # label=disable: under SELinux enforcing the bind mount of the bundle
        # is unreadable without it (AUD-137).
        "${ENGINE}" run --rm --security-opt label=disable -v si-agent-config:/config \
            -v "$(readlink -f "${BUNDLE}"):/b.tgz:ro" \
            --entrypoint /bin/sh "${IMAGE}" -c 'install -m 0600 /b.tgz /config/agent-bundle.tar.gz'
    fi
fi

echo "--- Starting the agent container ---"
ARGS=(run -d --name "${NAME}" --pid=host --network=host --restart=unless-stopped
      --ulimit nofile=65536:65536)
if [ "${PRIVILEGE_MODE}" = "privileged" ]; then
    ARGS+=(--privileged)
else
    for c in ${CAPS}; do
        ARGS+=(--cap-add "${c}")
    done
    ARGS+=(--security-opt seccomp=unconfined --security-opt label=disable
           --security-opt apparmor=unconfined)
fi
ARGS+=(-v si-agent-config:/config -v si-agent-data:/var/lib/sys-inspector)
mount_args
ARGS+=("${IMAGE}")
if [ "${DRY_RUN}" = "1" ]; then
    echo "${ENGINE} ${ARGS[*]}"
else
    "${ENGINE}" "${ARGS[@]}"
fi

echo "========================================"
echo " --- script concluido. --- "
echo "========================================"
