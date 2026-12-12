#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: examples/lab-vagrant/provision-agent.sh
# DESCRIPTION: Provisions the si-agent Vagrant VM using CO-RE (with BCC
#              fallback if BTF is unavailable) and sys-inspector init-agent.
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

set -euo pipefail

readonly SRC_DIR="/opt/sys-inspector-src"
readonly APP_DIR="/usr/share/sys-inspector"
readonly LIB_DIR="/usr/lib/sys-inspector"
readonly BUNDLE_IN="${SI_BUNDLE_IN:-/vagrant-state/agent-onboarding.tar.gz}"

if [ ! -f "${SRC_DIR}/main.py" ]; then
    echo "[ERROR] Repository source not found at ${SRC_DIR}. Set SI_REPO_DIR." >&2
    exit 1
fi

if [ ! -f "${BUNDLE_IN}" ]; then
    echo "[ERROR] Onboarding bundle not found at ${BUNDLE_IN}. Provision si-server first." >&2
    exit 1
fi

echo "[*] Installing agent dependencies on openSUSE..."
zypper --non-interactive --quiet refresh
PKGS=(python3 python3-cryptography python3-PyYAML libbpf1 rsync)
if [ -r /sys/kernel/btf/vmlinux ]; then
    PKGS+=(clang llvm bpftool make)
else
    PKGS+=(python3-bcc kernel-default-devel)
fi
zypper --non-interactive install --no-recommends "${PKGS[@]}"

echo "[*] Copying Sys-Inspector application to ${APP_DIR}..."
install --directory --mode=0755 "${APP_DIR}" "${LIB_DIR}" /etc/sys-inspector /var/lib/sys-inspector /var/log/sys-inspector
rsync --archive --delete \
    --exclude='.git' \
    --exclude='tests' \
    --exclude='__pycache__' \
    "${SRC_DIR}/" "${APP_DIR}/"

if [ -r /sys/kernel/btf/vmlinux ] && [ -f "${APP_DIR}/src/probes/core/Makefile" ]; then
    echo "[*] Building eBPF CO-RE object (base_trace.bpf.o)..."
    make --directory="${APP_DIR}/src/probes/core" base_trace.bpf.o
    install --mode=0644 "${APP_DIR}/src/probes/core/base_trace.bpf.o" "${LIB_DIR}/base_trace.bpf.o"
fi

install --mode=0644 "${APP_DIR}/systemd/sys-inspector.service" \
    /usr/lib/systemd/system/sys-inspector.service
# The unit reads the role file (config-agent.yaml), as in the packages.
install --mode=0640 "${APP_DIR}/conf/config.yaml" /etc/sys-inspector/config-agent.yaml
# Disposable lab: the agent runs the test scenarios the dashboard asks for
# (off by default everywhere else, daemon.allow_scenarios).
sed --in-place "s/^  allow_scenarios: false$/  allow_scenarios: true/" /etc/sys-inspector/config-agent.yaml

if [ ! -f /usr/sbin/sys-inspector ]; then
    cat <<'EOF' > /usr/sbin/sys-inspector
#!/usr/bin/env bash
exec python3 /usr/share/sys-inspector/main.py "$@"
EOF
    chmod 0755 /usr/sbin/sys-inspector
fi

echo "[*] Provisioning agent role from onboarding bundle..."
/usr/sbin/sys-inspector init-agent \
    --bundle "${BUNDLE_IN}" \
    --enable

systemctl status --no-pager sys-inspector.service || true
echo "[OK] Sys-Inspector agent is provisioned and running."
