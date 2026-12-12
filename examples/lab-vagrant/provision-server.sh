#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: examples/lab-vagrant/provision-server.sh
# DESCRIPTION: Provisions the si-server Vagrant VM using sys-inspector
#              init-server and exports the agent onboarding bundle.
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

set -euo pipefail

readonly SRC_DIR="/opt/sys-inspector-src"
readonly APP_DIR="/usr/share/sys-inspector"
readonly SERVER_IP="${SI_SERVER_IP:-192.168.56.10}"
readonly DB_ENGINE="${SI_DB:-sqlite}"
readonly BUNDLE_OUT="${SI_BUNDLE_OUT:-/vagrant-state/agent-onboarding.tar.gz}"

if [ ! -f "${SRC_DIR}/main.py" ]; then
    echo "[ERROR] Repository source not found at ${SRC_DIR}. Set SI_REPO_DIR." >&2
    exit 1
fi

echo "[*] Installing server dependencies on openSUSE..."
zypper --non-interactive --quiet refresh
PKGS=(python3 python3-cryptography python3-PyYAML python3-Werkzeug rsync)
if [ "${DB_ENGINE}" = "postgresql" ]; then
    PKGS+=(postgresql-server python3-psycopg2)
fi
zypper --non-interactive install --no-recommends "${PKGS[@]}"

if [ "${DB_ENGINE}" = "postgresql" ]; then
    systemctl enable --now postgresql.service
fi

echo "[*] Copying Sys-Inspector application to ${APP_DIR}..."
install --directory --mode=0755 "${APP_DIR}" /etc/sys-inspector /var/lib/sys-inspector /var/log/sys-inspector
rsync --archive --delete \
    --exclude='.git' \
    --exclude='tests' \
    --exclude='__pycache__' \
    "${SRC_DIR}/" "${APP_DIR}/"

install --mode=0644 "${APP_DIR}/systemd/sys-inspector-server.service" \
    /usr/lib/systemd/system/sys-inspector-server.service
# The unit reads the role file (config-server.yaml), as in the packages.
install --mode=0640 "${APP_DIR}/conf/config.yaml" /etc/sys-inspector/config-server.yaml

if [ ! -f /usr/sbin/sys-inspector ]; then
    cat <<'EOF' > /usr/sbin/sys-inspector
#!/usr/bin/env bash
exec python3 /usr/share/sys-inspector/main.py "$@"
EOF
    chmod 0755 /usr/sbin/sys-inspector
fi

echo "[*] Provisioning server role (db=${DB_ENGINE}, host=${SERVER_IP})..."
/usr/sbin/sys-inspector init-server \
    --db "${DB_ENGINE}" \
    --server-name "${SERVER_IP}" \
    --server-port 8443 \
    --bundle-out "${BUNDLE_OUT}"

chmod 0600 "${BUNDLE_OUT}" || true

systemctl daemon-reload
systemctl enable --now sys-inspector-server.service

echo "[OK] Sys-Inspector server is running."
echo "     Dashboard URL: https://127.0.0.1:8443 (forwarded from ${SERVER_IP}:8443)"
echo "     Initial password file on VM: /etc/sys-inspector/dashboard-password"
