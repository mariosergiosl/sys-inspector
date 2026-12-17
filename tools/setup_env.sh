#!/bin/bash
# ==============================================================================
# FILE: scripts/setup_env.sh
# USAGE: ./scripts/setup_env.sh [--install]
# DESCRIPTION: Environment validator for Sys-Inspector.
#              Checks for OS binaries, Python libraries (yaml, crypto, werkzeug), libbpf
#              for the CO-RE engine and, optionally, bcc for kernels without BTF.
#              Can optionally install missing dependencies via zypper.
#
# OPTIONS:
#   --install    Attempts to install missing packages using zypper (root req).
#   --help       Displays this help message.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# VERSION: 2.0.0
# ==============================================================================

# ------------------------------------------------------------------------------
# GLOBAL CONFIGURATION
# ------------------------------------------------------------------------------

# ANSI Colors (US-ASCII compatible)
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

# Required binaries and their respective packages on openSUSE
# Format: "binary:package"
DEPENDENCIES=(
    "python3:python3"
    "ip:iproute2"
    "tc:iproute2"
    "lsblk:util-linux"
    "chattr:e2fsprogs"
    "gcc:gcc"
    "wget:wget"
    "iptables:iptables"
)

INSTALL_MODE=false

# ------------------------------------------------------------------------------
# HELPER FUNCTIONS
# ------------------------------------------------------------------------------

# NAME: log_msg
# DESCRIPTION: Standardized logging output.
# PARAMETER: $1 = Level (INFO, WARN, ERR, TYPE), $2 = Message
log_msg() {
    local level="$1"
    local msg="$2"
    local color="$NC"

    case "$level" in
        INFO) color="$GREEN" ;;
        WARN) color="$YELLOW" ;;
        ERR)  color="$RED" ;;
        TYPE) color="$CYAN" ;;
    esac

    echo -e "${color}[$level]${NC} $msg"
}

# NAME: check_root
# DESCRIPTION: Verifies if the user has root privileges.
# PARAMETER: None
check_root() {
    if [[ "$EUID" -ne 0 ]]; then
        return 1
    fi
    return 0
}

# NAME: check_python_bcc
# DESCRIPTION: Validates if the bcc library is importable in Python 3.
# PARAMETER: None
check_python_bcc() {
    python3 -c "from bcc import BPF" > /dev/null 2>&1
    return $?
}

# NAME: check_python_yaml
# DESCRIPTION: Verifies if the PyYAML library is installed and importable.
# PARAMETERS: None
check_python_yaml() {
    python3 -c "import yaml" >/dev/null 2>&1
}

# NAME: check_python_crypto
# DESCRIPTION: Verifies if the Python Cryptography library is installed.
# PARAMETERS: None
check_python_crypto() {
    python3 -c "import cryptography" >/dev/null 2>&1
}

# NAME: check_python_werkzeug
# DESCRIPTION: Verifies if the Python Werkzeug library (server password check) is installed.
# PARAMETERS: None
check_python_werkzeug() {
    python3 -c "import werkzeug" >/dev/null 2>&1
}

# NAME: check_libbpf
# DESCRIPTION: Verifies if libbpf (CO-RE engine of the agent) is present.
# PARAMETERS: None
check_libbpf() {
    ldconfig -p 2>/dev/null | grep -c "libbpf\.so" >/dev/null 2>&1
}

# ------------------------------------------------------------------------------
# MAIN LOGIC - PRE-FLIGHT CHECKS
# ------------------------------------------------------------------------------

if [[ "$1" == "--help" ]]; then
    grep "^# USAGE:" "$0" -A 10 | sed 's/^#//'
    exit 0
fi

if [[ "$1" == "--install" ]]; then
    INSTALL_MODE=true
fi

log_msg "TYPE" "Starting Sys-Inspector Environment Check..."

# ------------------------------------------------------------------------------
# 1. Binary Checks
# ------------------------------------------------------------------------------
MISSING_PKGS=()
for dep in "${DEPENDENCIES[@]}"; do
    bin="${dep%%:*}"
    pkg="${dep##*:}"
    
    if ! command -v "$bin" > /dev/null 2>&1; then
        log_msg "WARN" "Binary '$bin' NOT found (Expected package: $pkg)"
        MISSING_PKGS+=("$pkg")
    else
        log_msg "INFO" "Binary '$bin' is present."
    fi
done

# ------------------------------------------------------------------------------
# 2. libbpf (CO-RE engine) and, only as a fallback, Python BCC
# ------------------------------------------------------------------------------
if ! check_libbpf; then
    log_msg "WARN" "libbpf is NOT installed (needed by the agent CO-RE engine)."
    MISSING_PKGS+=("libbpf1")
else
    log_msg "INFO" "libbpf is present."
fi
# BCC is only the fallback for kernels without BTF: reported, not required.
if [[ ! -e /sys/kernel/btf/vmlinux ]] && ! check_python_bcc; then
    log_msg "WARN" "Kernel without BTF and no Python 'bcc': the agent needs python3-bcc and the kernel headers."
    MISSING_PKGS+=("python3-bcc")
elif check_python_bcc; then
    log_msg "INFO" "Python BCC library is functional (fallback engine)."
fi

# ------------------------------------------------------------------------------
# 3. Python PyYAML Check
# ------------------------------------------------------------------------------
if ! check_python_yaml; then
    log_msg "WARN" "Python library 'PyYAML' is NOT installed."
    MISSING_PKGS+=("python3-PyYAML")
else
    log_msg "INFO" "Python PyYAML library is functional."
fi

# ------------------------------------------------------------------------------
# 4. Python Cryptography Check
# ------------------------------------------------------------------------------
if ! check_python_crypto; then
    log_msg "WARN" "Python library 'cryptography' is NOT installed."
    MISSING_PKGS+=("python3-cryptography")
else
    log_msg "INFO" "Python Cryptography library is functional."
fi

# ------------------------------------------------------------------------------
# 5. Python Werkzeug Check (server: dashboard password check)
# ------------------------------------------------------------------------------
if ! check_python_werkzeug; then
    log_msg "WARN" "Python library 'werkzeug' is NOT installed (needed by the server)."
    MISSING_PKGS+=("python3-Werkzeug")
else
    log_msg "INFO" "Python Werkzeug library is functional."
fi

# ------------------------------------------------------------------------------
# 6. Decision & Installation
# ------------------------------------------------------------------------------
if [[ ${#MISSING_PKGS[@]} -eq 0 ]]; then
    log_msg "INFO" "All dependencies are satisfied. Environment is READY."
    exit 0
fi

if [[ "$INSTALL_MODE" == "false" ]]; then
    log_msg "ERR" "Missing dependencies found. Run with --install as root to fix."
    exit 1
fi

# Attempting installation
if ! check_root; then
    log_msg "ERR" "Root privileges are required to install packages."
    exit 1
fi

log_msg "TYPE" "Attempting to install missing packages: ${MISSING_PKGS[*]}"
zypper --non-interactive install "${MISSING_PKGS[@]}"
if [[ $? -eq 0 ]]; then
    log_msg "INFO" "Installation successful. Re-run script to verify."
else
    log_msg "ERR" "Installation failed. Check zypper logs."
    exit 1
fi

exit 0