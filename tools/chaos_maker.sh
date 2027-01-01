#!/bin/bash
# ======================================================================================
# FILE: scripts/chaos_maker.sh
# USAGE: ./scripts/chaos_maker.sh [OPTIONS]
# DESCRIPTION: Advanced Chaos Generator for Sys-Inspector Validation.
#              Simulates Network degradation, Disk I/O, Process anomalies,
#              Security Inspection (Fanotify), Real Containers (Podman),
#              GPU/Crypto-mining signatures, and Process Priority (Nice).
#
#              WARNING: Run only on a test VM! Affects the entire VM network.
#
# OPTIONS:
#   --net        Enable Network degradation (Loss/Delay + TCP/UDP Flood + DNS Noise)
#   --firewall   Enable Firewall Drops (Simulates EDR blocking traffic)
#   --disk       Enable Disk I/O stress & Immutable file simulation
#   --proc       Enable Process anomalies (Zombie/Hidden/Unsafe Libs/Nice/Deleted)
#   --fanotify   Enable Fanotify Inspection Simulation (EDR Simulation)
#   --container  Enable Container Simulation (Podman/Docker or Unshare fallback)
#   --gpu        Enable Fake GPU/Crypto-mining Simulation (Memory Signature)
#   --probes     Enable the 13 new eBPF probe signals (F-201, 2026-08-17/18):
#                cred_change, kmod_load, new_listener, accepted_conn,
#                mem_access, memfd_create, exec_mem_grant, bpf_use,
#                file_deleted, file_renamed, ns_change, kexec_load, dns_query
#   --lote2      Enable the Lote 2 signals (2026-08-19): tls_sni (C-022),
#                mount_op and pivot_root (C-023), plus the rootkit collector
#                layers that are safe to trigger (C-037 S1/S2/S3)
#   --sondas-novas  Enable the 7 low-frequency probes of 2026-12-01 (F-436):
#                execveat from a memfd, process_vm_writev on itself,
#                kexec_file_load with invalid descriptors, setuid bit on a
#                scenario file, io_uring_setup and userfaultfd
#   --atomic     Techniques from the Atomic Red Team catalogue, written here and
#                undone by the cleanup (F-279, D-036): reverse shell to a local
#                listener (T1059.004), setuid on an own copy (T1548.001),
#                renamed utility (T1036.003), shell history truncated
#                (T1070.003), file date changed (T1070.006), base64 decoded to
#                the shell (T1140), fake private key read (T1552.004)
#   --rootkit    Load the DEMO kernel rootkit (C-037 layer S5). NOT included in
#                --all: it taints the kernel until reboot and needs the module
#                built by hand first (tools/rootkit_demo/, make). Read the
#                README there before using it
#   --all        Enable ALL tests EXCEPT --rootkit (Default if no option given)
#   --duration   Duration in seconds before auto-stop (Default: 120)
#   --verbose    Show every step and process of each module, and the banner. The
#                agent always runs with it, because the server reads the log
#   --help       Show this message
#   --version    Show the script version
#
# PARAMETERS: None
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# VERSION: 2.1.0
# ======================================================================================

# --------------------------------------------------------------------------------------
# CONFIGURATION & CONSTANTS
# --------------------------------------------------------------------------------------
# [REV-023] The work folder is created by mktemp right before the modules run:
# unpredictable name, mode 0700, owned by the user running the scenario (root).
# Until 2026-12-12 it was the fixed /tmp/chaos_artifacts with mode 777, and any local
# user could swap a script that the scenario then ran as root, or plant a link that
# the scenario followed when writing. The modules find the folder in SI_CHAOS_DIR.
TEMP_DIR=""
FAKE_LIB=""
FAKE_DEV=""
# Use /dev/shm for realistic shared memory/driver simulation
FAKE_GPU_HANDLE="/dev/shm/fake_dev_nvidia" 
LOG_FILE=""
TARGET_URL="http://google.com"

# Colors for Output (ANSI - US-ASCII)
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
GREY='\033[0;90m'
NC='\033[0m'

# Default Settings
DURATION=120
ENABLE_NET=false
ENABLE_FW=false
ENABLE_DISK=false
ENABLE_PROC=false
ENABLE_FANO=false
ENABLE_CONT=false
ENABLE_LOTE2=false
ENABLE_ROOTKIT=false
ENABLE_GPU=false
ENABLE_PROBES=false
ENABLE_SONDAS_NOVAS=false
ENABLE_ATOMIC=false
ALL_MODE=false
# [F-020] Short screen by default: module lines, warnings, errors and the final
# summary. --verbose shows the detail lines too.
VERBOSE=false
WARNINGS=0
CLEANED=""
OTHER_MODULES=""

# --------------------------------------------------------------------------------------
# HELPER FUNCTIONS
# --------------------------------------------------------------------------------------

# NAME: log_msg
# DESCRIPTION: standardized logging with timestamp
# PARAMETER: $1 = Level (INFO, WARN, ERROR), $2 = Message
log_msg() {
    local level="$1"
    local msg="$2"
    local timestamp=$(date +'%H:%M:%S')
    local color="$NC"

    # [F-020] Sub-steps of a module are detail.
    if [ "$level" = "INFO" ] && [ "$VERBOSE" != "true" ] && [ "${msg#   ->}" != "$msg" ]; then
        return 0
    fi
    case "$level" in
        WARN|ERR) WARNINGS=$((WARNINGS + 1)) ;;
    esac
    case "$level" in
        INFO) color="$GREEN" ;;
        WARN) color="$YELLOW" ;;
        ERR)  color="$RED" ;;
        TYPE) color="$CYAN" ;;
    esac

    echo -e "${GREY}[$timestamp]${NC} ${color}[$level]${NC} $msg"
}

# NAME: detail
# DESCRIPTION: [F-020] Prints a detail line (process, file) only with --verbose.
# PARAMETER: $1 = Message
detail() {
    if [ "$VERBOSE" = "true" ]; then
        echo "$1"
    fi
    return 0
}

# NAME: cleaned
# DESCRIPTION: [F-020] Records one thing the cleanup undid, for the summary.
# PARAMETER: $1 = What was undone
cleaned() {
    CLEANED="${CLEANED}${CLEANED:+; }$1"
}

# NAME: usage
# DESCRIPTION: Prints the help message extracted from the file header, from
#              OPTIONS up to PARAMETERS. A fixed line count cut the list short
#              when options were added.
# PARAMETER: None
usage() {
    sed -n '/^# OPTIONS:/,/^# PARAMETERS:/p' "$0" | sed '$d' | sed 's/^#//'
    exit 0
}

# NAME: version
# DESCRIPTION: Prints the script version, read from the file header so that a
#              single place declares it.
# PARAMETER: None
version() {
    grep -m1 "^# VERSION:" "$0" | sed 's/^# VERSION:[[:space:]]*/chaos_maker.sh /'
    exit 0
}

# NAME: check_root
# DESCRIPTION: Verifies if the script is running with root privileges.
# PARAMETER: None
check_root() {
    if [ "$EUID" -ne 0 ]; then
        log_msg "ERR" "Root privileges required (sudo)."
        exit 1
    fi
}

# NAME:         escreve_probe_lib
# DESCRIPTION:  Creates the shared library of the probe artifacts. It lives
#               in a function, not inside the --probes block, because
#               MODULE 7.6 (--lote2) also imports it: tied to the other
#               block, running --lote2 alone broke with ImportError.
escreve_probe_lib() {
    [ -f "${TEMP_DIR}/probe_lib.py" ] && return 0
    cat << 'EOF' > "${TEMP_DIR}/probe_lib.py"
import ctypes
import time

libc = ctypes.CDLL(None, use_errno=True)

# x86_64 syscall numbers. No dependency on the libc version, because not
# every old glibc exposes a wrapper for the newer ones (memfd_create, bpf).
SYS_INIT_MODULE = 175
SYS_BPF = 321
SYS_KEXEC_LOAD = 246
SYS_MEMFD_CREATE = 319

PTRACE_ATTACH = 16
PTRACE_DETACH = 17


def loop(segundos, funcao):
    """Roda 'funcao' em loop nesta sonda, sem derrubar o processo se falhar."""
    while True:
        try:
            funcao()
        except Exception:
            pass
        time.sleep(segundos)
EOF
}

# NAME: cleanup
# DESCRIPTION: Restores system state, kills child processes and removes artifacts.
# PARAMETER: None
cleanup() {
    echo ""
    log_msg "INFO" "Stopping Chaos & Cleaning up artifacts..."

    # 1. Kill direct child processes first
    # [F-541] Container fallback (module 7, host without podman/docker). The
    # inner process is PID 1 of its namespace, and it and unshare ignore SIGTERM:
    # they stayed in the agent cgroup and delayed the service stop by 90 s. Before
    # item 1, while the parent still says which one is the inner process.
    if [ -n "${CONT_PID:-}" ]; then
        pkill -KILL -P "$CONT_PID" 2>/dev/null
        kill -KILL "$CONT_PID" 2>/dev/null
    fi

    # The command substitution is itself a child of $$ while pgrep runs, so
    # only the pids still alive after the listing are counted.
    local filhos=0 pid_filho
    for pid_filho in $(pgrep -P $$ 2>/dev/null); do
        [ -e "/proc/${pid_filho}" ] && filhos=$((filhos + 1))
    done
    pkill -P $$ 2>/dev/null && cleaned "${filhos:-0} scenario process(es) stopped"

    # 2. Kill the Fake EDR and Victim FIRST (Release Kernel Hooks)
    #    If we don't kill the EDR first, the victim might stay frozen forever.
    pkill -f "fake_edr_agent" 2>/dev/null
    pkill -f "victim_loader" 2>/dev/null
    
    # 2.1 Kill C binary helpers specifically
    pkill -f "edr_blocker" 2>/dev/null

    # 2.2 Kill specific python patterns (cleaner targeting)
    pkill -f "artifact_net.py"
    pkill -f "artifact_gpu.py"
    pkill -f "artifact_io.py"
    pkill -f "artifact_unsafe.py"
    pkill -f "artifact_zombie.py"
    pkill -f "kryptominer"
    pkill -f "nice_test_low"
    pkill -f "sudo_simulator"
    pkill -f "artifact_fw.py"
    pkill -f "artifact_fano.py"
    pkill -f "probe_cred_change.py"
    pkill -f "probe_kmod_load.py"
    pkill -f "probe_listener.py"
    pkill -f "probe_mem_access.py"
    pkill -f "probe_memfd_create.py"
    pkill -f "probe_exec_mem_grant.py"
    pkill -f "probe_bpf_use.py"
    pkill -f "probe_file_ops.py"
    pkill -f "probe_kexec_load.py"
    pkill -f "probe_f436_"
    pkill -f "${TEMP_DIR}/atomic_t"
    pkill -f "si_chaos_renomeado"
    # probe_ns_change is not python: it is the "unshare --fork --pid -- sleep 2"
    # loop; pkill -P $$ (item 1) already kills the subshell that runs it, and
    # each "sleep 2" goes away on its own through --fork --pid when it loses
    # its unshare parent.

    # [Lote 2] Artifacts of 2026-08-19.
    pkill -f "probe_tls_sni.py"
    pkill -f "probe_tls_sink.py"
    pkill -f "probe_mount.sh"
    pkill -f "probe_pivot_root.sh"

    # 2.3 [Lote 2] Undo what CHANGES the host, not just kill processes.
    #
    # This is the difference between the Lote 2 artifacts and the earlier ones:
    # a mount, a kernel module and ld.so.preload survive the death of the
    # process that created them. Leaving any of the three behind contaminates
    # the next run and, for the preload, the whole host.

    # Mount: the loop unmounts on its own, but if the script died between
    # mount and umount a dangling mount is left. Repeated because there may be
    # more than one stacked on the same point.
    for _tentativa in 1 2 3; do
        mountpoint -q "${TEMP_DIR}/mnt_destino" 2>/dev/null || break
        umount "${TEMP_DIR}/mnt_destino" 2>/dev/null || break
    done

    # ld.so.preload: take out only the line we planted, and the file when nothing is left.
    # Known pitfall (2026-08-07): removing the file does NOT unmap the library
    # from processes already running. When validating a following run,
    # restart the services (or the host) before concluding that the cleanup
    # failed.
    if [ -f "${TEMP_DIR}/preload_plantado" ]; then
        sed -i '\#^/usr/local/lib/libchaosprobe\.so$#d' /etc/ld.so.preload 2>/dev/null || true
        [ -s /etc/ld.so.preload ] || rm -f /etc/ld.so.preload
        # With the line still there (disk full, for example) the library stays: without it every
        # program of the host would print an error.
        if grep -qxF "/usr/local/lib/libchaosprobe.so" /etc/ld.so.preload 2>/dev/null; then
            echo "[CHAOS] /etc/ld.so.preload still has /usr/local/lib/libchaosprobe.so: remove the line by hand"
        else
            rm -f /usr/local/lib/libchaosprobe.so
            cleaned "/etc/ld.so.preload restored"
        fi
    fi

    # In-tree module loaded to prove layer S1.
    if [ -f "${TEMP_DIR}/kmod_carregado" ]; then
        rmmod "$(cat "${TEMP_DIR}/kmod_carregado")" 2>/dev/null \
            && cleaned "kernel module $(cat "${TEMP_DIR}/kmod_carregado") unloaded"
    fi

    # Teaching rootkit: it can only be removed AFTER it reappears in the list on
    # its own, because rmmod looks for it in the very list it left. The warning
    # matters: if the cleanup runs before hide_seconds expires, the module stays
    # loaded until the operator removes it by hand (or until reboot).
    if [ -f "${TEMP_DIR}/rootkit_carregado" ]; then
        # A few attempts: the hide_seconds timer and the cleanup can fall in
        # the same second, and an rmmod before the module reappeared left it
        # loaded for the next run (F-368).
        RK_REMOVIDO=false
        for _ in 1 2 3 4 5 6 7 8 9 10; do
            if rmmod sysinspector_demo_hide 2>/dev/null; then
                RK_REMOVIDO=true; break
            fi
            sleep 2
        done
        if [ "$RK_REMOVIDO" = "true" ]; then
            log_msg "INFO" "[ROOTKIT] modulo didatico removido."
            cleaned "demo rootkit unloaded"
        else
            log_msg "WARN" "[ROOTKIT] sysinspector_demo_hide ainda escondido: aguarde o fim de hide_seconds e rode 'rmmod sysinspector_demo_hide'. O kernel segue tingido ate o reboot."
        fi
    fi

    # 3. Restore Network Rules
    if [ "$ENABLE_NET" = "true" ]; then
        IFACE=$(ip route | grep default | awk '{print $5}' | head -n1)
        [ -z "$IFACE" ] && IFACE="lo"
        # Same interface where the module applied netem: on the gateway it is
        # lo. Without this the delay and loss stayed on lo until reboot
        # (AUD-051).
        [ -n "${NETEM_IFACE:-}" ] && IFACE="${NETEM_IFACE}"
        if command -v tc >/dev/null 2>&1; then
            tc qdisc del dev "$IFACE" root 2>/dev/null && cleaned "delay and loss removed from $IFACE"
        fi
    fi
    
    # 4. Remove Firewall Rules
    if command -v iptables >/dev/null 2>&1; then
        iptables -D OUTPUT -p tcp --dport 8888 -j DROP 2>/dev/null && cleaned "firewall rule removed"
    fi
    if command -v nft >/dev/null 2>&1; then
        nft delete table inet si_chaos 2>/dev/null && cleaned "firewall table removed"
    fi
    
    # 5. Stop Containers
    if command -v podman &> /dev/null; then
        # "rm -f" answers 0 for a container that does not exist.
        podman container exists sys-inspector-test-chaos 2>/dev/null \
            && podman rm -f sys-inspector-test-chaos >/dev/null 2>&1 && cleaned "container removed"
    elif command -v docker &> /dev/null; then
        docker inspect sys-inspector-test-chaos >/dev/null 2>&1 \
            && docker rm -f sys-inspector-test-chaos >/dev/null 2>&1 && cleaned "container removed"
    fi
    
    # 6. Remove Artifacts (Handle chattr removal if exists)
    if [ -f "${TEMP_DIR}/immutable.dat" ]; then
        # Check if chattr exists before running
        if command -v chattr >/dev/null 2>&1; then
            chattr -i "${TEMP_DIR}/immutable.dat" 2>/dev/null
        fi
    fi
    # What a step could not do on this host (no user namespaces, no cgroup v2).
    if [ -s "${TEMP_DIR}/passos.err" ]; then
        grep -v '^ \|^Traceback' "${TEMP_DIR}/passos.err" | sort -u | while read -r linha; do
            log_msg "INFO" "[ATOMIC] step not run: ${linha}"
        done
    fi
    # [F-539] The same for the file of the T1222.002 step, and the control
    # group of the T1611 step, which the kernel only removes when empty.
    if [ -f "${TEMP_DIR}/atomic_t1222_002_imutavel.dat" ]; then
        chattr -i "${TEMP_DIR}/atomic_t1222_002_imutavel.dat" 2>/dev/null
    fi
    if [ -f "${TEMP_DIR}/grupo_criado" ]; then
        GRUPO=$(cat "${TEMP_DIR}/grupo_criado")
        for _ in 1 2 3 4 5; do
            [ -d "$GRUPO" ] || break
            rmdir "$GRUPO" 2>/dev/null && cleaned "control group of the scenario removed" && break
            sleep 1
        done
        [ -d "$GRUPO" ] && log_msg "WARN" "[ATOMIC] control group not removed: ${GRUPO}"
    fi
    
    # Clean fake handles
    if [ -f "$FAKE_GPU_HANDLE" ]; then
        rm -f "$FAKE_GPU_HANDLE"
    fi

    if [ -d "$TEMP_DIR" ]; then
        rm -rf "$TEMP_DIR" && cleaned "work folder removed"
    fi

    # [F-020] Final summary: what this run planted and what the cleanup undid.
    echo "--- Summary ---"
    echo "    Modules run:${SI_MODULES}${OTHER_MODULES}"
    echo "    Warnings and errors: ${WARNINGS}"
    echo "    Undone: ${CLEANED:-nothing}"
    log_msg "INFO" "System Restored. Exiting."
    exit 0
}

# --------------------------------------------------------------------------------------
# MAIN EXECUTION & ARGUMENT PARSING
# --------------------------------------------------------------------------------------

trap cleanup SIGINT SIGTERM

# Argument Parsing
#
# check_root comes AFTER this loop, not before. Before it, --help and
# --version required sudo and exited with code 1, which breaks the rule that
# every script answers those two without privilege, and prevented the
# cheapest check that the script runs: calling --help on any host.
if [[ $# -eq 0 ]]; then
    ALL_MODE=true
fi

while [[ "$#" -gt 0 ]]; do
    case $1 in
        --net) ENABLE_NET=true ;;
        --firewall) ENABLE_FW=true ;;
        --disk) ENABLE_DISK=true ;;
        --proc) ENABLE_PROC=true ;;
        --fanotify) ENABLE_FANO=true ;;
        --container) ENABLE_CONT=true ;;
        --gpu) ENABLE_GPU=true ;;
        --probes) ENABLE_PROBES=true ;;
        --lote2) ENABLE_LOTE2=true ;;
        --sondas-novas) ENABLE_SONDAS_NOVAS=true ;;
        --atomic) ENABLE_ATOMIC=true ;;
        --rootkit) ENABLE_ROOTKIT=true ;;
        --all) ALL_MODE=true ;;
        --duration) shift; DURATION="$1" ;;
        --verbose|-v) VERBOSE=true ;;
        --help) usage ;;
        --version) version ;;
        *) log_msg "ERR" "Unknown parameter passed: $1"; exit 1 ;;
    esac
    shift
done

# Only here: the informational options above have already exited, and what
# remains plants artifacts on the host, which does need privilege.
check_root

if [ "$ALL_MODE" = "true" ]; then
    ENABLE_NET=true; ENABLE_FW=true; ENABLE_DISK=true; ENABLE_PROC=true
    ENABLE_FANO=true; ENABLE_CONT=true; ENABLE_GPU=true; ENABLE_PROBES=true
    ENABLE_LOTE2=true; ENABLE_SONDAS_NOVAS=true; ENABLE_ATOMIC=true
    # ENABLE_ROOTKIT stays OUT of --all on purpose: it loads code into the
    # kernel, taints the host until the next boot and risks a race on the
    # module list. Whoever wants it has to write --rootkit.
fi

#--- Modules of this run ------------------------------------------------
# Lists the modules this script has and this run enables, in the codes the
# server uses to link each artifact to its module (src/core/cenario.py).
# Without this line, the server cannot tell "module missing in this version
# of the script" from "artifact outside the capture window".
SI_MODULES=""
[ "$ENABLE_NET" = "true" ] && SI_MODULES="${SI_MODULES} NET"
[ "$ENABLE_FW" = "true" ] && SI_MODULES="${SI_MODULES} FW"
[ "$ENABLE_DISK" = "true" ] && SI_MODULES="${SI_MODULES} DISK"
[ "$ENABLE_PROC" = "true" ] && SI_MODULES="${SI_MODULES} PROC"
[ "$ENABLE_FANO" = "true" ] && SI_MODULES="${SI_MODULES} EDR"
[ "$ENABLE_GPU" = "true" ] && SI_MODULES="${SI_MODULES} GPU"
[ "$ENABLE_SONDAS_NOVAS" = "true" ] && SI_MODULES="${SI_MODULES} PROBES"
[ "$ENABLE_ATOMIC" = "true" ] && SI_MODULES="${SI_MODULES} ATOMIC"
[ "$ENABLE_ROOTKIT" = "true" ] && SI_MODULES="${SI_MODULES} ROOTKIT"
SI_SCRIPT_VERSION=$(grep -m1 '^# VERSION:' "$0" | sed 's/^# VERSION:[[:space:]]*//')
log_msg "INFO" "SI_MODULES:${SI_MODULES} (chaos_maker ${SI_SCRIPT_VERSION})"

#--- Gateway lock --------------------------------------------------------
# The network and firewall chaos is transient, but on the host that routes
# the lab it takes down ALL other agents at once, and the operator loses
# exactly the hosts they meant to observe. Whoever starts it from the screen
# button cannot know which host they are clicking.
#
# The lock lives HERE, in the canonical script, not only in the wrapper:
# both callers (wrapper and daemon) inherit the same rule, instead of each
# reimplementing its own and diverging silently.
#
# It only acts when the host really OWNS the lab gateway IP; on other hosts
# the call goes on unchanged.
LAB_GATEWAY_IP="${LAB_GATEWAY_IP:-192.168.56.200}"
if [ "${SAFE_ON_GATEWAY:-0}" = "1" ] \
   && ip -o addr 2>/dev/null | grep -q "${LAB_GATEWAY_IP}"; then
    # Revised on 2026-11-23 (decision: the scenario runs everything). The
    # only step that affects other hosts is the packet delay and loss (tc
    # netem) on the outgoing interface; on the gateway it goes to the local
    # interface. The traffic generators target 127.0.0.1 and the firewall
    # rule only drops outgoing port 8888, so network and firewall keep running.
    NETEM_IFACE="lo"
    echo "--- SAFE_ON_GATEWAY: este host possui ${LAB_GATEWAY_IP}; degradacao de rede so na interface local ---"
fi

# Visual Header, only with --verbose.
[ "$VERBOSE" = "true" ] && echo -e "${CYAN}
   _____ _    _  ___   ____  _____ 
  / ____| |  | |/ _ \ / __ \| ____|
 | |    | |__| | |_| | |  | | |__  
 | |    |  __  |  _  | |  | |___ \ 
 | |____| |  | | | | | |__| |___) |
  \_____|_|  |_|_| |_|\____/|____/ 
   Sys-Inspector Chaos Generator
              v${SI_SCRIPT_VERSION}
${NC}"

TEMP_DIR="$(mktemp -d /tmp/chaos_artifacts.XXXXXXXX)" || {
    log_msg "ERR" "Could not create the scenario work folder under /tmp"
    exit 1
}
chmod 0700 "$TEMP_DIR"
FAKE_LIB="${TEMP_DIR}/libnvidia-ml.so"
FAKE_DEV="${TEMP_DIR}/fake_dev_nvidia0"
LOG_FILE="${TEMP_DIR}/chaos.log"
export SI_CHAOS_DIR="$TEMP_DIR"
log_msg "INFO" "Preparing Environment in ${TEMP_DIR}..."
log_msg "INFO" "Test Duration: ${DURATION}s"
# [F-020] The summary names every module that ran, not only the ones the
# server tracks (those stay out of SI_MODULES, whose codes are the server's).
[ "$ENABLE_CONT" = "true" ] && OTHER_MODULES="${OTHER_MODULES} CONT"
[ "$ENABLE_PROBES" = "true" ] && OTHER_MODULES="${OTHER_MODULES} F201"
[ "$ENABLE_LOTE2" = "true" ] && OTHER_MODULES="${OTHER_MODULES} LOTE2"

# --------------------------------------------------------------------------------------
# MODULE 1: NETWORK DEGRADATION (TCP/UDP + DNS Noise)
# --------------------------------------------------------------------------------------
if [ "$ENABLE_NET" = "true" ]; then
    IFACE=$(ip route | grep default | awk '{print $5}' | head -n1)
    [ -z "$IFACE" ] && IFACE="lo"
    [ -n "${NETEM_IFACE:-}" ] && IFACE="${NETEM_IFACE}"
    
    log_msg "TYPE" "[NET] Network Fault Injection ($IFACE)"
    if command -v tc >/dev/null 2>&1; then
        log_msg "INFO" "   -> Injecting 100ms Delay & 5% Packet Loss..."
        tc qdisc add dev "$IFACE" root netem delay 100ms loss 5% 2>/dev/null || \
        tc qdisc change dev "$IFACE" root netem delay 100ms loss 5%
    else
        log_msg "WARN" "   -> 'tc' command not found. Packet loss simulation skipped."
    fi

    log_msg "INFO" "   -> Spawning Traffic Generators (TCP/UDP/DNS)..."
    
    # TCP Generator (Aggregation Test)
    (while true; do 
        wget -q --timeout=1 --tries=1 -O /dev/null "$TARGET_URL"
        sleep 0.8
    done) &
    PID_TCP=$!
    detail "      * TCP Gen PID: $PID_TCP (Target: $TARGET_URL)"

    # UDP + DNS Flood Script
    cat << 'EOF' > "${TEMP_DIR}/artifact_net.py"
import socket, time, threading, random
def flood_udp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    while True:
        try: s.sendto(b"X"*512, ("127.0.0.1", 9999))
        except: pass
        time.sleep(0.02)

def dns_noise():
    # Simulates DGA (Domain Generation Algorithm) queries
    domains = ["google.com", "fail.net", "bot.c2", "update.linux"]
    while True:
        try: 
            target = random.choice(domains)
            socket.gethostbyname(target)
        except: pass
        time.sleep(2)

t1 = threading.Thread(target=flood_udp); t1.daemon=True; t1.start()
t2 = threading.Thread(target=dns_noise); t2.daemon=True; t2.start()
while True: time.sleep(1)
EOF
    python3 "${TEMP_DIR}/artifact_net.py" &
    PID_NET=$!
    detail "      * UDP/DNS Gen PID: $PID_NET"
else
    log_msg "TYPE" "[NET] SKIPPED"
fi

# --------------------------------------------------------------------------------------
# MODULE 2: FIREWALL DROPS
# --------------------------------------------------------------------------------------
if [ "$ENABLE_FW" = "true" ]; then
    log_msg "TYPE" "[FW] Firewall Drop Simulation"
    # nft on the hosts that no longer ship iptables, in a table of its own.
    FW_PRONTO=false
    if command -v iptables >/dev/null 2>&1; then
        log_msg "INFO" "   -> Adding IPTables DROP rule for port 8888..."
        iptables -A OUTPUT -p tcp --dport 8888 -j DROP
        FW_PRONTO=true
    elif command -v nft >/dev/null 2>&1; then
        log_msg "INFO" "   -> Adding nftables drop rule for port 8888..."
        nft -f - << 'EOF' && FW_PRONTO=true
table inet si_chaos {
    chain saida {
        type filter hook output priority 0; policy accept;
        tcp dport 8888 drop
    }
}
EOF
    fi
    if [ "$FW_PRONTO" = "true" ]; then
        cat << 'EOF' > "${TEMP_DIR}/artifact_fw.py"
import socket, time
while True:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.5)
        s.connect(("8.8.8.8", 8888))
    except: pass
    time.sleep(0.2)
EOF
        python3 "${TEMP_DIR}/artifact_fw.py" &
        PID_FW=$!
        detail "      * Connector PID: $PID_FW (Tries 8.8.8.8:8888)"
    else
        log_msg "WARN" "   -> no usable 'iptables' or 'nft'. Drop simulation skipped."
    fi
else
    log_msg "TYPE" "[FW] SKIPPED"
fi

# --------------------------------------------------------------------------------------
# MODULE 3: DISK I/O STRESS
# --------------------------------------------------------------------------------------
if [ "$ENABLE_DISK" = "true" ]; then
    log_msg "TYPE" "[DISK] I/O Stress & File Anomalies"
    
    # 1. Immutable File
    touch "${TEMP_DIR}/immutable.dat"
    if command -v chattr &>/dev/null; then
        chattr +i "${TEMP_DIR}/immutable.dat" 2>/dev/null
        detail "      * Created Immutable File: ${TEMP_DIR}/immutable.dat"
    fi

    # 2. IO Writer
    cat << 'EOF' > "${TEMP_DIR}/artifact_io.py"
import time, os
while True:
    try:
        with open(os.path.join(os.environ["SI_CHAOS_DIR"], "io_test.dat"), "wb") as f:
            f.write(os.urandom(1024*1024*5)) # 5MB
            f.flush()
            os.fsync(f.fileno())
    except: pass
    time.sleep(0.5)
EOF
    python3 "${TEMP_DIR}/artifact_io.py" &
    PID_IO=$!
    detail "      * I/O Stress PID: $PID_IO"
else
    log_msg "TYPE" "[DISK] SKIPPED"
fi

# --------------------------------------------------------------------------------------
# MODULE 4: PROCESS ANOMALIES
# --------------------------------------------------------------------------------------
if [ "$ENABLE_PROC" = "true" ]; then
    log_msg "TYPE" "[PROC] Process & Forensics Anomalies"
    
    # 1. Unsafe Lib Load (Check if gcc exists first)
    if command -v gcc >/dev/null 2>&1; then
        echo 'int harmless(){return 0;}' > "${TEMP_DIR}/libunsafe.c"
        gcc -shared -o "${TEMP_DIR}/libunsafe.so" -fPIC "${TEMP_DIR}/libunsafe.c" 2>/dev/null
        
        cat << EOF > "${TEMP_DIR}/artifact_unsafe.py"
import time, ctypes
try: ctypes.CDLL("${TEMP_DIR}/libunsafe.so")
except: pass
while True: time.sleep(1)
EOF
        python3 "${TEMP_DIR}/artifact_unsafe.py" &
        detail "      * Unsafe Lib Loader PID: $!"
    else
        log_msg "WARN" "   -> GCC not found. Skipping Unsafe Lib compilation."
    fi

    # 2. Nice Priority
    cp "$(which python3)" "${TEMP_DIR}/nice_test_low"
    nice -n -5 "${TEMP_DIR}/nice_test_low" -c "import time; time.sleep(100)" &
    detail "      * Nice (-5) PID: $! (Exec: nice_test_low)"
    
    # 3. Deleted Binary
    cp "$(which sleep)" "${TEMP_DIR}/deleted_sleep"
    "${TEMP_DIR}/deleted_sleep" 100 &
    PID_DEL=$!
    sleep 0.2
    rm -f "${TEMP_DIR}/deleted_sleep"
    detail "      * Deleted Binary PID: $PID_DEL (deleted_sleep)"

    # 4. Zombie Process (Persistent)
    cat << 'EOF' > "${TEMP_DIR}/artifact_zombie.py"
import os, time, sys
try:
    pid = os.fork()
    if pid > 0:
        # Parent sleeps and does NOT wait for child -> Child becomes zombie
        # We rename the process to make it obvious
        with open(f"/proc/{os.getpid()}/comm", "w") as f:
            f.write("zombie_maker")
        time.sleep(100)
    else:
        # Child exits immediately
        sys.exit(0)
except OSError:
    pass
EOF
    python3 "${TEMP_DIR}/artifact_zombie.py" &
    detail "      * Zombie Maker PID: $!"

    # 5. SUDO Simulator
    # Runs a dummy process to test SUDO badge detection
    if command -v sudo >/dev/null 2>&1; then
        sudo -n sleep 1000 2>/dev/null &
        detail "      * SUDO Simulator spawned (if allowed)"
    else
        # Fallback if sudo fails (for non-root dev envs)
        (exec -a "sudo_sim" sleep 1000) &
    fi

else
    log_msg "TYPE" "[PROC] SKIPPED"
fi

# --------------------------------------------------------------------------------------
# MODULE 5: FANOTIFY SIMULATION
# --------------------------------------------------------------------------------------
if [ "$ENABLE_FANO" = "true" ]; then
    log_msg "TYPE" "[EDR] Fanotify Inspection Simulation"
    # Use ctypes to call libc.fanotify_init to create a REAL handle
    cat << 'EOF' > "${TEMP_DIR}/artifact_fano.py"
import time, ctypes, os
try:
    libc = ctypes.CDLL(None)
    # fanotify_init(FAN_CLASS_NOTIF, 0) -> return valid FD or -1
    # 0 = FAN_CLASS_NOTIF (default)
    fd = libc.fanotify_init(0, 0)
except:
    pass
while True: time.sleep(1)
EOF
    python3 "${TEMP_DIR}/artifact_fano.py" &
    detail "      * Mock Inspector PID: $! (Holds REAL fanotify handle)"
else
    log_msg "TYPE" "[EDR] SKIPPED"
fi

# --------------------------------------------------------------------------------------
# MODULE 5.1: REAL FANOTIFY BLOCKER (EDR FREEZE SIMULATION) (FAKE EDR & VICTIM)
# --------------------------------------------------------------------------------------
if [ "$ENABLE_FANO" = "true" ]; then
    log_msg "TYPE" "[EDR] Real Fanotify Blocking Simulation (C-Based)"

    # 1. Create the specific malware file to be blocked
    touch "${TEMP_DIR}/malware.sample"

    # 2. Generate C Code for the "Fake EDR Agent"
    cat << 'EOF' > "${TEMP_DIR}/fake_edr.c"
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/fanotify.h>
#include <sys/types.h>
#include <unistd.h>
#include <errno.h>

int main(int argc, char *argv[]) {
    if (argc < 2) return 1;
    char *path = argv[1];

    // Initialize Fanotify (CLASS_CONTENT = can pause execution)
    int fd = fanotify_init(FAN_CLASS_CONTENT | FAN_CLOEXEC, O_RDONLY);
    if (fd < 0) { perror("fanotify_init"); return 1; }

    // Mark ONLY the specific file inode passed as argument
    if (fanotify_mark(fd, FAN_MARK_ADD, FAN_OPEN_PERM, AT_FDCWD, path) < 0) {
        perror("fanotify_mark");
        return 1;
    }

    printf("EDR_LISTENING\n");
    fflush(stdout);

    char buf[4096];
    while (1) {
        // Read events
        ssize_t len = read(fd, buf, sizeof(buf));
        if (len == -1 && errno != EAGAIN) break;

        struct fanotify_event_metadata *metadata;
        metadata = (struct fanotify_event_metadata *)buf;

        while (FAN_EVENT_OK(metadata, len)) {
            if (metadata->mask & FAN_OPEN_PERM) {
                // EDR LOGIC: We hold the process here!
                sleep(30); 

                // Decision: ALLOW
                struct fanotify_response response;
                response.fd = metadata->fd;
                response.response = FAN_ALLOW;
                write(fd, &response, sizeof(response));
                
                close(metadata->fd);
            }
            metadata = FAN_EVENT_NEXT(metadata, len);
        }
    }
    return 0;
}
EOF

    # 3. Compile and Run the EDR
    if command -v gcc &>/dev/null; then
        gcc "${TEMP_DIR}/fake_edr.c" -o "${TEMP_DIR}/fake_edr_agent" 2>/dev/null
        
        # Start the EDR blocker in background
        "${TEMP_DIR}/fake_edr_agent" "${TEMP_DIR}/malware.sample" &
        EDR_PID=$!
        
        # Wait for EDR to initialize hook
        sleep 1
        
        # 4. Create and Launch the Victim
        cp "$(which cat)" "${TEMP_DIR}/victim_loader"
        
        log_msg "INFO" "   -> Launching Victim (victim_loader) against protected file..."
        "${TEMP_DIR}/victim_loader" "${TEMP_DIR}/malware.sample" >/dev/null &
        VICTIM_PID=$!

        detail "      * Fake EDR Agent PID: $EDR_PID (Status: Blocking ${TEMP_DIR}/malware.sample)"
        detail "      * Victim PID: $VICTIM_PID (Status: Frozen by Fanotify)"
    else
        log_msg "WARN" "GCC not found. Skipping Real Fanotify compilation."
    fi
else
    log_msg "TYPE" "[EDR] SKIPPED"
fi

# --------------------------------------------------------------------------------------
# MODULE 6: GPU/MINING SIMULATION
# --------------------------------------------------------------------------------------
if [ "$ENABLE_GPU" = "true" ]; then
    log_msg "TYPE" "[GPU] Crypto-Miner Signature Simulation"
    
    # 1. Create fake device in shared memory (Host accessible)
    touch "$FAKE_GPU_HANDLE"
    
    # 2. Create Hybrid Miner Script
    cat <<EOF > "${TEMP_DIR}/kryptominer"
import time, os, math

# BEHAVIOR 1: Open GPU Handle (Simulate Driver Access)
try:
    fd = open('${FAKE_GPU_HANDLE}', 'w')
except:
    pass

# BEHAVIOR 2: Burn CPU (Simulate Mining Work)
while True:
    # Math loop to register user CPU time
    val = 0
    for i in range(1000, 5000):
        val += math.sqrt(i)
    time.sleep(0.05)
EOF
    
    # 3. Execution
    chmod +x "${TEMP_DIR}/kryptominer"
    python3 "${TEMP_DIR}/kryptominer" &
    detail "      * Miner PID: $! (Name: kryptominer)"
else
    log_msg "TYPE" "[GPU] SKIPPED"
fi

# --------------------------------------------------------------------------------------
# MODULE 7.5: PROBE SIGNALS (F-201, 2026-08-17/18)
# --------------------------------------------------------------------------------------
# Triggers the 13 new risk.py signals that had no dedicated artifact yet
# (F-201, Lote 1). dns_query is already exercised by MODULE 1 (dns_noise in
# artifact_net.py); not repeated here.
#
# SAFETY: init_module, kexec_load and bpf() use a kprobe at the ENTRY of the
# kernel function; they fire BEFORE any validation or effect. Calling the
# syscall with deliberately empty or invalid arguments triggers the probe and
# fails harmlessly before doing anything:
#   - init_module(NULL, 0, "")  -> immediate EFAULT, no module loads.
#   - kexec_load(0, 0, NULL, 0) -> nr_segments=0 is the very capability test
#     kexec-tools uses to know whether the syscall exists; with no segment
#     at all there is no new kernel to switch to.
#   - bpf(9999, NULL, 0)        -> invalid cmd, immediate -EINVAL.
# The others (memfd_create, mprotect+EXEC, ptrace attach/detach, bind/accept,
# setns/unshare, unlink/rename, sudo -u) are actual, safe operations: they
# do no harm because they do nothing beyond exercising the probe (memory
# allocated and freed, a test file, a local socket, etc.).
if [ "$ENABLE_PROBES" = "true" ]; then
    log_msg "TYPE" "[PROBES] F-201: 13 sinais novos do anomaly score"

    escreve_probe_lib

    # [2026-08-18] Until then the 12 signals ran in ONE process (threads
    # inside the same artifact_probes.py). It works, but concentrates
    # everything in a single tree row: a per-process attribution bug (e.g. a
    # tag leaking to the wrong PID) stays hidden, because the same PID
    # "should" have all the badges. Each probe is now its own SCRIPT AND
    # PROCESS, so each signal shows isolated in the tree, the way an analyst
    # needs to see it to trust that the badge is tied to the right process.
    #
    # probe_lib.py is imported by each one (avoids repeating the same
    # ctypes/syscall number boilerplate 8 times); still, each probe_*.py runs
    # as its own TOP-LEVEL PROCESS (python3 "$f" &), not as a thread inside a
    # larger process.

    # 1. cred_change: commit_creds, root changing uid through sudo.
    cat << 'EOF' > "${TEMP_DIR}/probe_cred_change.py"
import os
import subprocess
import sys
sys.path.insert(0, os.environ["SI_CHAOS_DIR"])
from probe_lib import loop


def toca():
    subprocess.Popen(["sudo", "-n", "-u", "nobody", "sleep", "2"],
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


loop(3, toca)
EOF

    # 2. kmod_load: init_module(NULL, 0, "") -> immediate EFAULT, no module
    #    actually loads (the kprobe at the function entry already fired).
    cat << 'EOF' > "${TEMP_DIR}/probe_kmod_load.py"
import os
import ctypes
import sys
sys.path.insert(0, os.environ["SI_CHAOS_DIR"])
from probe_lib import libc, loop, SYS_INIT_MODULE


def toca():
    libc.syscall(SYS_INIT_MODULE, None, ctypes.c_ulong(0), b"")


loop(4, toca)
EOF

    # 3. new_listener + accepted_conn: bind/listen and a LOCAL client
    #    connecting (same flow, it belongs in the same process: it is one
    #    thing, "this host opened and accepted a connection").
    cat << 'EOF' > "${TEMP_DIR}/probe_listener.py"
import os
import socket
import sys
import threading
sys.path.insert(0, os.environ["SI_CHAOS_DIR"])
from probe_lib import loop


def toca():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    porta = srv.getsockname()[1]
    srv.listen(1)

    def conecta():
        try:
            c = socket.create_connection(("127.0.0.1", porta), timeout=2)
            c.close()
        except Exception:
            pass

    threading.Thread(target=conecta, daemon=True).start()
    try:
        srv.settimeout(2)
        conn, _ = srv.accept()
        conn.close()
    except Exception:
        pass
    srv.close()


loop(3, toca)
EOF

    # 4. mem_access: ptrace attach/detach on a child OF THIS script (never
    #    on another process of the host).
    cat << 'EOF' > "${TEMP_DIR}/probe_mem_access.py"
import os
import subprocess
import sys
import time
sys.path.insert(0, os.environ["SI_CHAOS_DIR"])
from probe_lib import libc, loop, PTRACE_ATTACH, PTRACE_DETACH


def toca():
    filho = subprocess.Popen(["sleep", "5"])
    time.sleep(0.2)
    try:
        libc.ptrace(PTRACE_ATTACH, filho.pid, None, None)
        time.sleep(0.1)
        libc.ptrace(PTRACE_DETACH, filho.pid, None, None)
    except Exception:
        pass
    filho.wait()


loop(4, toca)
EOF

    # 5. memfd_create: allocates and frees, with no execution from it.
    cat << 'EOF' > "${TEMP_DIR}/probe_memfd_create.py"
import os
import sys
sys.path.insert(0, os.environ["SI_CHAOS_DIR"])
from probe_lib import libc, loop, SYS_MEMFD_CREATE


def toca():
    fd = libc.syscall(SYS_MEMFD_CREATE, b"chaos_probe_memfd", 0)
    if fd >= 0:
        os.close(fd)


loop(2, toca)
EOF

    # 6. exec_mem_grant: mprotect granting PROT_EXEC to a freshly allocated
    #    anonymous page. Only the PERMISSION changes; nothing is written or
    #    executed.
    cat << 'EOF' > "${TEMP_DIR}/probe_exec_mem_grant.py"
import os
import ctypes
import sys
sys.path.insert(0, os.environ["SI_CHAOS_DIR"])
from probe_lib import libc, loop


def toca():
    tamanho = 4096
    PROT_READ, PROT_WRITE, PROT_EXEC = 0x1, 0x2, 0x4
    MAP_PRIVATE, MAP_ANONYMOUS = 0x02, 0x20
    libc.mmap.restype = ctypes.c_void_p
    endereco = libc.mmap(None, tamanho, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0)
    if endereco and endereco != -1:
        libc.mprotect(ctypes.c_void_p(endereco), tamanho,
                      PROT_READ | PROT_WRITE | PROT_EXEC)
        libc.munmap(ctypes.c_void_p(endereco), tamanho)


loop(2, toca)
EOF

    # 7. bpf_use: bpf() with an invalid command -> immediate -EINVAL, no eBPF
    #    program actually loads.
    cat << 'EOF' > "${TEMP_DIR}/probe_bpf_use.py"
import os
import ctypes
import sys
sys.path.insert(0, os.environ["SI_CHAOS_DIR"])
from probe_lib import libc, loop, SYS_BPF


def toca():
    libc.syscall(SYS_BPF, ctypes.c_int(9999), None, ctypes.c_ulong(0))


loop(3, toca)
EOF

    # 8. file_deleted + file_renamed: same file, both sides of ONE typical
    #    anti-forensic operation (rename, then delete).
    cat << 'EOF' > "${TEMP_DIR}/probe_file_ops.py"
import os
import sys
sys.path.insert(0, os.environ["SI_CHAOS_DIR"])
from probe_lib import loop


def toca():
    base = os.path.join(os.environ["SI_CHAOS_DIR"], "probe_file_%d") % os.getpid()
    with open(base, "w") as f:
        f.write("chaos")
    os.rename(base, base + "_renamed")   # vfs_rename
    os.unlink(base + "_renamed")         # vfs_unlink


loop(2, toca)
EOF

    # 9. kexec_load: kexec_load(0, 0, NULL, 0), the very capability test
    #    kexec-tools uses. With no segment at all, there is no new kernel to
    #    switch to.
    cat << 'EOF' > "${TEMP_DIR}/probe_kexec_load.py"
import os
import ctypes
import sys
sys.path.insert(0, os.environ["SI_CHAOS_DIR"])
from probe_lib import libc, loop, SYS_KEXEC_LOAD


def toca():
    libc.syscall(SYS_KEXEC_LOAD, ctypes.c_ulong(0), ctypes.c_ulong(0),
                None, ctypes.c_ulong(0))


loop(6, toca)
EOF

    for f in probe_cred_change probe_kmod_load probe_listener \
             probe_mem_access probe_memfd_create probe_exec_mem_grant \
             probe_bpf_use probe_file_ops probe_kexec_load; do
        python3 "${TEMP_DIR}/${f}.py" &
        detail "      * ${f} PID: $!"
    done

    # 10. ns_change: setns/unshare. A command line of its own (no python
    #     needed), the same technique as the container fallback (MODULE 7),
    #     here as ITS OWN PROCESS so it neither depends on a missing
    #     podman/docker nor mixes with the container scenario.
    (while true; do
        unshare --fork --pid -- sleep 2 2>/dev/null
        sleep 3
    done) &
    detail "      * probe_ns_change PID: $!"

    detail "      * (dns_query ja coberto pelo MODULE 1 / dns_noise)"
else
    log_msg "TYPE" "[PROBES] SKIPPED"
fi

# --------------------------------------------------------------------------------------
# MODULE 7.6: LOTE 2 SIGNALS (C-022 SNI, C-023 mount/pivot_root, C-037 rootkit)
# --------------------------------------------------------------------------------------
# Same rule as MODULE 7.5, for the same reason (found on 2026-08-18): each
# signal runs in ITS OWN PROCESS, with a self-explanatory name. Signals
# concentrated in one process hide attribution errors, because that PID
# "should" have all the badges.
#
# One unavoidable, declared exception: pivot_root does NOT exist alone. It
# needs its own mount namespace (otherwise it would switch the root of the
# whole host) and a mount to become the root. So the process of that
# artifact carries three badges on purpose: NS_CHANGE, MOUNT_OP and
# PIVOT_ROOT. That is not lazy concentration, it is the actual shape of the
# event: a container escape is exactly that sequence, and seeing it together
# is what has to be proved.
if [ "$ENABLE_LOTE2" = "true" ]; then
    log_msg "TYPE" "[LOTE2] C-022 SNI, C-023 mount/pivot_root, C-037 rootkit"

    escreve_probe_lib

    # ----------------------------------------------------------------------
    # 1. tls_sni (C-022): ClientHello with SNI on a connection to port 443.
    # ----------------------------------------------------------------------
    # The destination is a LOCAL sink, not an internet site, for three
    # reasons: the proof cannot depend on the lab having internet access, the
    # queried name must be predictable for the check, and no test traffic
    # should leave the lab.
    #
    # The sink runs in a SEPARATE process on purpose. If it were a thread of
    # the same process, its bind and accept would stick the NEW_LISTENER and
    # ACCEPTED_CONN badges on the process that should show only TLS_SNI, and
    # the signal attribution could not be checked.
    #
    # The handshake FAILS on purpose (the sink does not speak TLS). It does
    # not matter: the probe captures the ClientHello in tcp_sendmsg, which
    # has already gone out.
    cat << 'EOF' > "${TEMP_DIR}/probe_tls_sink.py"
import socket
import sys

# TLS sink: accepts the connection on 443 and closes it. It exists only so
# the ClientHello has somewhere to go. It does not speak TLS, and need not.
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
try:
    srv.bind(("127.0.0.1", 443))
except Exception as exc:
    print("probe_tls_sink: nao consegui abrir a 443: %s" % exc)
    sys.exit(1)
srv.listen(8)
while True:
    try:
        conn, _ = srv.accept()
        conn.recv(4096)      # reads the ClientHello and discards it
        conn.close()
    except Exception:
        pass
EOF

    cat << 'EOF' > "${TEMP_DIR}/probe_tls_sni.py"
import os
import socket
import ssl
import sys
sys.path.insert(0, os.environ["SI_CHAOS_DIR"])
from probe_lib import loop

# ARBITRARY, recognizable name: it is how the report shows that the captured
# SNI came from this artifact and not from the host's own traffic.
NOME = "chaos-sni-probe.sys-inspector.test"


def toca():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    bruto = socket.create_connection(("127.0.0.1", 443), timeout=2)
    try:
        # The ClientHello (with the SNI) goes out HERE. The handshake does not
        # complete, because the sink does not speak TLS, and that is
        # irrelevant to the probe: it reads what was sent, not what came back.
        ctx.wrap_socket(bruto, server_hostname=NOME)
    except Exception:
        pass
    finally:
        try:
            bruto.close()
        except Exception:
            pass


loop(3, toca)
EOF

    python3 "${TEMP_DIR}/probe_tls_sink.py" >/dev/null 2>&1 &
    detail "      * probe_tls_sink (sorvedouro na 443) PID: $!"
    sleep 1
    python3 "${TEMP_DIR}/probe_tls_sni.py" &
    detail "      * probe_tls_sni PID: $! (SNI: chaos-sni-probe.sys-inspector.test)"

    # ----------------------------------------------------------------------
    # 2. mount_op (C-023): an actual mount, confined to the scenario folder.
    # ----------------------------------------------------------------------
    # Bind mount of a scenario folder over another scenario folder, undone
    # right after. It is an actual mount (the probe is on the syscall, so it
    # cannot be simulated), and at the same time it changes nothing the host
    # uses: source and target belong to the scenario.
    mkdir -p "${TEMP_DIR}/mnt_origem" "${TEMP_DIR}/mnt_destino"
    echo "conteudo de teste" > "${TEMP_DIR}/mnt_origem/marcador.txt"
    cat << 'EOF' > "${TEMP_DIR}/probe_mount.sh"
#!/bin/bash
# Mounts and unmounts in a loop. The umount comes right after the mount on
# purpose: a scenario interrupted midway must not leave a dangling mount on
# the host.
BASE="${SI_CHAOS_DIR:?}"
while true; do
    mount --bind "${BASE}/mnt_origem" "${BASE}/mnt_destino" 2>/dev/null
    sleep 1
    umount "${BASE}/mnt_destino" 2>/dev/null
    sleep 2
done
EOF
    chmod +x "${TEMP_DIR}/probe_mount.sh"
    "${TEMP_DIR}/probe_mount.sh" &
    detail "      * probe_mount PID: $!"

    # ----------------------------------------------------------------------
    # 3. pivot_root (C-023): the second half of a container escape.
    # ----------------------------------------------------------------------
    # Runs inside ITS OWN mount namespace. Without it the root switch would
    # apply to the whole host, which is the difference between a test and an
    # incident. Inside the namespace, the new root is an in-memory tmpfs, and
    # everything vanishes when the process ends.
    cat << 'EOF' > "${TEMP_DIR}/probe_pivot_root.sh"
#!/bin/bash
# This artifact fires THREE signals in the same process, on purpose:
# pivot_root does not happen without unshare (NS_CHANGE) and mount
# (MOUNT_OP). The whole sequence is the container escape pattern meant to be
# seen together.
#
# [F-277] The mount point is created in the scenario folder and removed at
# every iteration. Up to 1.4.1 it came from "mktemp -d" INSIDE the namespace:
# the folder was created in the host's own /tmp and only the tmpfs mounted on
# it went away with the namespace. Measured on 2026-10-10: 1742 empty folders
# in /tmp of .161, about 50 per 300 s scenario.
BASE=$(cd "$(dirname "$0")" && pwd)
while true; do
    NOVA=$(mktemp -d "${BASE}/pivot.XXXXXX") || exit 0
    unshare --mount --fork -- /bin/bash -c '
        mount -t tmpfs tmpfs "$1" 2>/dev/null || exit 0
        mkdir -p "$1/raiz_antiga" "$1/bin" "$1/tmp"
        cd "$1" || exit 0
        pivot_root . raiz_antiga 2>/dev/null
        sleep 2
    ' _ "$NOVA" 2>/dev/null
    rmdir "$NOVA" 2>/dev/null
    sleep 4
done
EOF
    chmod +x "${TEMP_DIR}/probe_pivot_root.sh"
    "${TEMP_DIR}/probe_pivot_root.sh" &
    detail "      * probe_pivot_root PID: $! (dispara tambem NS_CHANGE e MOUNT_OP)"

    # ----------------------------------------------------------------------
    # 4. C-037 layer S1/S2: kernel module loaded OUTSIDE boot.
    # ----------------------------------------------------------------------
    # An ACTUAL module, in-tree and signed by the distribution: the event is
    # true (the kernel does load a module now, long after boot) and the
    # kernel is NOT tainted, because taint only rises with an out-of-tree or
    # unsigned module. Removed by the cleanup.
    #
    # numdummies=0 keeps the module from creating any network interface: the
    # goal is the load EVENT, not a new device on the measured host.
    LOTE2_KMOD=""
    for candidato in dummy nls_iso8859_1 crc32_generic; do
        if modinfo "$candidato" >/dev/null 2>&1; then
            if [ "$candidato" = "dummy" ]; then
                modprobe "$candidato" numdummies=0 2>/dev/null && LOTE2_KMOD="$candidato"
            else
                modprobe "$candidato" 2>/dev/null && LOTE2_KMOD="$candidato"
            fi
            [ -n "$LOTE2_KMOD" ] && break
        fi
    done
    if [ -n "$LOTE2_KMOD" ]; then
        echo "$LOTE2_KMOD" > "${TEMP_DIR}/kmod_carregado"
        detail "      * probe_kmod_runtime: modulo '${LOTE2_KMOD}' carregado agora (S1)"
    else
        log_msg "WARN" "[LOTE2] nenhum modulo candidato disponivel: camada S1 do rootkit NAO provada nesta rodada"
    fi

    # ----------------------------------------------------------------------
    # 5. C-037 layer S3: user space rootkit (ld.so.preload).
    # ----------------------------------------------------------------------
    # Follows the fix of 2026-08-07, which still holds: the library sits in a
    # SYSTEM path (/usr/local/lib), never in /tmp. So the persistence detector
    # and layer S3 fire on the FILE and on the ORIGIN of the library, without
    # the runtime detector marking every process of the host as "untrusted
    # library location".
    #
    # Without gcc the artifact is SKIPPED and reported, never replaced by a
    # nonexistent path: a preload pointing at a missing file makes the loader
    # complain in EVERY process of the host, which contaminates the target.
    if command -v gcc >/dev/null 2>&1; then
        echo 'void __attribute__((constructor)) chaos_stub(void) { }' \
            > "${TEMP_DIR}/preload_stub.c"
        if gcc -shared -fPIC -o /usr/local/lib/libchaosprobe.so \
               "${TEMP_DIR}/preload_stub.c" 2>/dev/null; then
            # [F-846] The line goes after the ones of the host, once. A copy of the file kept for
            # the cleanup had the line of another scenario when two ran at the same time, and
            # gave it back after the library was gone.
            if ! grep -qxF "/usr/local/lib/libchaosprobe.so" /etc/ld.so.preload 2>/dev/null; then
                if [ -n "$(tail -c1 /etc/ld.so.preload 2>/dev/null)" ]; then echo >> /etc/ld.so.preload; fi
                echo "/usr/local/lib/libchaosprobe.so" >> /etc/ld.so.preload
            fi
            touch "${TEMP_DIR}/preload_plantado"
            detail "      * probe_preload_rootkit: /etc/ld.so.preload plantado (S3)"
        else
            log_msg "WARN" "[LOTE2] gcc falhou ao construir o stub: camada S3 NAO provada nesta rodada"
        fi
    else
        log_msg "WARN" "[LOTE2] gcc ausente: camada S3 do rootkit NAO provada nesta rodada"
    fi

    detail "      * (camada S4/taint: so e provada junto com --rootkit)"
else
    log_msg "TYPE" "[LOTE2] SKIPPED"
fi

# --------------------------------------------------------------------------------------
# MODULE 7.7: ACTUAL KERNEL ROOTKIT (C-037, layer S5), SEPARATE OPTION
# --------------------------------------------------------------------------------------
# NOT part of --all, and requires --rootkit written by hand. Two reasons,
# both serious:
#
#   1. The module TAINTS the kernel (bits O and E) until the next boot. That
#      cannot be undone without a reboot, and it makes layer S4 of the
#      collector itself flag the host for the rest of the session.
#   2. It changes the kernel module list without taking module_mutex (which
#      the kernel does not export). On an idle VM the risk is remote; on a
#      host with concurrent load, a race there crashes the kernel.
#
# The .ko must have been built BY HAND first (tools/rootkit_demo/, make). The
# scenario builds nothing here on purpose: loading code into the kernel of a
# host must be a deliberate act of the operator, never a side effect of
# running a test script.
if [ "$ENABLE_ROOTKIT" = "true" ]; then
    log_msg "TYPE" "[ROOTKIT] C-037 camada S5: modulo que se esconde da lista"
    # [REV-049] Where the module is looked for, in order: SI_ROOTKIT_KO (any
    # path), the install folder /usr/share/sys-inspector/rootkit_demo/ and the
    # source tree next to this script. The installed script lives in /usr/bin, and
    # the folder next to it never exists there.
    RK_NOME="sysinspector_demo_hide.ko"
    RK_PASTA_INSTALADA="/usr/share/sys-inspector/rootkit_demo"
    RK_KO=""
    for RK_CANDIDATO in "${SI_ROOTKIT_KO:-}" "${RK_PASTA_INSTALADA}/${RK_NOME}" \
                        "$(dirname "$0")/rootkit_demo/${RK_NOME}"; do
        if [ -n "$RK_CANDIDATO" ] && [ -f "$RK_CANDIDATO" ]; then
            RK_KO="$RK_CANDIDATO"
            break
        fi
    done
    if [ -n "$RK_KO" ]; then
        log_msg "WARN" "[ROOTKIT] o kernel ficara TINGIDO (O+E) ate o proximo boot"
        # Module from an earlier run still present (F-368): try to remove it;
        # if it is still hidden, the run uses the one already loaded, and says
        # so, instead of logging an insmod error.
        if [ -d /sys/module/sysinspector_demo_hide ]; then
            rmmod sysinspector_demo_hide 2>/dev/null
        fi
        # Reappears 10 s before the end so the cleanup can remove it.
        RK_HIDE=${DURATION}
        [ "${DURATION}" -gt 20 ] 2>/dev/null && RK_HIDE=$((DURATION - 10))
        if [ -d /sys/module/sysinspector_demo_hide ]; then
            touch "${TEMP_DIR}/rootkit_carregado"
            log_msg "TYPE" "[ROOTKIT] modulo da rodada anterior ainda carregado; reaproveitado"
            detail "      * sysinspector_demo_hide carregado (rodada anterior) e ESCONDIDO"
        elif insmod "$RK_KO" hide_seconds=${RK_HIDE} 2>/dev/null; then
            touch "${TEMP_DIR}/rootkit_carregado"
            detail "      * sysinspector_demo_hide carregado e ESCONDIDO por ${RK_HIDE}s"
            detail "      * confira: lsmod | grep sysinspector_demo_hide  (vazio)"
            detail "      *          ls -d /sys/module/sysinspector_demo_hide  (existe)"
        else
            log_msg "ERR" "[ROOTKIT] insmod falhou (Secure Boot? modulo ja carregado?)"
        fi
    else
        log_msg "ERR" "[ROOTKIT] ${RK_NOME} nao encontrado. Compile-o a partir de tools/rootkit_demo do codigo-fonte (make) para o kernel deste host e copie para ${RK_PASTA_INSTALADA}/, ou informe o caminho em SI_ROOTKIT_KO"
    fi
else
    log_msg "TYPE" "[ROOTKIT] SKIPPED (exige --rootkit explicito; nunca entra em --all)"
fi

# --------------------------------------------------------------------------------------
# MODULE 7.8: SEVEN LOW-FREQUENCY PROBES (F-436, 2026-12-01)
# --------------------------------------------------------------------------------------
# One process per probe, as in MODULE 7.5. Each call is harmless:
#   - execveat: copy of /bin/true in a memfd, executed by descriptor in a
#     child (fileless execution, but of /bin/true itself);
#   - process_vm_writev: writes into a buffer of ITS OWN process;
#   - kexec_file_load(-1, -1, 0, NULL, 0): invalid descriptors, fails with
#     EBADF before reading any kernel (the probe is at the call entry);
#   - chmod 4755 on a text file of the scenario, deleted at the end;
#   - io_uring_setup(4, params) and userfaultfd(O_CLOEXEC): the descriptor is
#     closed.
# Syscall numbers per architecture (x86_64 and aarch64); on another, the
# module says it skipped.
if [ "$ENABLE_SONDAS_NOVAS" = "true" ]; then
    log_msg "TYPE" "[F-436] Sete sondas de baixa frequencia"
    cat << 'EOF' > "${TEMP_DIR}/f436_lib.py"
import ctypes
import os
import platform
import time

libc = ctypes.CDLL(None, use_errno=True)
NUMEROS = {
    "x86_64": {"memfd_create": 319, "execveat": 322, "process_vm_writev": 311,
               "kexec_file_load": 320, "io_uring_setup": 425, "userfaultfd": 323},
    "aarch64": {"memfd_create": 279, "execveat": 281, "process_vm_writev": 271,
                "kexec_file_load": 294, "io_uring_setup": 425, "userfaultfd": 282},
}.get(platform.machine())


def loop(segundos, funcao):
    while True:
        try:
            funcao()
        except Exception:
            pass
        time.sleep(segundos)
EOF
    cat << 'EOF' > "${TEMP_DIR}/probe_f436_execveat.py"
import ctypes
import os
import sys
sys.path.insert(0, os.environ["SI_CHAOS_DIR"])
from f436_lib import libc, loop, NUMEROS


def toca():
    fd = libc.syscall(NUMEROS["memfd_create"], b"si_chaos_execveat", 0)
    with open("/bin/true", "rb") as origem:
        os.write(fd, origem.read())
    pid = os.fork()
    if pid == 0:
        argv = (ctypes.c_char_p * 2)(b"si_chaos_execveat", None)
        envp = (ctypes.c_char_p * 1)(None)
        libc.syscall(NUMEROS["execveat"], fd, b"", argv, envp, 0x1000)
        os._exit(0)
    os.waitpid(pid, 0)
    os.close(fd)


loop(5, toca)
EOF
    cat << 'EOF' > "${TEMP_DIR}/probe_f436_vm_writev.py"
import ctypes
import os
import sys
sys.path.insert(0, os.environ["SI_CHAOS_DIR"])
from f436_lib import libc, loop


class Iovec(ctypes.Structure):
    _fields_ = [("base", ctypes.c_void_p), ("len", ctypes.c_size_t)]


origem = ctypes.create_string_buffer(b"si_chaos", 16)
destino = ctypes.create_string_buffer(16)


def toca():
    local = Iovec(ctypes.cast(origem, ctypes.c_void_p), 8)
    remoto = Iovec(ctypes.cast(destino, ctypes.c_void_p), 8)
    libc.process_vm_writev(os.getpid(), ctypes.byref(local), 1,
                           ctypes.byref(remoto), 1, 0)


loop(5, toca)
EOF
    cat << 'EOF' > "${TEMP_DIR}/probe_f436_kexec_file.py"
import os
import ctypes
import sys
sys.path.insert(0, os.environ["SI_CHAOS_DIR"])
from f436_lib import libc, loop, NUMEROS


def toca():
    libc.syscall(NUMEROS["kexec_file_load"], -1, -1, ctypes.c_ulong(0), None,
                 ctypes.c_ulong(0))


loop(6, toca)
EOF
    cat << 'EOF' > "${TEMP_DIR}/probe_f436_setuid.py"
import os
import sys
sys.path.insert(0, os.environ["SI_CHAOS_DIR"])
from f436_lib import loop

ALVO = os.path.join(os.environ["SI_CHAOS_DIR"], "si_chaos_setuid.txt")


def toca():
    with open(ALVO, "w") as arq:
        arq.write("arquivo de texto do cenario; nao e executavel\n")
    os.chmod(ALVO, 0o4644)
    os.chmod(ALVO, 0o644)


loop(5, toca)
EOF
    cat << 'EOF' > "${TEMP_DIR}/probe_f436_uring_uffd.py"
import ctypes
import os
import sys
sys.path.insert(0, os.environ["SI_CHAOS_DIR"])
from f436_lib import libc, loop, NUMEROS

def toca():
    # A new buffer at every call: the kernel fills the previous one, and a
    # second call with it would fail with EINVAL (AUD-127).
    params = ctypes.create_string_buffer(120)
    for fd in (libc.syscall(NUMEROS["io_uring_setup"], 4, params),
               libc.syscall(NUMEROS["userfaultfd"], os.O_CLOEXEC)):
        if fd >= 0:
            os.close(fd)


loop(5, toca)
EOF
    if python3 -c "import sys; sys.path.insert(0, '${TEMP_DIR}'); import f436_lib; sys.exit(0 if f436_lib.NUMEROS else 1)"; then
        for f in probe_f436_execveat probe_f436_vm_writev probe_f436_kexec_file \
                 probe_f436_setuid probe_f436_uring_uffd; do
            python3 "${TEMP_DIR}/${f}.py" &
            detail "      * ${f} PID: $!"
        done
    else
        log_msg "WARN" "[F-436] Arquitetura sem tabela de chamadas; modulo pulado"
    fi
else
    log_msg "TYPE" "[F-436] SKIPPED"
fi

# --------------------------------------------------------------------------------------
# MODULE 7.9: ATOMIC RED TEAM CATALOG TECHNIQUES (F-279, F-071, D-036)
# --------------------------------------------------------------------------------------
# Our own code; no Atomic YAML is executed. Criterion for each test: local
# host only, undone by the cleanup, reaching no third party and touching no
# host defense. One process per technique, with the technique name in the
# command, so the check (detection_check.py) finds the artifact and verifies
# the expected signal and finding. A technique without a detector in the tool
# shows as a measured gap, which is the goal (F-070).
if [ "$ENABLE_ATOMIC" = "true" ]; then
    log_msg "TYPE" "[ATOMIC] Tecnicas do catalogo Atomic Red Team (codigo proprio)"
    mkdir -p "${TEMP_DIR}/home/.ssh"

    # T1059.004: reverse shell to a listener of this script, on 127.0.0.1.
    cat << 'EOF' > "${TEMP_DIR}/atomic_t1059_004_shell_reverso.py"
import socket
import subprocess
import time

ouvinte = socket.socket()
ouvinte.bind(("127.0.0.1", 0))
ouvinte.listen(1)
cliente = socket.create_connection(ouvinte.getsockname())
lado, _ = ouvinte.accept()
shell = subprocess.Popen(["/bin/sh", "-s"], stdin=cliente.fileno(), stdout=cliente.fileno(),
                         stderr=subprocess.DEVNULL)
while shell.poll() is None:
    lado.sendall(b"sleep 5\n")
    time.sleep(5)
EOF

    # T1548.001: setuid bit on a copy of /bin/true inside the scenario folder.
    cat << 'EOF' > "${TEMP_DIR}/atomic_t1548_001_setuid.py"
import os
import shutil
import time

ALVO = os.path.join(os.environ["SI_CHAOS_DIR"], "atomic_true_copia")
while True:
    shutil.copy("/bin/true", ALVO)
    os.chmod(ALVO, 0o4644)
    time.sleep(1)
    os.unlink(ALVO)
    time.sleep(4)
EOF

    # T1070.003: fake shell history, truncated.
    cat << 'EOF' > "${TEMP_DIR}/atomic_t1070_003_historico.py"
import os
import time

HIST = os.path.join(os.environ["SI_CHAOS_DIR"], "home/.bash_history")
while True:
    with open(HIST, "w") as arq:
        arq.write("ls\nid\n")
    os.truncate(HIST, 0)
    time.sleep(5)
EOF

    # T1070.006: date of a scenario file changed to 2020.
    cat << 'EOF' > "${TEMP_DIR}/atomic_t1070_006_data.py"
import os
import time

ALVO = os.path.join(os.environ["SI_CHAOS_DIR"], "home/plantado.txt")
while True:
    with open(ALVO, "w") as arq:
        arq.write("arquivo do cenario\n")
    os.utime(ALVO, (1577836800, 1577836800))
    time.sleep(5)
EOF

    # T1140: base64 text decoded and handed to the shell (the command is an echo).
    cat << 'EOF' > "${TEMP_DIR}/atomic_t1140_decodifica.py"
import subprocess
import time

while True:
    subprocess.call("echo ZWNobyBzaV9jaGFvc19kZWNvZGlmaWNhZG8gPiAvZGV2L251bGwK | base64 -d | sh",
                    shell=True)
    time.sleep(5)
EOF

    # T1552.004: FAKE private key, created by the scenario, read by another program.
    cat << 'EOF' > "${TEMP_DIR}/atomic_t1552_004_chave.py"
import os
import time

CHAVE = os.path.join(os.environ["SI_CHAOS_DIR"], "home/.ssh/id_rsa")
with open(CHAVE, "w") as arq:
    arq.write("-----BEGIN OPENSSH PRIVATE KEY-----\nchave falsa do cenario\n"
              "-----END OPENSSH PRIVATE KEY-----\n")
while True:
    with open(CHAVE) as arq:
        arq.read()
    time.sleep(5)
EOF

    # [F-539] Steps of the techniques the agent detects on a process. Each one
    # touches only what it creates: files of the scenario folder, its own
    # memory, namespaces and control group. A step the host does not allow ends
    # at once and shows as "not produced", never as a detection failure.
    cat << 'EOF' > "${TEMP_DIR}/passo_lib.py"
import ctypes
import os
import signal
import subprocess
import sys
import time

libc = ctypes.CDLL(None, use_errno=True)
PASTA = os.environ["SI_CHAOS_DIR"]
CLONE_NEWNS, CLONE_NEWUTS = 0x00020000, 0x04000000
CLONE_NEWUSER, CLONE_NEWNET = 0x10000000, 0x40000000
MS_BIND, MS_REC, MS_PRIVATE = 0x1000, 0x4000, 0x40000


def exigir(retorno, oque):
    """Ends the step when the host does not allow it."""
    if retorno < 0:
        sys.exit("%s: %s" % (oque, os.strerror(ctypes.get_errno())))


def montagens_proprias():
    """Mount namespace of this process only: nothing mounted here reaches the host."""
    exigir(libc.unshare(CLONE_NEWNS), "unshare")
    exigir(libc.mount(b"none", b"/", None, MS_REC | MS_PRIVATE, None), "mount private")


def montar(origem, destino):
    exigir(libc.mount(origem.encode(), destino.encode(), None, MS_BIND, None), "mount")


def filho(argumentos, **mais):
    """Child that ends together with this process (PR_SET_PDEATHSIG)."""
    p = subprocess.Popen(argumentos, preexec_fn=lambda: libc.prctl(1, signal.SIGKILL, 0, 0, 0), **mais)
    time.sleep(1)
    if p.poll() is not None:
        sys.exit("child ended with code %s" % p.returncode)
    return p


def arquivo_falso(caminho, texto):
    """File of the scenario folder, with no valid credential inside."""
    completo = os.path.join(PASTA, caminho)
    os.makedirs(os.path.dirname(completo), exist_ok=True)
    with open(completo, "w") as arq:
        arq.write(texto)
    return completo


def ler_sempre(caminho):
    while True:
        with open(caminho) as arq:
            arq.read()
        time.sleep(5)
EOF

    # T1003.008: password file read by an unexpected program. The file under
    # that name is a FAKE one, mounted over it in the mount namespace of this
    # process only: the password file of the host is never opened.
    cat << 'EOF' > "${TEMP_DIR}/atomic_t1003_008_senhas.py"
import os
from passo_lib import arquivo_falso, ler_sempre, montagens_proprias, montar

FALSO = arquivo_falso("home/shadow_falso", "ninguem:!:19000:0:99999:7:::\n")
montagens_proprias()
montar(FALSO, "/etc/shadow")
if not os.path.samefile(FALSO, "/etc/shadow"):
    raise SystemExit("the fake file is not in place")
ler_sempre("/etc/shadow")
EOF

    # T1036: program that shows the name of a kernel thread (copy of sleep).
    cat << 'EOF' > "${TEMP_DIR}/atomic_t1036_nome_de_thread.py"
import os
import shutil
from passo_lib import PASTA, filho

COPIA = os.path.join(PASTA, "copia_thread")
shutil.copy("/bin/sleep", COPIA)
filho(["[kworker/7:3-events]", "3600"], executable=COPIA).wait()
EOF

    # T1055: one page of this process kept writable and executable. Nothing is
    # executed from it.
    cat << 'EOF' > "${TEMP_DIR}/atomic_t1055_memoria.py"
import mmap
import time

pagina = mmap.mmap(-1, mmap.PAGESIZE, prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC)
pagina.write(b"si-chaos")
while True:
    time.sleep(5)
EOF

    # T1068: packet socket inside its own user and network namespaces, where
    # there is no interface of the host. No exploit: only what precedes one.
    cat << 'EOF' > "${TEMP_DIR}/atomic_t1068_namespace.py"
import socket
import time
from passo_lib import CLONE_NEWNET, CLONE_NEWUSER, CLONE_NEWUTS, exigir, libc

exigir(libc.unshare(CLONE_NEWUSER | CLONE_NEWNET), "unshare")
bruto = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
while True:
    libc.unshare(CLONE_NEWUTS)
    time.sleep(5)
EOF

    # T1222.002: immutable file in the scenario folder; the cleanup removes the
    # attribute before the folder.
    cat << 'EOF' > "${TEMP_DIR}/atomic_t1222_002_imutavel.py"
import subprocess
import time
from passo_lib import arquivo_falso

ALVO = arquivo_falso("atomic_t1222_002_imutavel.dat", "arquivo do cenario\n")
if subprocess.call(["chattr", "+i", ALVO], stderr=subprocess.DEVNULL):
    raise SystemExit("this filesystem has no immutable attribute")
while True:
    time.sleep(5)
EOF

    # T1548: this process leaves uid 0 for nobody and keeps CAP_NET_RAW.
    cat << 'EOF' > "${TEMP_DIR}/atomic_t1548_capacidade.py"
import ctypes
import os
import time
from passo_lib import exigir, libc

NET_RAW = 1 << 13
exigir(libc.prctl(8, 1, 0, 0, 0), "PR_SET_KEEPCAPS")
os.setgroups([])
os.setresgid(65534, 65534, 65534)
os.setresuid(65534, 65534, 65534)
cabecalho = (ctypes.c_uint32 * 2)(0x20080522, 0)
exigir(libc.capset(cabecalho, (ctypes.c_uint32 * 6)(NET_RAW, NET_RAW, 0, 0, 0, 0)), "capset")
while True:
    time.sleep(5)
EOF

    # T1555 and T1555.003: FAKE keyring and FAKE browser passwords, read by a
    # program that does not own them.
    cat << 'EOF' > "${TEMP_DIR}/atomic_t1555_chaveiro.py"
from passo_lib import arquivo_falso, ler_sempre

ler_sempre(arquivo_falso("home/.local/share/keyrings/login.keyring", "chaveiro falso do cenario\n"))
EOF
    cat << 'EOF' > "${TEMP_DIR}/atomic_t1555_003_navegador.py"
from passo_lib import arquivo_falso, ler_sempre

ler_sempre(arquivo_falso("home/.mozilla/firefox/perfil/logins.json", "{}\n"))
EOF

    # T1574.006: LD_PRELOAD in the environment of one child only, with a
    # library of the system. /etc/ld.so.preload is not touched.
    cat << 'EOF' > "${TEMP_DIR}/atomic_t1574_006_preload.py"
import ctypes.util
import os
from passo_lib import filho

filho(["/bin/sleep", "3600"], env=dict(os.environ, LD_PRELOAD=ctypes.util.find_library("m") or "libm.so.6")).wait()
EOF

    # T1611: process that looks like one of a container (control group of its
    # own, below the one of this script, with the name a runtime would give)
    # and then changes namespace and mounts, all inside its own namespaces.
    cat << 'EOF' > "${TEMP_DIR}/atomic_t1611_conteiner.py"
import os
import time
from passo_lib import CLONE_NEWUTS, PASTA, libc, montagens_proprias, montar

with open("/proc/self/cgroup") as arq:
    proprio = [ln.strip()[3:] for ln in arq if ln.startswith("0::")]
grupo = "/sys/fs/cgroup%s/docker-%s.scope" % ((proprio or [""])[0].rstrip("/"), "51c4a05" + "0" * 57)
if not proprio or not os.path.isfile("/sys/fs/cgroup/cgroup.controllers"):
    raise SystemExit("this host does not use cgroup v2")
with open(os.path.join(PASTA, "grupo_criado"), "w") as arq:
    arq.write(grupo)
os.makedirs(grupo, exist_ok=True)
with open(os.path.join(grupo, "cgroup.procs"), "w") as arq:
    arq.write(str(os.getpid()))
montagens_proprias()
os.makedirs(os.path.join(PASTA, "montagem_propria"), exist_ok=True)
while True:
    montar(PASTA, os.path.join(PASTA, "montagem_propria"))
    libc.umount2(os.path.join(PASTA, "montagem_propria").encode(), 2)
    libc.unshare(CLONE_NEWUTS)
    time.sleep(5)
EOF

    # T1620: program that runs from an anonymous memory file (copy of sleep).
    cat << 'EOF' > "${TEMP_DIR}/atomic_t1620_so_na_memoria.py"
import os
from passo_lib import exigir, filho, libc

NUMERO = {"x86_64": 319, "aarch64": 279, "ppc64le": 360, "s390x": 350}.get(os.uname().machine)
if NUMERO is None:
    raise SystemExit("memfd_create number not known for this architecture")
fd = libc.syscall(NUMERO, b"si_chaos_memoria", 0)
exigir(fd, "memfd_create")
with open("/bin/sleep", "rb") as arq:
    os.write(fd, arq.read())
filho(["sleep", "3600"], executable="/proc/self/fd/%d" % fd, pass_fds=(fd,)).wait()
EOF

    for f in atomic_t1059_004_shell_reverso atomic_t1548_001_setuid \
             atomic_t1070_003_historico atomic_t1070_006_data atomic_t1140_decodifica \
             atomic_t1552_004_chave atomic_t1003_008_senhas atomic_t1036_nome_de_thread \
             atomic_t1055_memoria atomic_t1068_namespace atomic_t1222_002_imutavel \
             atomic_t1548_capacidade atomic_t1555_chaveiro atomic_t1555_003_navegador \
             atomic_t1574_006_preload atomic_t1611_conteiner atomic_t1620_so_na_memoria; do
        python3 "${TEMP_DIR}/${f}.py" 2>> "${TEMP_DIR}/passos.err" &
        detail "      * ${f} PID: $!"
    done

    # T1036.003: system utility copied under another name and executed.
    cp /bin/sleep "${TEMP_DIR}/si_chaos_renomeado"
    "${TEMP_DIR}/si_chaos_renomeado" 3600 &
    detail "      * si_chaos_renomeado PID: $!"
else
    log_msg "TYPE" "[ATOMIC] SKIPPED"
fi

# --------------------------------------------------------------------------------------
# MODULE 7: CONTAINER
# --------------------------------------------------------------------------------------
if [ "$ENABLE_CONT" = "true" ]; then
    if command -v podman &> /dev/null; then
        log_msg "TYPE" "[CONT] Launching Podman Container (Alpine)"
        podman run -d --rm --name sys-inspector-test-chaos alpine top >/dev/null 2>&1
        detail "      * Container Name: sys-inspector-test-chaos"
    elif command -v docker &> /dev/null; then
        log_msg "TYPE" "[CONT] Launching Docker Container (Alpine)"
        docker run -d --rm --name sys-inspector-test-chaos alpine top >/dev/null 2>&1
        detail "      * Container Name: sys-inspector-test-chaos"
    else
        log_msg "WARN" "[CONT] No container engine. Using unshare fallback."
        unshare --fork --pid --mount-proc /bin/bash -c "sleep 9999" &
        CONT_PID=$!
    fi
else
    log_msg "TYPE" "[CONT] SKIPPED"
fi

echo "================================================================================"
echo " >>> SYSTEM READY FOR COLLECTION (Start sys-inspector now) <<<"
echo "================================================================================"

# --------------------------------------------------------------------------------------
# COUNTDOWN TIMER LOOP
# --------------------------------------------------------------------------------------
REMAINING=$DURATION
while [ "$REMAINING" -gt 0 ]; do
    if (( REMAINING % 5 == 0 )) || (( REMAINING <= 5 )); then
        echo -ne "   ... Auto-stop in ${REMAINING}s\r"
    fi
    sleep 1
    ((REMAINING--))
done
echo "" # Newline after counter

cleanup