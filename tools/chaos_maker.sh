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
#   --duration   Duration in seconds before auto-stop (Default: 40)
#   --help       Show this message
#
# PARAMETERS: None
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# VERSION: 2.0.0
# ======================================================================================

# --------------------------------------------------------------------------------------
# CONFIGURATION & CONSTANTS
# --------------------------------------------------------------------------------------
TEMP_DIR="/tmp/chaos_artifacts"
FAKE_LIB="${TEMP_DIR}/libnvidia-ml.so"
FAKE_DEV="${TEMP_DIR}/fake_dev_nvidia0"
# [FIXED] Use /dev/shm for realistic shared memory/driver simulation
FAKE_GPU_HANDLE="/dev/shm/fake_dev_nvidia" 
LOG_FILE="${TEMP_DIR}/chaos.log"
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
    
    case "$level" in
        INFO) color="$GREEN" ;;
        WARN) color="$YELLOW" ;;
        ERR)  color="$RED" ;;
        TYPE) color="$CYAN" ;;
    esac

    echo -e "${GREY}[$timestamp]${NC} ${color}[$level]${NC} $msg"
}

# NAME: usage
# DESCRIPTION: Prints the help message extracted from the file header.
# PARAMETER: None
usage() {
    grep "^# OPTIONS:" "$0" -A 19 | sed 's/^#//'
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
# DESCRIPTION:  Cria a biblioteca compartilhada dos artefatos de sonda.
#               Vive numa funcao, e nao dentro do bloco --probes, porque o
#               MODULE 7.6 (--lote2) tambem a importa: presa ao outro bloco,
#               rodar --lote2 sozinho quebrava com ImportError.
escreve_probe_lib() {
    [ -f "${TEMP_DIR}/probe_lib.py" ] && return 0
    cat << 'EOF' > "${TEMP_DIR}/probe_lib.py"
import ctypes
import time

libc = ctypes.CDLL(None, use_errno=True)

# Numeros de syscall x86_64. Sem dependencia de versao de libc porque nem
# toda glibc antiga expoe wrapper para as mais novas (memfd_create, bpf).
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
    log_msg "WARN" "Stopping Chaos & Cleaning up artifacts..."

    # 1. Kill direct child processes first
    pkill -P $$ 2>/dev/null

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
    # probe_ns_change nao e python: e o "unshare --fork --pid -- sleep 2"
    # em loop; pkill -P $$ (item 1) ja mata o subshell que o gera, e cada
    # "sleep 2" some sozinho pelo --fork --pid ao perder o pai unshare.
    # [2026-12-09] Fallback de conteiner (modulo 7, host sem podman/docker):
    # o bash de dentro e o PID 1 do namespace e nao morria com o pkill -P $$;
    # ficava 2h45 no cgroup do agente e atrasava em 90 s a parada do servico.
    # Matar o bash encerra o namespace (e o sleep junto).
    pkill -f "^/bin/bash -c sleep 9999$"
    pkill -f "^unshare --fork --pid --mount-proc /bin/bash -c sleep 9999$"

    # [Lote 2] Artefatos de 2026-08-19.
    pkill -f "probe_tls_sni.py"
    pkill -f "probe_tls_sink.py"
    pkill -f "probe_mount.sh"
    pkill -f "probe_pivot_root.sh"

    # 2.3 [Lote 2] Desfazer o que MODIFICA o host, e nao apenas matar processo.
    #
    # Esta e a diferenca entre os artefatos do Lote 2 e os anteriores: montagem,
    # modulo de kernel e ld.so.preload sobrevivem a morte do processo que os
    # criou. Deixar qualquer um dos tres para tras contamina a proxima rodada e,
    # no caso do preload, o host inteiro.

    # Montagem: o laco desmonta sozinho, mas se o script morreu entre o mount e
    # o umount sobra uma montagem pendurada. Repetido porque pode haver mais de
    # uma empilhada no mesmo ponto.
    for _tentativa in 1 2 3; do
        mountpoint -q "${TEMP_DIR}/mnt_destino" 2>/dev/null || break
        umount "${TEMP_DIR}/mnt_destino" 2>/dev/null || break
    done

    # ld.so.preload: restaura o arquivo anterior, ou remove o que plantamos.
    # ARMADILHA ja documentada (2026-08-07): remover o arquivo NAO desmapeia a
    # biblioteca dos processos que ja estao rodando. Ao validar uma rodada
    # seguinte, reiniciar os servicos (ou o host) antes de concluir que a
    # limpeza falhou.
    if [ -f "${TEMP_DIR}/preload_plantado" ]; then
        if [ -f "${TEMP_DIR}/ld.so.preload.bak" ]; then
            cp -f "${TEMP_DIR}/ld.so.preload.bak" /etc/ld.so.preload
        else
            rm -f /etc/ld.so.preload
        fi
        rm -f /usr/local/lib/libchaosprobe.so
    fi

    # Modulo in-tree carregado para provar a camada S1.
    if [ -f "${TEMP_DIR}/kmod_carregado" ]; then
        rmmod "$(cat "${TEMP_DIR}/kmod_carregado")" 2>/dev/null
    fi

    # Rootkit didatico: so pode sair DEPOIS de reaparecer sozinho na lista,
    # porque rmmod o procura justamente na lista da qual ele saiu. O aviso
    # importa: se a limpeza rodar antes de hide_seconds expirar, o modulo fica
    # carregado ate o operador remove-lo a mao (ou ate o reboot).
    if [ -f "${TEMP_DIR}/rootkit_carregado" ]; then
        # Algumas tentativas: o temporizador de hide_seconds e a limpeza podem
        # cair no mesmo segundo, e um rmmod antes do modulo reaparecer deixava
        # ele carregado para a rodada seguinte (F-368).
        RK_REMOVIDO=false
        for _ in 1 2 3 4 5 6 7 8 9 10; do
            if rmmod sysinspector_demo_hide 2>/dev/null; then
                RK_REMOVIDO=true; break
            fi
            sleep 2
        done
        if [ "$RK_REMOVIDO" = "true" ]; then
            log_msg "INFO" "[ROOTKIT] modulo didatico removido."
        else
            log_msg "WARN" "[ROOTKIT] sysinspector_demo_hide ainda escondido: aguarde o fim de hide_seconds e rode 'rmmod sysinspector_demo_hide'. O kernel segue tingido ate o reboot."
        fi
    fi

    # 3. Restore Network Rules
    if [ "$ENABLE_NET" = "true" ]; then
        IFACE=$(ip route | grep default | awk '{print $5}' | head -n1)
        [ -z "$IFACE" ] && IFACE="lo"
        # Mesma interface em que o modulo aplicou o netem: no gateway e a lo.
        # Sem isto o atraso e a perda ficavam na lo ate o reboot (AUD-051).
        [ -n "${NETEM_IFACE:-}" ] && IFACE="${NETEM_IFACE}"
        if command -v tc >/dev/null 2>&1; then
            tc qdisc del dev "$IFACE" root 2>/dev/null
        fi
    fi
    
    # 4. Remove Firewall Rules
    if command -v iptables >/dev/null 2>&1; then
        iptables -D OUTPUT -p tcp --dport 8888 -j DROP 2>/dev/null
    fi
    
    # 5. Stop Containers
    if command -v podman &> /dev/null; then
        podman rm -f sys-inspector-test-chaos 2>/dev/null
    elif command -v docker &> /dev/null; then
        docker rm -f sys-inspector-test-chaos 2>/dev/null
    fi
    
    # 6. Remove Artifacts (Handle chattr removal if exists)
    if [ -f "${TEMP_DIR}/immutable.dat" ]; then
        # Check if chattr exists before running
        if command -v chattr >/dev/null 2>&1; then
            chattr -i "${TEMP_DIR}/immutable.dat" 2>/dev/null
        fi
    fi
    
    # Clean fake handles
    if [ -f "$FAKE_GPU_HANDLE" ]; then
        rm -f "$FAKE_GPU_HANDLE"
    fi

    if [ -d "$TEMP_DIR" ]; then
        rm -rf "$TEMP_DIR"
    fi

    log_msg "INFO" "System Restored. Exiting."
    exit 0
}

# --------------------------------------------------------------------------------------
# MAIN EXECUTION & ARGUMENT PARSING
# --------------------------------------------------------------------------------------

trap cleanup SIGINT SIGTERM

# Argument Parsing
#
# check_root vem DEPOIS deste laco, e nao antes. Estando antes, --help e
# --version exigiam sudo e saiam com codigo 1, o que quebra a regra de que todo
# script responde a essas duas sem privilegio, e impedia a verificacao mais
# barata de que a regua roda: chamar --help num host qualquer.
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
        --help) usage ;;
        --version) version ;;
        *) log_msg "ERR" "Unknown parameter passed: $1"; exit 1 ;;
    esac
    shift
done

# So aqui: as opcoes informativas acima ja sairam, e o que resta plantar
# artefato no host, o que de fato exige privilegio.
check_root

if [ "$ALL_MODE" = "true" ]; then
    ENABLE_NET=true; ENABLE_FW=true; ENABLE_DISK=true; ENABLE_PROC=true
    ENABLE_FANO=true; ENABLE_CONT=true; ENABLE_GPU=true; ENABLE_PROBES=true
    ENABLE_LOTE2=true; ENABLE_SONDAS_NOVAS=true; ENABLE_ATOMIC=true
    # ENABLE_ROOTKIT fica DE FORA de --all deliberadamente: ele carrega codigo
    # no kernel, tinge o host ate o proximo boot e tem risco de corrida na
    # lista de modulos. Quem quiser tem que escrever --rootkit.
fi

#--- Modulos desta rodada ----------------------------------------------
# Lista os modulos que este script tem e que esta rodada liga, nos codigos
# que o servidor usa para ligar cada artefato ao modulo (src/core/cenario.py).
# Sem esta linha, o servidor nao separa "modulo ausente nesta versao do
# script" de "artefato fora da janela da captura".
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

#--- Trava de gateway --------------------------------------------------
# O caos de rede e de firewall e transitorio, mas no host que roteia o lab
# ele derruba TODOS os outros agentes ao mesmo tempo, e o operador perde
# justamente os hosts que iria observar. Quem dispara pelo botao da tela nao
# tem como saber em qual host esta clicando.
#
# A trava vive AQUI, no script canonico, e nao apenas no wrapper: os dois
# chamadores (wrapper e daemon) herdam a mesma regra, em vez de cada um
# reimplementar a sua e divergirem em silencio.
#
# Ela so age quando o host de fato POSSUI o IP de gateway do lab; nos demais
# hosts a chamada segue igual.
LAB_GATEWAY_IP="${LAB_GATEWAY_IP:-192.168.56.200}"
if [ "${SAFE_ON_GATEWAY:-0}" = "1" ] \
   && ip -o addr 2>/dev/null | grep -q "${LAB_GATEWAY_IP}"; then
    # Revisto em 2026-11-23 (decisao: o cenario roda tudo). O unico
    # passo que afeta os outros hosts e o atraso e a perda de pacotes (tc
    # netem) na interface de saida; no gateway ele vai para a interface local.
    # Os geradores de trafego miram 127.0.0.1 e a regra de firewall so derruba
    # a porta 8888 de saida, entao rede e firewall continuam rodando.
    NETEM_IFACE="lo"
    echo "--- SAFE_ON_GATEWAY: este host possui ${LAB_GATEWAY_IP}; degradacao de rede so na interface local ---"
fi

# Visual Header
echo -e "${CYAN}
   _____ _    _  ___   ____  _____ 
  / ____| |  | |/ _ \ / __ \| ____|
 | |    | |__| | |_| | |  | | |__  
 | |    |  __  |  _  | |  | |___ \ 
 | |____| |  | | | | | |__| |___) |
  \_____|_|  |_|_| |_|\____/|____/ 
   Sys-Inspector Chaos Generator
              v1.0.1
${NC}"

log_msg "INFO" "Preparing Environment in ${TEMP_DIR}..."
log_msg "INFO" "Test Duration: ${DURATION}s"
mkdir -p "$TEMP_DIR"
chmod 777 "$TEMP_DIR"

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
    echo "      * TCP Gen PID: $PID_TCP (Target: $TARGET_URL)"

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
    echo "      * UDP/DNS Gen PID: $PID_NET"
else
    log_msg "TYPE" "[NET] SKIPPED"
fi

# --------------------------------------------------------------------------------------
# MODULE 2: FIREWALL DROPS
# --------------------------------------------------------------------------------------
if [ "$ENABLE_FW" = "true" ]; then
    log_msg "TYPE" "[FW] Firewall Drop Simulation"
    if command -v iptables >/dev/null 2>&1; then
        log_msg "INFO" "   -> Adding IPTables DROP rule for port 8888..."
        iptables -A OUTPUT -p tcp --dport 8888 -j DROP
        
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
        echo "      * Connector PID: $PID_FW (Tries 8.8.8.8:8888)"
    else
        log_msg "WARN" "   -> 'iptables' not found. Drop simulation skipped."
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
        echo "      * Created Immutable File: ${TEMP_DIR}/immutable.dat"
    fi

    # 2. IO Writer
    cat << 'EOF' > "${TEMP_DIR}/artifact_io.py"
import time, os
while True:
    try:
        with open("/tmp/chaos_artifacts/io_test.dat", "wb") as f:
            f.write(os.urandom(1024*1024*5)) # 5MB
            f.flush()
            os.fsync(f.fileno())
    except: pass
    time.sleep(0.5)
EOF
    python3 "${TEMP_DIR}/artifact_io.py" &
    PID_IO=$!
    echo "      * I/O Stress PID: $PID_IO"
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
        echo "      * Unsafe Lib Loader PID: $!"
    else
        log_msg "WARN" "   -> GCC not found. Skipping Unsafe Lib compilation."
    fi

    # 2. Nice Priority
    cp "$(which python3)" "${TEMP_DIR}/nice_test_low"
    nice -n -5 "${TEMP_DIR}/nice_test_low" -c "import time; time.sleep(100)" &
    echo "      * Nice (-5) PID: $! (Exec: nice_test_low)"
    
    # 3. Deleted Binary
    cp "$(which sleep)" "${TEMP_DIR}/deleted_sleep"
    "${TEMP_DIR}/deleted_sleep" 100 &
    PID_DEL=$!
    sleep 0.2
    rm -f "${TEMP_DIR}/deleted_sleep"
    echo "      * Deleted Binary PID: $PID_DEL (deleted_sleep)"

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
    echo "      * Zombie Maker PID: $!"

    # 5. SUDO Simulator
    # Runs a dummy process to test SUDO badge detection
    if command -v sudo >/dev/null 2>&1; then
        sudo -n sleep 1000 2>/dev/null &
        echo "      * SUDO Simulator spawned (if allowed)"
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
    # [NEW] Use ctypes to call libc.fanotify_init to create a REAL handle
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
    echo "      * Mock Inspector PID: $! (Holds REAL fanotify handle)"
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

        echo "      * Fake EDR Agent PID: $EDR_PID (Status: Blocking ${TEMP_DIR}/malware.sample)"
        echo "      * Victim PID: $VICTIM_PID (Status: Frozen by Fanotify)"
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
    echo "      * Miner PID: $! (Name: kryptominer)"
else
    log_msg "TYPE" "[GPU] SKIPPED"
fi

# --------------------------------------------------------------------------------------
# MODULE 7.5: PROBE SIGNALS (F-201, 2026-08-17/18)
# --------------------------------------------------------------------------------------
# Aciona os 13 sinais novos de risk.py que ainda nao tinham artefato dedicado
# (F-201, Lote 1). dns_query ja e exercitado pelo MODULE 1 (dns_noise dentro
# de artifact_net.py); nao repetido aqui.
#
# SEGURANCA: init_module, kexec_load e bpf() usam kprobe na ENTRADA da
# funcao do kernel -- disparam ANTES de qualquer validacao/efeito. Chamar a
# syscall com argumentos deliberadamente vazios/invalidos aciona a sonda e
# falha de forma inofensiva antes de fazer qualquer coisa real:
#   - init_module(NULL, 0, "")  -> EFAULT imediato, nenhum modulo carrega.
#   - kexec_load(0, 0, NULL, 0) -> nr_segments=0 e o proprio teste de
#     capacidade que kexec-tools usa para saber se a syscall existe; sem
#     segmento nenhum, nao ha kernel novo para trocar.
#   - bpf(9999, NULL, 0)        -> cmd invalido, -EINVAL imediato.
# As demais (memfd_create, mprotect+EXEC, ptrace attach/detach, bind/accept,
# setns/unshare, unlink/rename, sudo -u) sao operacoes REAIS e seguras: so
# nao tem efeito nocivo porque nao fazem nada alem de exercitar a sonda
# (memoria alocada e liberada, arquivo de teste, socket local, etc.).
if [ "$ENABLE_PROBES" = "true" ]; then
    log_msg "TYPE" "[PROBES] F-201: 13 sinais novos do anomaly score"

    escreve_probe_lib

    # [2026-08-18] Ate aqui os 12 sinais rodavam em UM
    # processo so (threads dentro do mesmo artifact_probes.py). Funciona,
    # mas concentra tudo numa unica linha da arvore: um bug de atribuicao
    # por processo (ex.: tag vazando para o PID errado) fica mascarado,
    # porque o mesmo PID "deveria mesmo" ter todos os badges. Cada sonda
    # agora e um SCRIPT E UM PROCESSO proprios, para cada sinal aparecer
    # isolado na arvore -- do jeito que um analista precisa ver para
    # confiar que o badge esta preso ao processo certo.
    #
    # probe_lib.py e importado por cada um (evita repetir 8x o mesmo
    # boilerplate de ctypes/numeros de syscall); ainda assim cada
    # probe_*.py roda como PROCESSO TOP-LEVEL proprio (python3 "$f" &), nao
    # como thread dentro de um processo maior.

    # 1. cred_change: commit_creds, root trocando de uid via sudo.
    cat << 'EOF' > "${TEMP_DIR}/probe_cred_change.py"
import subprocess
import sys
sys.path.insert(0, "/tmp/chaos_artifacts")
from probe_lib import loop


def toca():
    subprocess.Popen(["sudo", "-n", "-u", "nobody", "sleep", "2"],
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


loop(3, toca)
EOF

    # 2. kmod_load: init_module(NULL, 0, "") -> EFAULT imediato, nenhum
    #    modulo real carrega (kprobe na entrada da funcao ja disparou).
    cat << 'EOF' > "${TEMP_DIR}/probe_kmod_load.py"
import ctypes
import sys
sys.path.insert(0, "/tmp/chaos_artifacts")
from probe_lib import libc, loop, SYS_INIT_MODULE


def toca():
    libc.syscall(SYS_INIT_MODULE, None, ctypes.c_ulong(0), b"")


loop(4, toca)
EOF

    # 3. new_listener + accepted_conn: bind/listen e um cliente LOCAL se
    #    conectando (mesmo fluxo, faz sentido no mesmo processo -- e uma
    #    coisa so: "este host abriu e aceitou uma conexao").
    cat << 'EOF' > "${TEMP_DIR}/probe_listener.py"
import socket
import sys
import threading
sys.path.insert(0, "/tmp/chaos_artifacts")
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

    # 4. mem_access: ptrace attach/detach num filho PROPRIO deste script
    #    (nunca em outro processo do host).
    cat << 'EOF' > "${TEMP_DIR}/probe_mem_access.py"
import subprocess
import sys
import time
sys.path.insert(0, "/tmp/chaos_artifacts")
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

    # 5. memfd_create: aloca e libera, sem execucao a partir dai.
    cat << 'EOF' > "${TEMP_DIR}/probe_memfd_create.py"
import os
import sys
sys.path.insert(0, "/tmp/chaos_artifacts")
from probe_lib import libc, loop, SYS_MEMFD_CREATE


def toca():
    fd = libc.syscall(SYS_MEMFD_CREATE, b"chaos_probe_memfd", 0)
    if fd >= 0:
        os.close(fd)


loop(2, toca)
EOF

    # 6. exec_mem_grant: mprotect concedendo PROT_EXEC a uma pagina anonima
    #    recem-alocada. So a PERMISSAO muda; nada e escrito nem executado.
    cat << 'EOF' > "${TEMP_DIR}/probe_exec_mem_grant.py"
import ctypes
import sys
sys.path.insert(0, "/tmp/chaos_artifacts")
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

    # 7. bpf_use: bpf() com comando invalido -> -EINVAL imediato, nenhum
    #    programa eBPF de fato carrega.
    cat << 'EOF' > "${TEMP_DIR}/probe_bpf_use.py"
import ctypes
import sys
sys.path.insert(0, "/tmp/chaos_artifacts")
from probe_lib import libc, loop, SYS_BPF


def toca():
    libc.syscall(SYS_BPF, ctypes.c_int(9999), None, ctypes.c_ulong(0))


loop(3, toca)
EOF

    # 8. file_deleted + file_renamed: mesmo arquivo, os dois lados de UMA
    #    operacao de anti-forense tipica (renomeia, depois apaga).
    cat << 'EOF' > "${TEMP_DIR}/probe_file_ops.py"
import os
import sys
sys.path.insert(0, "/tmp/chaos_artifacts")
from probe_lib import loop


def toca():
    base = "/tmp/chaos_artifacts/probe_file_%d" % os.getpid()
    with open(base, "w") as f:
        f.write("chaos")
    os.rename(base, base + "_renamed")   # vfs_rename
    os.unlink(base + "_renamed")         # vfs_unlink


loop(2, toca)
EOF

    # 9. kexec_load: kexec_load(0, 0, NULL, 0), o proprio teste de
    #    capacidade que kexec-tools usa. Sem segmento nenhum, nao ha
    #    kernel novo para trocar.
    cat << 'EOF' > "${TEMP_DIR}/probe_kexec_load.py"
import ctypes
import sys
sys.path.insert(0, "/tmp/chaos_artifacts")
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
        echo "      * ${f} PID: $!"
    done

    # 10. ns_change: setns/unshare. Comando de linha proprio (nao precisa
    #     de python), mesma tecnica do fallback de container (MODULE 7),
    #     aqui como PROCESSO PROPRIO para nao depender de podman/docker
    #     ausentes nem se misturar com o cenario de container.
    (while true; do
        unshare --fork --pid -- sleep 2 2>/dev/null
        sleep 3
    done) &
    echo "      * probe_ns_change PID: $!"

    echo "      * (dns_query ja coberto pelo MODULE 1 / dns_noise)"
else
    log_msg "TYPE" "[PROBES] SKIPPED"
fi

# --------------------------------------------------------------------------------------
# MODULE 7.6: SINAIS DO LOTE 2 (C-022 SNI, C-023 mount/pivot_root, C-037 rootkit)
# --------------------------------------------------------------------------------------
# Mesma regra do MODULE 7.5, pelo mesmo motivo (achado em 2026-08-18):
# cada sinal roda em PROCESSO PROPRIO, com nome autoexplicativo. Sinal
# concentrado num processo so mascara erro de atribuicao, porque aquele PID
# "deveria mesmo" ter todos os badges.
#
# Uma excecao inevitavel, e declarada: pivot_root NAO existe sozinho. Ele exige
# um namespace de montagem proprio (senao trocaria a raiz do host inteiro) e uma
# montagem para virar raiz. Entao o processo daquele artefato carrega tres
# badges de proposito: NS_CHANGE, MOUNT_OP e PIVOT_ROOT. Isso nao e concentracao
# preguicosa, e a forma real do evento: uma fuga de conteiner e exatamente essa
# sequencia, e ve-la junta e o que se quer provar.
if [ "$ENABLE_LOTE2" = "true" ]; then
    log_msg "TYPE" "[LOTE2] C-022 SNI, C-023 mount/pivot_root, C-037 rootkit"

    escreve_probe_lib

    # ----------------------------------------------------------------------
    # 1. tls_sni (C-022): ClientHello com SNI numa conexao para a porta 443.
    # ----------------------------------------------------------------------
    # O destino e um sorvedouro LOCAL, e nao um site na internet, por tres
    # razoes: a prova nao pode depender de o lab ter saida para a internet, o
    # nome consultado precisa ser previsivel para a conferencia, e nenhum
    # trafego de teste deve sair do lab.
    #
    # O sorvedouro roda em processo SEPARADO de proposito. Se ele fosse uma
    # thread do mesmo processo, o bind e o accept dele colariam os badges
    # NEW_LISTENER e ACCEPTED_CONN no processo que deveria exibir apenas
    # TLS_SNI, e a atribuicao do sinal ficaria impossivel de conferir.
    #
    # O handshake FALHA de proposito (o sorvedouro nao responde TLS). Nao
    # importa: a sonda captura o ClientHello no tcp_sendmsg, que ja saiu.
    cat << 'EOF' > "${TEMP_DIR}/probe_tls_sink.py"
import socket
import sys

# Sorvedouro TLS: aceita a conexao na 443 e fecha. Existe so para o
# ClientHello ter para onde ir. Nao fala TLS, e nao precisa.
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
        conn.recv(4096)      # consome o ClientHello e descarta
        conn.close()
    except Exception:
        pass
EOF

    cat << 'EOF' > "${TEMP_DIR}/probe_tls_sni.py"
import socket
import ssl
import sys
sys.path.insert(0, "/tmp/chaos_artifacts")
from probe_lib import loop

# Nome ARBITRARIO e reconhecivel: e por ele que se confere, no laudo, que o
# SNI capturado veio deste artefato e nao de trafego real do host.
NOME = "chaos-sni-probe.sys-inspector.test"


def toca():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    bruto = socket.create_connection(("127.0.0.1", 443), timeout=2)
    try:
        # O ClientHello (com o SNI) sai AQUI. O handshake nao completa,
        # porque o sorvedouro nao responde TLS, e isso e irrelevante para a
        # sonda: ela le o que foi enviado, nao o que foi respondido.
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
    echo "      * probe_tls_sink (sorvedouro na 443) PID: $!"
    sleep 1
    python3 "${TEMP_DIR}/probe_tls_sni.py" &
    echo "      * probe_tls_sni PID: $! (SNI: chaos-sni-probe.sys-inspector.test)"

    # ----------------------------------------------------------------------
    # 2. mount_op (C-023): montagem real, confinada ao diretorio do cenario.
    # ----------------------------------------------------------------------
    # Bind mount de um diretorio do proprio cenario sobre outro diretorio do
    # proprio cenario, desfeito logo em seguida. E uma montagem de verdade (a
    # sonda esta na syscall, entao nao ha como simular), e ao mesmo tempo nao
    # altera nada que o host use: origem e destino pertencem ao cenario.
    mkdir -p "${TEMP_DIR}/mnt_origem" "${TEMP_DIR}/mnt_destino"
    echo "conteudo de teste" > "${TEMP_DIR}/mnt_origem/marcador.txt"
    cat << 'EOF' > "${TEMP_DIR}/probe_mount.sh"
#!/bin/bash
# Monta e desmonta em laco. O umount vem logo apos o mount de proposito: um
# cenario interrompido no meio nao pode deixar montagem pendurada no host.
BASE="/tmp/chaos_artifacts"
while true; do
    mount --bind "${BASE}/mnt_origem" "${BASE}/mnt_destino" 2>/dev/null
    sleep 1
    umount "${BASE}/mnt_destino" 2>/dev/null
    sleep 2
done
EOF
    chmod +x "${TEMP_DIR}/probe_mount.sh"
    "${TEMP_DIR}/probe_mount.sh" &
    echo "      * probe_mount PID: $!"

    # ----------------------------------------------------------------------
    # 3. pivot_root (C-023): a segunda metade da fuga de conteiner.
    # ----------------------------------------------------------------------
    # Roda dentro de um namespace de montagem PROPRIO. Sem isso a troca de raiz
    # valeria para o host inteiro, que e a diferenca entre um teste e um
    # incidente. Dentro do namespace, a nova raiz e um tmpfs em memoria, e tudo
    # desaparece quando o processo termina.
    cat << 'EOF' > "${TEMP_DIR}/probe_pivot_root.sh"
#!/bin/bash
# Este artefato dispara TRES sinais no mesmo processo, e isso e proposital:
# pivot_root nao acontece sem unshare (NS_CHANGE) e sem mount (MOUNT_OP). A
# sequencia inteira e o padrao de fuga de conteiner que se quer ver junto.
#
# [F-277] O ponto de montagem nasce na pasta do proprio cenario e e removido a
# cada volta. Ate a 1.4.1 ele vinha de "mktemp -d" DENTRO do namespace: o
# diretorio era criado no /tmp real do host e so o tmpfs montado sobre ele
# sumia com o namespace. Medido em 2026-10-10: 1742 diretorios vazios no /tmp
# da .161, uns 50 por cenario de 300 s.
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
    echo "      * probe_pivot_root PID: $! (dispara tambem NS_CHANGE e MOUNT_OP)"

    # ----------------------------------------------------------------------
    # 4. C-037 camada S1/S2: modulo de kernel carregado FORA do boot.
    # ----------------------------------------------------------------------
    # Modulo REAL, in-tree e assinado pela distribuicao: o evento e verdadeiro
    # (o kernel de fato carrega um modulo agora, muito depois do boot) e o
    # kernel NAO fica tingido, porque taint so sobe com modulo fora da arvore
    # ou sem assinatura. Removido na limpeza.
    #
    # numdummies=0 evita que o modulo crie interface de rede nenhuma: o
    # objetivo e o EVENTO da carga, nao um dispositivo novo no host medido.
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
        echo "      * probe_kmod_runtime: modulo '${LOTE2_KMOD}' carregado agora (S1)"
    else
        log_msg "WARN" "[LOTE2] nenhum modulo candidato disponivel: camada S1 do rootkit NAO provada nesta rodada"
    fi

    # ----------------------------------------------------------------------
    # 5. C-037 camada S3: rootkit de espaco de usuario (ld.so.preload).
    # ----------------------------------------------------------------------
    # Segue a correcao de 2026-08-07, que continua valendo: a biblioteca fica
    # num caminho de SISTEMA (/usr/local/lib), nunca em /tmp. Assim o detector
    # de persistencia e a camada S3 disparam sobre o ARQUIVO e sobre a
    # PROCEDENCIA da biblioteca, sem que o detector de runtime passe a marcar
    # todo processo do host como "biblioteca de local nao confiavel".
    #
    # Sem gcc o artefato e PULADO e reportado, jamais substituido por um
    # caminho inexistente: preload apontando para arquivo que nao existe faz o
    # carregador reclamar em TODO processo do host, que e contaminar o alvo.
    if command -v gcc >/dev/null 2>&1; then
        echo 'void __attribute__((constructor)) chaos_stub(void) { }' \
            > "${TEMP_DIR}/preload_stub.c"
        if gcc -shared -fPIC -o /usr/local/lib/libchaosprobe.so \
               "${TEMP_DIR}/preload_stub.c" 2>/dev/null; then
            cp -f /etc/ld.so.preload "${TEMP_DIR}/ld.so.preload.bak" 2>/dev/null
            echo "/usr/local/lib/libchaosprobe.so" > /etc/ld.so.preload
            touch "${TEMP_DIR}/preload_plantado"
            echo "      * probe_preload_rootkit: /etc/ld.so.preload plantado (S3)"
        else
            log_msg "WARN" "[LOTE2] gcc falhou ao construir o stub: camada S3 NAO provada nesta rodada"
        fi
    else
        log_msg "WARN" "[LOTE2] gcc ausente: camada S3 do rootkit NAO provada nesta rodada"
    fi

    echo "      * (camada S4/taint: so e provada junto com --rootkit)"
else
    log_msg "TYPE" "[LOTE2] SKIPPED"
fi

# --------------------------------------------------------------------------------------
# MODULE 7.7: ROOTKIT DE KERNEL DE VERDADE (C-037, camada S5) -- OPCAO PROPRIA
# --------------------------------------------------------------------------------------
# NAO entra em --all, e exige --rootkit escrito a mao. Duas razoes, as duas
# serias:
#
#   1. O modulo TINGE o kernel (bits O e E) ate o proximo boot. Isso e
#      irreversivel sem reiniciar, e passa a fazer a camada S4 do proprio
#      coletor acusar o host pelo resto da sessao.
#   2. Ele mexe na lista de modulos do kernel sem tomar module_mutex (que o
#      kernel nao exporta). Numa VM ociosa o risco e remoto; num host com carga
#      concorrente, uma corrida ali derruba o kernel.
#
# O .ko precisa ter sido compilado A MAO antes (tools/rootkit_demo/, make). O
# cenario nao compila nada aqui de proposito: carregar codigo no kernel de um
# host tem que ser um ato deliberado de quem opera, nunca efeito colateral de
# rodar um script de teste.
if [ "$ENABLE_ROOTKIT" = "true" ]; then
    log_msg "TYPE" "[ROOTKIT] C-037 camada S5: modulo que se esconde da lista"
    RK_KO="$(dirname "$0")/rootkit_demo/sysinspector_demo_hide.ko"
    if [ -f "$RK_KO" ]; then
        log_msg "WARN" "[ROOTKIT] o kernel ficara TINGIDO (O+E) ate o proximo boot"
        # Modulo de uma rodada anterior ainda presente (F-368): tenta remover;
        # se ele segue escondido, a rodada usa o que ja esta carregado, e diz
        # isso, em vez de registrar erro de insmod.
        if [ -d /sys/module/sysinspector_demo_hide ]; then
            rmmod sysinspector_demo_hide 2>/dev/null
        fi
        # Reaparece 10 s antes do fim para a limpeza conseguir remove-lo.
        RK_HIDE=${DURATION}
        [ "${DURATION}" -gt 20 ] 2>/dev/null && RK_HIDE=$((DURATION - 10))
        if [ -d /sys/module/sysinspector_demo_hide ]; then
            touch "${TEMP_DIR}/rootkit_carregado"
            log_msg "TYPE" "[ROOTKIT] modulo da rodada anterior ainda carregado; reaproveitado"
            echo "      * sysinspector_demo_hide carregado (rodada anterior) e ESCONDIDO"
        elif insmod "$RK_KO" hide_seconds=${RK_HIDE} 2>/dev/null; then
            touch "${TEMP_DIR}/rootkit_carregado"
            echo "      * sysinspector_demo_hide carregado e ESCONDIDO por ${RK_HIDE}s"
            echo "      * confira: lsmod | grep sysinspector_demo_hide  (vazio)"
            echo "      *          ls -d /sys/module/sysinspector_demo_hide  (existe)"
        else
            log_msg "ERR" "[ROOTKIT] insmod falhou (Secure Boot? modulo ja carregado?)"
        fi
    else
        log_msg "ERR" "[ROOTKIT] ${RK_KO} nao existe. Compile antes: cd tools/rootkit_demo && make"
    fi
else
    log_msg "TYPE" "[ROOTKIT] SKIPPED (exige --rootkit explicito; nunca entra em --all)"
fi

# --------------------------------------------------------------------------------------
# MODULE 7.8: SETE SONDAS DE BAIXA FREQUENCIA (F-436, 2026-12-01)
# --------------------------------------------------------------------------------------
# Um processo por sonda, como no MODULE 7.5. Cada chamada e inofensiva:
#   - execveat: copia de /bin/true num memfd, executada por descritor num filho
#     (a execucao sem arquivo, mas do proprio /bin/true);
#   - process_vm_writev: escreve num buffer do PROPRIO processo;
#   - kexec_file_load(-1, -1, 0, NULL, 0): descritores invalidos, falha com EBADF
#     antes de ler qualquer kernel (a sonda e na entrada da chamada);
#   - chmod 4755 num arquivo de texto do proprio cenario, apagado no fim;
#   - io_uring_setup(4, params) e userfaultfd(O_CLOEXEC): o descritor e fechado.
# Numeros de chamada por arquitetura (x86_64 e aarch64); em outra, o modulo diz
# que pulou.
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
sys.path.insert(0, "/tmp/chaos_artifacts")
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
sys.path.insert(0, "/tmp/chaos_artifacts")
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
import ctypes
import sys
sys.path.insert(0, "/tmp/chaos_artifacts")
from f436_lib import libc, loop, NUMEROS


def toca():
    libc.syscall(NUMEROS["kexec_file_load"], -1, -1, ctypes.c_ulong(0), None,
                 ctypes.c_ulong(0))


loop(6, toca)
EOF
    cat << 'EOF' > "${TEMP_DIR}/probe_f436_setuid.py"
import os
import sys
sys.path.insert(0, "/tmp/chaos_artifacts")
from f436_lib import loop

ALVO = "/tmp/chaos_artifacts/si_chaos_setuid.txt"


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
sys.path.insert(0, "/tmp/chaos_artifacts")
from f436_lib import libc, loop, NUMEROS

def toca():
    # Buffer novo a cada chamada: o kernel preenche o anterior, e a segunda
    # chamada com ele falharia com EINVAL (AUD-127).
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
            echo "      * ${f} PID: $!"
        done
    else
        log_msg "WARN" "[F-436] Arquitetura sem tabela de chamadas; modulo pulado"
    fi
else
    log_msg "TYPE" "[F-436] SKIPPED"
fi

# --------------------------------------------------------------------------------------
# MODULE 7.9: TECNICAS DO CATALOGO ATOMIC RED TEAM (F-279, F-071, D-036)
# --------------------------------------------------------------------------------------
# Codigo proprio, nenhum YAML do Atomic e executado. Criterio de cada teste: so
# o host local, desfeito pela limpeza, sem alcancar terceiros e sem tocar nas
# defesas do host. Um processo por tecnica, com o nome da tecnica no comando,
# para a afericao (detection_check.py) achar o artefato e conferir o sinal e o
# achado esperados. Tecnica sem detector na ferramenta aparece como lacuna
# medida, que e o objetivo (F-070).
if [ "$ENABLE_ATOMIC" = "true" ]; then
    log_msg "TYPE" "[ATOMIC] Tecnicas do catalogo Atomic Red Team (codigo proprio)"
    mkdir -p "${TEMP_DIR}/home/.ssh"

    # T1059.004: shell reverso para um ouvinte do proprio script, em 127.0.0.1.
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

    # T1548.001: bit setuid numa copia de /bin/true dentro da pasta do cenario.
    cat << 'EOF' > "${TEMP_DIR}/atomic_t1548_001_setuid.py"
import os
import shutil
import time

ALVO = "/tmp/chaos_artifacts/atomic_true_copia"
while True:
    shutil.copy("/bin/true", ALVO)
    os.chmod(ALVO, 0o4644)
    time.sleep(1)
    os.unlink(ALVO)
    time.sleep(4)
EOF

    # T1070.003: historico de shell falso, zerado.
    cat << 'EOF' > "${TEMP_DIR}/atomic_t1070_003_historico.py"
import os
import time

HIST = "/tmp/chaos_artifacts/home/.bash_history"
while True:
    with open(HIST, "w") as arq:
        arq.write("ls\nid\n")
    os.truncate(HIST, 0)
    time.sleep(5)
EOF

    # T1070.006: data de um arquivo do cenario trocada para 2020.
    cat << 'EOF' > "${TEMP_DIR}/atomic_t1070_006_data.py"
import os
import time

ALVO = "/tmp/chaos_artifacts/home/plantado.txt"
while True:
    with open(ALVO, "w") as arq:
        arq.write("arquivo do cenario\n")
    os.utime(ALVO, (1577836800, 1577836800))
    time.sleep(5)
EOF

    # T1140: texto em base64 decodificado e entregue ao shell (o comando e um echo).
    cat << 'EOF' > "${TEMP_DIR}/atomic_t1140_decodifica.py"
import subprocess
import time

while True:
    subprocess.call("echo ZWNobyBzaV9jaGFvc19kZWNvZGlmaWNhZG8gPiAvZGV2L251bGwK | base64 -d | sh",
                    shell=True)
    time.sleep(5)
EOF

    # T1552.004: chave privada FALSA, criada pelo cenario, lida por programa alheio.
    cat << 'EOF' > "${TEMP_DIR}/atomic_t1552_004_chave.py"
import time

CHAVE = "/tmp/chaos_artifacts/home/.ssh/id_rsa"
with open(CHAVE, "w") as arq:
    arq.write("-----BEGIN OPENSSH PRIVATE KEY-----\nchave falsa do cenario\n"
              "-----END OPENSSH PRIVATE KEY-----\n")
while True:
    with open(CHAVE) as arq:
        arq.read()
    time.sleep(5)
EOF

    for f in atomic_t1059_004_shell_reverso atomic_t1548_001_setuid \
             atomic_t1070_003_historico atomic_t1070_006_data atomic_t1140_decodifica \
             atomic_t1552_004_chave; do
        python3 "${TEMP_DIR}/${f}.py" &
        echo "      * ${f} PID: $!"
    done

    # T1036.003: utilitario do sistema copiado com outro nome e executado.
    cp /bin/sleep "${TEMP_DIR}/si_chaos_renomeado"
    "${TEMP_DIR}/si_chaos_renomeado" 3600 &
    echo "      * si_chaos_renomeado PID: $!"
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
        echo "      * Container Name: sys-inspector-test-chaos"
    elif command -v docker &> /dev/null; then
        log_msg "TYPE" "[CONT] Launching Docker Container (Alpine)"
        docker run -d --rm --name sys-inspector-test-chaos alpine top >/dev/null 2>&1
        echo "      * Container Name: sys-inspector-test-chaos"
    else
        log_msg "WARN" "[CONT] No container engine. Using unshare fallback."
        unshare --fork --pid --mount-proc /bin/bash -c "sleep 9999" &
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