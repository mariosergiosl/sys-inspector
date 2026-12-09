# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/collectors/process_tree.py
# DESCRIPTION: Manages the process tree data structure.
#              Handles Aggregation (Delta & Totals), Badge Inheritance,
#              Security Anomaly Scoring (Bitmask), and Static Analysis.
#
#              UPDATED v0.70:
#              - FEAT: Added 'Duration' (Uptime - Starttime) calculation.
#              - FEAT: Added 'Started ON' absolute timestamp.
#              - FEAT: Horizontal EDR Detection (Wchan check) -> Badge 🧊
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import pwd
import grp
import hashlib
import glob
import re
import time
# import sys
import subprocess
import shutil
from datetime import datetime, timedelta

from src.core import badges as badges_reg

# ------------------------------------------------------------------------------
# CONSTANTS: BITMASK SCORING
# ------------------------------------------------------------------------------
SCORE_UNSAFE_LIB = 1
SCORE_MALWARE = 2
SCORE_NET_TOOL = 4
SCORE_DELETED = 8
SCORE_INSPECTOR = 16
SCORE_GPU = 32
SCORE_NET_ISSUE = 64
SCORE_ZOMBIE = 128
# Classes do fanotify que fazem o kernel esperar a decisao do inspetor
# (FAN_CLASS_CONTENT | FAN_CLASS_PRE_CONTENT, uapi/linux/fanotify.h).
FAN_CLASSES_QUE_BLOQUEIAM = 0x4 | 0x8
SCORE_IMMUTABLE = 256

# [F-201] Sinais das 18 sondas eBPF novas de 2026-08-17. Duas delas (conexao
# IPv6 e fim de processo) nao entram aqui: sao dado de renderizacao, nao
# indicio de nada por si so, e cada uma ja tem seu proprio lugar no laudo
# (lista de conexoes existente, e status de saida do processo).
SCORE_CRED_CHANGE = 512
SCORE_KMOD_LOAD = 1024
SCORE_NEW_LISTENER = 2048
SCORE_ACCEPTED_CONN = 4096
SCORE_MEM_ACCESS = 8192
SCORE_MEMFD_CREATE = 16384
SCORE_EXEC_MEM_GRANT = 32768
SCORE_BPF_USE = 65536
SCORE_FILE_DELETED = 131072
SCORE_FILE_RENAMED = 262144
SCORE_NS_CHANGE = 524288
SCORE_KEXEC_LOAD = 1048576
SCORE_DNS_QUERY = 2097152

# [Lote 2] Sinais das sondas de 2026-08-19. SNI completa o "com quem" onde o DNS
# nao alcanca (cache, IP fixo, DoH); mount e pivot_root completam setns/unshare
# na fuga de conteiner, que e o passo seguinte a troca de namespace.
SCORE_TLS_SNI = 4194304
SCORE_MOUNT_OP = 8388608
SCORE_PIVOT_ROOT = 16777216
SCORE_TIME_CHANGE = 33554432
SCORE_FILE_TRUNCATED = 67108864
SCORE_SPECIAL_FILE = 134217728
# [F-436] Sondas de 2026-12-01, iguais nos dois motores.
SCORE_EXECVEAT = 268435456
SCORE_SETID_BIT = 536870912
SCORE_KERNEL_PRIMITIVE = 1073741824

# Diretorios de onde um binario legitimo normalmente NAO e executado.
UNSAFE_EXEC_PREFIXES = ("/tmp/", "/dev/shm/", "/var/tmp/", "/run/shm/")

# [FIX] Quais badges "sobem" da subarvore para o processo pai (o ancestral
# mostra o pior sinal de qualquer descendente, nao so o proprio). Existia
# aqui uma TERCEIRA lista de tags escrita a mao (a primeira e o tag_map do
# badge, a segunda era a barra de filtro, ja unificadas em src/core/badges.py
# nesta mesma sessao) e ela nunca foi atualizada: DELETED e IMMUTABLE ja
# ficavam de fora antes do F-201, e os 13 sinais novos do F-201 repetiam o
# mesmo erro. O efeito e visivel na raiz da arvore (PID 1): o score maximo da
# subarvore aparecia corretamente (nao depende desta lista), mas o BADGE que
# explica aquele score sumia, porque "sobe o numero, nao sobe o icone que o
# nomeia" e exatamente o tipo de perda silenciosa que a D-028 probe.
# NET ERR, NEW, WARN e o icone solto de EDR-WAIT (🧊) nao sao chaves de
# TAG_MAP (tem renderizacao propria em _render_badges), e por isso entram
# aqui a parte.
TAGS_QUE_SOBEM_NA_ARVORE = frozenset(badges_reg.TAG_MAP.keys()) | {
    "NET ERR", "NEW", "WARN", "🧊"}


def unsafe_path_in_cmdline(cmdline):
    """
    Procura um caminho de execucao suspeito em QUALQUER argumento da linha de
    comando, devolvendo o primeiro encontrado.

    Olhar so para o inicio da linha, ou so para /proc/PID/exe, deixa passar a
    evasao mais simples que existe: executar o payload por um interpretador.
    Em "/bin/bash /dev/shm/miner.sh" o executavel e o bash e a linha comeca com
    /bin/bash, mas o codigo que roda esta em /dev/shm.
    """
    if not cmdline:
        return None
    for token in str(cmdline).split():
        # Remove aspas e redirecionamentos coladas no argumento.
        arg = token.strip("'\"")
        if arg.startswith(UNSAFE_EXEC_PREFIXES):
            return arg
    return None


# Get System Clock Ticks (usually 100) for uptime calc
try:
    CLK_TCK = os.sysconf(os.sysconf_names['SC_CLK_TCK'])
except:
    CLK_TCK = 100


# ------------------------------------------------------------------------------
# HELPER FUNCTIONS
# ------------------------------------------------------------------------------
def get_username(uid):
    """Resolves UID to Username."""
    try:
        if uid == 4294967295 or uid == -1: return "unset"
        return pwd.getpwuid(uid).pw_name
    except:
        return str(uid)


def calculate_md5(filepath):
    """Calculates MD5 hash of a file."""
    if not os.path.exists(filepath): return "N/A"
    try:
        # MD5 identifica o arquivo (convencao forense), nao protege nada.
        hasher = hashlib.md5()  # nosec B324
        with open(filepath, "rb") as f:
            for chunk in iter(lambda: f.read(4096), b""):
                hasher.update(chunk)
        return hasher.hexdigest()
    except:
        return "ACCESS_DENIED"


def _eh_sessao_ssh(cmd):
    """
    [F-206] Se a linha de comando e de uma SESSAO SSH, de entrada ou de saida.

    Fonte unica da decisao: o badge (duas montagens da arvore) e o detalhe do
    processo leem isto. Ate 2026-10-09 eram tres copias, duas acendendo por
    `"ssh" in cmd` e o detalhe por `"sshd" in cmd`: para
    `/usr/bin/ssh-agent /usr/bin/gpg-agent ...` o badge acendia e o detalhe
    dizia SSH:No. E a substring casava qualquer linha que CITASSE ssh, como um
    curl de alerta de login com "Servico: sshd" no texto, medido na .161.

    Formas medidas no laboratorio (OpenSSH do Leap 15.6 e do SLES 15 SP6):
      - "sshd: root [priv]", "sshd: root@pts/0", "sshd: root@notty": sessao;
      - "sshd: /usr/sbin/sshd -D [listener] ...": o servico escutando, NAO;
      - argv[0] "ssh" (cliente): conexao de saida, sim;
      - ssh-agent, ssh-keygen, sshfs, sftp-server: nao sao sessao.

    PARAMETER cmd: linha de comando do processo, argumentos separados por espaco.
    """
    texto = (cmd or "").strip()
    if not texto:
        return False
    if texto.startswith("sshd:"):
        return "[listener]" not in texto
    return os.path.basename(texto.split()[0]) == "ssh"


def _eh_sudo(cmd):
    """
    [F-256] Se o processo e o sudo (ou sudoedit, sudo-rs), pelo argv[0].

    O badge acendia por "sudo" em qualquer parte da linha: casava sudoers,
    pseudo e qualquer texto que citasse sudo. Mesma correcao do SSH (F-206):
    regra unica, lida pelo badge e pelo detalhe.
    """
    texto = (cmd or "").strip()
    if not texto:
        return False
    return os.path.basename(texto.split()[0]) in ("sudo", "sudoedit", "sudo-rs")


# [C-166] Formato do ID de conteiner na linha de cgroup, e nao substring.
# Medido na .161 em 2026-10-09 (cgroup v2, Docker 28.5.1, Podman 4.9.5):
#   conteiner Docker : 0::/system.slice/docker-<64 hex>.scope
#   conteiner Podman : 0::/machine.slice/libpod-<64 hex>.scope
#   dockerd/containerd do HOST : 0::/system.slice/docker.service
#   conmon do HOST   : 0::/machine.slice/libpod-conmon-<64 hex>.scope
# Por substring os dois ultimos viravam conteiner (ids "service" e
# "conmon2026ed"). "/docker/<64 hex>" cobre o cgroup v1.
_CGROUP_DOCKER = re.compile(r"/docker[-/]([0-9a-f]{64})(?:\.scope)?(?:/|$)")
_CGROUP_LIBPOD = re.compile(r"/libpod-([0-9a-f]{64})\.scope(?:/|$)")


def _get_container_info(pid):
    """Parses cgroup to find Docker/K8s/Podman IDs."""
    c_id, c_type = None, "host"
    try:
        with open(f"/proc/{pid}/cgroup", "r") as f:
            for line in f:
                line = line.strip()
                m = _CGROUP_DOCKER.search(line)
                if m:
                    c_id = m.group(1)[:12]
                    c_type = "docker"
                    break
                elif "kubepods" in line:
                    c_type = "k8s"
                    if "pod" in line:
                        parts = line.split("pod")[-1]
                        c_id = ''.join(filter(str.isalnum, parts))[:12]
                        break
                elif _CGROUP_LIBPOD.search(line):
                    c_type = "podman"
                    c_id = _CGROUP_LIBPOD.search(line).group(1)[:12]
                    break
    except: pass
    return c_id, c_type


def _get_raw_cgroups(pid):
    """Reads all cgroup entries for detail display."""
    cgroups = []
    try:
        with open(f"/proc/{pid}/cgroup", "r") as f:
            for line in f:
                cgroups.append(line.strip())
    except: pass
    return cgroups


def _read_maps(pid):
    """Scans /proc/PID/maps to find loaded libraries."""
    libs = set()
    try:
        with open(f"/proc/{pid}/maps", "r") as f:
            for line in f:
                parts = line.split()
                if len(parts) > 5:
                    path = parts[5]
                    if path.startswith("/") and not path.startswith(("/dev", "[", "/sys", "/proc")):
                        libs.add(path)
    except: pass
    return list(libs)


def _read_security_context(pid):
    """Reads SELinux/AppArmor context."""
    try:
        with open(f"/proc/{pid}/attr/current", "r") as f:
            return f.read().strip().replace('\x00', '')
    except:
        return "unconfined"


def _check_fanotify(pid):
    """Parses /proc/PID/fdinfo to find Fanotify flags."""
    try:
        fd_dir = f"/proc/{pid}/fdinfo"
        if not os.path.exists(fd_dir): return False

        inspector_details = {"found": False, "mode": "Unknown", "flags": ""}

        for fd_file in os.listdir(fd_dir):
            try:
                with open(os.path.join(fd_dir, fd_file), "r") as f:
                    content = f.read()
                    if "fanotify" in content:
                        inspector_details["found"] = True
                        match = re.search(r"fanotify flags:([0-9a-fA-F]+)", content)
                        if match:
                            hex_flags = int(match.group(1), 16)
                            inspector_details["flags"] = hex(hex_flags)
                            # So a CLASSE de conteudo bloqueia (fanotify_init(2):
                            # FAN_CLASS_CONTENT 0x4, FAN_CLASS_PRE_CONTENT 0x8).
                            # Ate 2026-11-23 qualquer bit ligado, inclusive
                            # FAN_CLOEXEC (0x1) e FAN_NONBLOCK (0x2), virava
                            # "SYNC" (AUD-018B).
                            if hex_flags & FAN_CLASSES_QUE_BLOQUEIAM:
                                inspector_details["mode"] = "SYNC (Blocking Inspection)"
                            else:
                                inspector_details["mode"] = "ASYNC (Log Only)"
                        return inspector_details
            except: continue
    except: pass
    return False


def _check_wchan(pid):
    """
    [v0.70 NEW] Checks /proc/pid/wchan for EDR/AV latency.
    Returns: True if blocked by security tool.
    """
    try:
        with open(f"/proc/{pid}/wchan", "r") as f:
            wchan = f.read().strip()
            # Signatures of AV scanning/interception
            if any(x in wchan for x in ["fanotify", "fsnotify", "av_scan", "sophos", "falcon"]):
                return True, wchan
    except:
        pass
    return False, ""


def _scan_open_fds(pid):
    """
    Scans /proc/PID/fd to get currently open files.
    [FIX] Removed incorrect logic that skipped normal configuration files.
    """
    files = set()
    try:
        fd_dir = f"/proc/{pid}/fd"
        if not os.path.exists(fd_dir): return files
        for fd in os.listdir(fd_dir):
            try:
                path = os.readlink(os.path.join(fd_dir, fd))

                if path.startswith("/"):
                    pass

                # Special handling for abstract sockets/pipes often appearing with type prefixes
                if path.startswith(("socket:", "pipe:", "anon_inode:")):
                    files.add(path)
                    continue

                if path == "/dev/null":
                    files.add(path)
                    continue

                files.add(path)
            except: pass
    except: pass
    return files


def _check_immutable_path(path):
    """Checks if a directory has immutable (i) or append-only (a) attributes."""
    if not shutil.which("lsattr"): return False
    proc = None
    try:
        cmd = ["lsattr", "-d", path]
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, universal_newlines=True)
        out, _ = proc.communicate(timeout=0.5)
        if out:
            attrs = out.split()[0]
            if 'i' in attrs or 'a' in attrs:
                return attrs
    except Exception:
        # No tempo esgotado o lsattr ficava vivo, e depois zumbi: matar e
        # recolher (AUD-018B).
        _encerra(proc)
    return False


def _encerra(proc):
    """Mata e recolhe um subprocesso que estourou o tempo (sem zumbi)."""
    if proc is None:
        return
    try:
        proc.kill()
        proc.wait(timeout=1)
    except Exception:
        pass


_CACHE_IMUTAVEIS = {"chave": None, "quando": 0.0, "lista": []}
VALIDADE_IMUTAVEIS = 30.0


def _immutable_files_in(dirs, cap=20, max_scan=50000, budget_s=2.5):
    """
    Resultado da varredura abaixo, reaproveitado por 30 s para os mesmos
    diretorios: a arvore de processos e a persistencia pediam a mesma varredura
    na mesma captura, e o lsattr rodava duas vezes por arquivo (AUD-018B).
    """
    chave = (tuple(dirs), cap, max_scan)
    agora = time.monotonic()
    if (_CACHE_IMUTAVEIS["chave"] == chave
            and agora - _CACHE_IMUTAVEIS["quando"] < VALIDADE_IMUTAVEIS):
        return list(_CACHE_IMUTAVEIS["lista"])
    lista = _varrer_imutaveis(dirs, cap, max_scan, budget_s)
    _CACHE_IMUTAVEIS.update(chave=chave, quando=time.monotonic(), lista=list(lista))
    return lista


_FS_REMOTOS = ("nfs", "nfs4", "cifs", "smb3", "smbfs", "9p", "ceph", "glusterfs",
               "sshfs", "afs", "lustre", "gpfs", "davfs")
_CACHE_MONTAGENS = {"quando": 0.0, "pontos": ()}


def _montagens_remotas(validade=30.0, caminho="/proc/self/mountinfo"):
    """
    Pontos de montagem de rede ou FUSE, lidos de /proc/self/mountinfo e
    reaproveitados por 30 s. Um os.stat sobre um deles, com o servidor fora,
    pode bloquear a captura inteira (AUD-018B).
    """
    agora = time.monotonic()
    if agora - _CACHE_MONTAGENS["quando"] < validade:
        return _CACHE_MONTAGENS["pontos"]
    pontos = []
    try:
        with open(caminho) as arq:
            for linha in arq:
                antes, _sep, depois = linha.partition(" - ")
                campos, tipo = antes.split(), (depois.split() or [""])[0]
                if len(campos) > 4 and (tipo in _FS_REMOTOS or tipo.startswith("fuse")):
                    pontos.append(campos[4].replace("\\040", " "))
    except OSError:
        pass
    pontos.sort(key=len, reverse=True)
    _CACHE_MONTAGENS.update(quando=agora, pontos=tuple(pontos))
    return _CACHE_MONTAGENS["pontos"]


def _em_montagem_remota(caminho, pontos=None):
    """O caminho fica sob uma montagem de rede ou FUSE."""
    for ponto in (_montagens_remotas() if pontos is None else pontos):
        if ponto != "/" and (caminho == ponto or caminho.startswith(ponto + "/")):
            return True
    return False


def _varrer_imutaveis(dirs, cap=20, max_scan=50000, budget_s=2.5):
    """
    Arquivos imutaveis (i) ou append-only (a) DENTRO dos diretorios gravaveis.

    A checagem anterior olhava so o atributo do PROPRIO diretorio (`lsattr -d`),
    e por isso nao via o caso mais comum e mais relevante: um ARQUIVO tornado
    imutavel dentro de um diretorio gravavel. E tecnica corrente de anti-remocao
    -- o artefato nao pode ser apagado pelos meios normais nem por root sem antes
    remover o atributo. Foi o que o cenario de teste plantava
    (`/tmp/chaos_artifacts/immutable.dat`) e que passava despercebido.

    RECENTES PRIMEIRO: um artefato de anti-remocao acabou de ser criado, entao a
    travessia visita cada diretorio em ordem de modificacao decrescente. Assim o
    arquivo recem-marcado e checado no comeco, e a deteccao nao depende de quantos
    arquivos ANTIGOS enchem o /tmp nem da ordem arbitraria do os.walk. Foi a falha
    que a certificacao do chaos pegou: com ~17 mil arquivos em /tmp o artefato
    (planto ha segundos) ficava para o fim da varredura e o orcamento de tempo se
    esgotava antes de alcanca-lo, num host, enquanto noutro com /tmp enxuto era
    detectado. Ordenando por recencia, o artefato aparece primeiro nos dois.
    """
    if not shutil.which("lsattr"):
        return []

    deadline = time.time() + budget_s
    achados = []
    escaneados = [0]

    def _checar(caminho):
        """
        lsattr num UNICO arquivo, com timeout proprio.

        Por arquivo, e nao em lote, de proposito. Um lsattr sobre um arquivo sob
        I/O pesado (medido: o io_test.dat de 5MB reescrito com fsync em loop faz
        o lsattr do lote levar ~50s) BLOQUEIA. Em lote, esse unico arquivo lento
        estoura o timeout e leva junto o RESULTADO do artefato que estava no
        mesmo lote. Isolado, o arquivo lento custa so o proprio timeout e nao
        contamina o achado. Foi a causa raiz que a certificacao do chaos revelou.
        """
        proc = None
        try:
            proc = subprocess.Popen(
                ["lsattr", "-d", caminho],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                universal_newlines=True)
            out, _ = proc.communicate(timeout=1)
        except Exception:
            _encerra(proc)
            return
        for line in (out or "").splitlines():
            partes = line.split(None, 1)
            if len(partes) != 2:
                continue
            attrs, achado = partes[0], partes[1]
            if 'i' in attrs or 'a' in attrs:
                achados.append("%s (%s)" % (achado, attrs))

    def _mtime(entrada):
        try:
            return entrada.stat(follow_symlinks=False).st_mtime
        except OSError:
            return 0

    def _varrer(raiz):
        """
        Travessia recursiva. Subdiretorios sao visitados por RECENCIA (o artefato
        recem-plantado primeiro), para a deteccao nao depender de quantos
        arquivos velhos enchem o /tmp. Arquivos sao checados um a um.

        So arquivos REGULARES entram: imutabilidade nao se aplica a socket ou
        FIFO, e o lsattr sobre socket BLOQUEIA ate o timeout.
        """
        if time.time() > deadline or escaneados[0] >= max_scan:
            return True
        try:
            entradas = list(os.scandir(raiz))
        except OSError:
            return False

        subdirs = []
        for e in entradas:
            try:
                if e.is_symlink():
                    continue
                if e.is_dir(follow_symlinks=False):
                    subdirs.append(e)
                    continue
                if not e.is_file(follow_symlinks=False):
                    continue
            except OSError:
                continue
            _checar(e.path)
            escaneados[0] += 1
            if len(achados) >= cap or time.time() > deadline \
                    or escaneados[0] >= max_scan:
                return True

        subdirs.sort(key=_mtime, reverse=True)
        for sd in subdirs:
            if _varrer(sd.path):
                return True
        return False

    for d in dirs:
        if not os.path.isdir(d):
            continue
        if _varrer(d):
            break

    return achados[:cap]


def _get_udp_stats():
    """Reads global UDP OutDatagrams from /proc/net/snmp."""
    try:
        with open("/proc/net/snmp", "r") as f:
            for line in f:
                if line.startswith("Udp:"):
                    parts = line.split()
                    if parts[1].isdigit():
                        return int(parts[4])
    except: pass
    return 0


def _format_duration(seconds):
    """Formats seconds into 14D 6h 35m."""
    # Divisao inteira, e nao datetime(1,1,1) + timedelta: aquele somava a uma
    # data, e o dia do mes voltava a 1 a cada 31 dias (um processo de 40 dias
    # aparecia com 9), alem de estourar com valor negativo (achado em
    # 2026-11-20). Negativo vem de relogio ajustado para tras: mostra 0s.
    try:
        total = max(0, int(seconds or 0))
    except (TypeError, ValueError):
        total = 0
    days, resto = divmod(total, 86400)
    hours, resto = divmod(resto, 3600)
    mins, secs = divmod(resto, 60)

    parts = []
    if days > 0: parts.append(f"{days}D")
    if hours > 0: parts.append(f"{hours}h")
    if mins > 0: parts.append(f"{mins}m")
    if not parts: return f"{secs}s"
    return " ".join(parts)


# ------------------------------------------------------------------------------
# CORE CLASSES
# ------------------------------------------------------------------------------
class ProcessNode:
    """Represents a single process in the tree."""
    def __init__(self, pid, ppid, cmd, uid, prio=120, loginuid=None):
        self.pid = pid
        self.ppid = ppid
        self.cmd = cmd
        self.uid = uid
        if prio == 0: prio = 120
        self.prio = prio
        self.nice = prio - 120

        self.username = get_username(uid)
        self.loginuid = loginuid
        self.loginuser = get_username(loginuid) if loginuid is not None else None

        self.state = "R"

        # Resources
        self.vsz = 0
        self.rss = 0
        self.cpu_usage_pct = 0.0
        self.cpu_start_ticks = 0
        self.start_time = 0

        # [v0.70] Time Metrics
        self.duration_str = ""
        self.start_ts_abs = ""

        # Extended Context
        self.gpu_usage = False
        self.container_id = None
        self.container_type = "host"
        self.cgroups = []
        self.is_inspector = False
        self.inspector_data = None
        self.is_inspected = False
        self.security_context = "N/A"
        # Ambiente de risco e privilegio efetivo (process_security.py); None =
        # nao lido, que nao e o mesmo que vazio (D-020).
        self.env_risco = None
        self.seguranca = None
        self.ns_diff = None
        # Tipos de namespace comparados e, no PID 1, os identificadores. Sem a
        # inicializacao, a reconstrucao no servidor (hasattr) os descartava.
        self.ns_lidos = []
        self.ns_ids = {}

        # Metrics (Own)
        self.read_bytes_delta = 0
        self.write_bytes_delta = 0
        self.net_tx_bytes = 0
        self.net_rx_bytes = 0
        self.tcp_retrans = 0
        self.tcp_drops = 0
        self.network_drops_details = []

        self.io_latency_tot = 0
        self.io_ops_count = 0

        # Tree Metrics (Accumulated)
        self.tree_read = 0
        self.tree_write = 0
        self.tree_read_delta = 0
        self.tree_write_delta = 0
        self.tree_net_tx = 0
        self.tree_net_rx = 0
        self.tree_io_latency = 0
        self.tree_tcp_drops = 0
        self.tree_tcp_retrans = 0

        # Alerting
        self.tree_has_alert = False
        self.tree_max_score = 0
        self.anomaly_score = 0
        self.context_tags = []
        self.md5 = "Calculating..."

        # Proveniencia do executavel (/proc/PID/exe): caminho resolvido, se foi
        # apagado do disco ainda em execucao, se roda apenas em memoria
        # (memfd) e os MAC times do binario, para a analise temporal.
        self.exe_path = ""
        self.exe_deleted = False
        self.exe_memfd = False
        self.exe_size = 0
        self.exe_mtime = 0
        self.exe_ctime = 0
        self.exe_atime = 0

        self.libs = []
        self.open_files = set()
        self.file_metadata = {}  # [NEW] Stores permissions/owner
        # [FIX] Era set(), mas engine.py grava aqui com .append() (comentario
        # "v0.70 uses List for JSON compat", src/core/engine.py:248) dentro de
        # um try/except que engolia o AttributeError em silencio. Toda
        # conexao de saida capturada pela sonda eBPF (tcp_v4_connect e
        # tcp_v6_connect) nunca era de fato gravada; a lista ficava sempre
        # vazia, sem nenhum aviso. snapshot_controller.py converte para set
        # so ao RELER um snapshot salvo, por conveniencia propria do diff; o
        # Node vivo do coletor sempre foi lista na pratica, so o valor
        # inicial estava errado.
        self.connections = []
        self.is_new = False

        # Sinais das sondas de ciclo de vida, credencial, modulo e escuta.
        # Declarados AQUI, e nao criados sob demanda no tratador de evento,
        # porque to_json serializa vars(node): um campo que so passa a existir
        # quando o evento ocorre sai do JSON nas capturas em que nao ocorreu, e
        # a tela nao consegue distinguir "nao aconteceu" de "nao foi coletado".
        # E a regra D-020 aplicada na origem do dado.
        self.exited = False
        self.exit_code = 0
        self.cred_changes = []          # ex.: "1000->0"
        self.loginuid_at_change = None  # quem entrou, no momento da troca
        self.kernel_module_loads = 0
        self.module_args = []
        self.listening = []             # portas em que passou a escutar
        self.accepted = []              # conexoes aceitas (alguem entrou)
        self.mem_access = []            # ptrace/process_vm_readv em outro pid
        self.memfd_created = 0          # execucao fileless
        self.memfd_names = []
        self.exec_mem_grants = 0        # mprotect concedendo execucao
        self.bpf_calls = 0              # uso de eBPF por terceiros
        self.files_deleted = 0          # anti-forense
        self.files_renamed = 0
        self.ns_changes = 0             # setns/unshare (fuga de conteiner)
        self.kexec_calls = 0            # troca de kernel
        self.dns_queries = []           # dominios consultados (nome do destino)

        # [Lote 2, C-022/C-023] Declarados aqui pelo mesmo motivo dos de cima:
        # to_json serializa vars(node), e um campo que so nasce quando o evento
        # ocorre desaparece do JSON nas capturas em que nao ocorreu, tornando
        # "nao aconteceu" indistinguivel de "nao foi coletado" (D-020).
        self.tls_sni = []               # nomes vistos no ClientHello TLS
        self.mount_ops = []             # montagens feitas por este processo
        self.pivot_roots = []           # trocas da raiz do sistema de arquivos
        # [F-202] Nomes (pasta/nome) dos arquivos apagados e renomeados.
        self.deleted_names = []
        self.renamed_names = []
        # [C-170] Data alterada, arquivo zerado ou cortado, arquivo especial.
        self.time_changes = []
        self.truncations = []
        self.special_files = []
        # [F-436] execveat, bit setuid/setgid ligado, io_uring e userfaultfd.
        self.execveat_calls = []
        self.setid_changes = []
        self.kernel_primitives = []
        # [C-168] Argumentos do execve, quando o processo nao estava vivo
        # para o /proc/<pid>/cmdline.
        self.exec_args = ""
        self._exec_caminho = ""         # caminho do ultimo execve (uso interno)

        self.detection_reasons = []

    def update_static_info(self):
        """Enriches process data with static information."""
        cid, ctype = _get_container_info(self.pid)
        if cid:
            self.container_id = cid
            self.container_type = ctype
            if "CONTAINER" not in self.context_tags: self.context_tags.append("CONTAINER")

        self.cgroups = _get_raw_cgroups(self.pid)
        self.security_context = _read_security_context(self.pid)
        # Ambiente de risco (lista fechada) e privilegio efetivo; ver
        # src/collectors/process_security.py. None = nao lido.
        try:
            from src.collectors.process_security import coletar_do_processo
            self.env_risco, self.seguranca = coletar_do_processo(self.pid)
        except Exception:
            self.env_risco, self.seguranca = None, None
        # Namespaces que divergem dos do PID 1 (inventario; ver
        # process_security.namespaces_diferentes). None = nao lido.
        try:
            from src.collectors.process_security import (
                ler_namespaces, namespaces_diferentes)
            from src.collectors.process_security import namespaces_do_init
            proprios = ler_namespaces(self.pid)
            self.ns_diff = namespaces_diferentes(proprios, namespaces_do_init())
            # [UX-035] Quais tipos foram de fato comparados; o PID 1 guarda
            # tambem os identificadores (uma vez so na captura).
            self.ns_lidos = sorted(proprios) if proprios else None
            if self.pid == 1 and proprios:
                self.ns_ids = dict(proprios)
        except Exception:
            self.ns_diff = None

        # [FIX] Scan FDs correctly now
        static_files = _scan_open_fds(self.pid)
        self.open_files.update(static_files)

        # Capture Metadata (Owner/Perms) for open files
        for f in self.open_files:
            if f.startswith("/"):
                if _em_montagem_remota(f):
                    # Sem stat em montagem de rede ou FUSE (AUD-018B).
                    self.file_metadata[f] = ""
                    continue
                try:
                    st = os.stat(f)
                    mode = oct(st.st_mode & 0o777)[2:]
                    u_name = get_username(st.st_uid)
                    try:
                        g_name = grp.getgrgid(st.st_gid).gr_name
                    except:
                        g_name = str(st.st_gid)

                    self.file_metadata[f] = f"{u_name}:{g_name} {mode}"
                except:
                    self.file_metadata[f] = ""  # Failed to stat (e.g. permission denied)

            if "/dev/nvidia" in f or "/dev/kfd" in f or "fake_dev_nvidia" in f:
                self.gpu_usage = True
                self.detection_reasons.append(f"GPU Hardware Access: {f} [+{SCORE_GPU}]")
                if "GPU" not in self.context_tags: self.context_tags.append("GPU")

        self.libs = _read_maps(self.pid)
        for lib in self.libs:
            if lib.startswith(("/tmp", "/dev/shm", "/var/tmp")):
                self.detection_reasons.append(f"Unsafe Library Path: {lib} [+{SCORE_UNSAFE_LIB}]")
                if "UNSAFE" not in self.context_tags: self.context_tags.append("UNSAFE")

            if not self.gpu_usage and ("libnvidia" in lib or "libcuda" in lib):
                self.gpu_usage = True
                self.detection_reasons.append(f"GPU Library Loaded: {os.path.basename(lib)} [+{SCORE_GPU}]")
                if "MINER" not in self.context_tags: self.context_tags.append("MINER")

        # Case-insensitive checks
        miner_names = ["xmrig", "minerd", "kryptominer", "ethminer", "chaos_miner"]
        cmd_lower = self.cmd.lower()
        if any(m in cmd_lower for m in miner_names):
            self.gpu_usage = True
            self.detection_reasons.append(f"Heuristic Name Match: '{self.cmd}' [+{SCORE_GPU}]")
            if "MINER" not in self.context_tags: self.context_tags.append("MINER")

        fano_res = _check_fanotify(self.pid)
        if fano_res and fano_res["found"]:
            self.is_inspector = True
            self.inspector_data = fano_res
            if "EDR/AV" not in self.context_tags: self.context_tags.append("EDR/AV")

        # [v0.70] EDR Horizontal Detection (Wchan check)
        if self.state in ['S', 'D']:
            is_frozen, reason = _check_wchan(self.pid)
            if is_frozen:
                self.context_tags.append("EDR-WAIT")
                self.context_tags.append("🧊")  # ICE CUBE
                self.detection_reasons.append(f"Latency: Waiting for {reason}")

        if _eh_sessao_ssh(self.cmd):
            if "SSH" not in self.context_tags: self.context_tags.append("SSH")
        if _eh_sudo(self.cmd):
            if "SUDO" not in self.context_tags: self.context_tags.append("SUDO")

        self._collect_exe_provenance()

    def _collect_exe_provenance(self):
        """
        Coleta a proveniencia do executavel a partir de /proc/PID/exe.

        O kernel acrescenta o sufixo " (deleted)" ao alvo do link quando o
        binario e apagado enquanto ainda executa, e usa "/memfd:" quando o
        codigo roda apenas em memoria. As duas situacoes sao classicas de
        anti-forense e de malware fileless: o artefato some do disco, mas o
        processo continua vivo. Nao basta olhar a linha de comando, que nao
        carrega essa informacao.

        Guarda tambem os MAC times e o tamanho do binario, que sustentam a
        analise temporal (quando o arquivo foi criado/alterado/acessado).
        """
        try:
            link = os.readlink(f"/proc/{self.pid}/exe")
        except Exception:
            self.md5 = "N/A"
            return

        exe = link
        if link.endswith(" (deleted)"):
            self.exe_deleted = True
            exe = link[:-len(" (deleted)")]
        if exe.startswith("/memfd:"):
            self.exe_memfd = True

        self.exe_path = exe

        if self.exe_deleted:
            self.detection_reasons.append(
                f"Executable deleted from disk while running: {exe} [+{SCORE_DELETED}]")
            if "DELETED" not in self.context_tags:
                self.context_tags.append("DELETED")

        if self.exe_memfd:
            self.detection_reasons.append(
                f"Fileless execution from memory: {exe} [+{SCORE_MALWARE}]")
            if "DELETED" not in self.context_tags:
                self.context_tags.append("DELETED")

        # O executavel pode ser um interpretador legitimo (/bin/bash) rodando
        # um payload que esta num diretorio inseguro; por isso a linha de
        # comando inteira tambem e inspecionada.
        unsafe = None
        if exe.startswith(("/tmp", "/dev/shm", "/var/tmp")):
            unsafe = exe
        else:
            unsafe = unsafe_path_in_cmdline(self.cmd)
        if unsafe:
            self.detection_reasons.append(
                f"Executed from unsafe path: {unsafe} [+{SCORE_MALWARE}]")
            if "UNSAFE" not in self.context_tags:
                self.context_tags.append("UNSAFE")

        try:
            if self.exe_deleted or self.exe_memfd:
                # O binario em execucao so e alcancavel por /proc/PID/exe. Ate
                # 2026-11-23, com o arquivo trocado por cima (mv ou rpm), o
                # caminho existia de novo e o MD5 e os MAC times eram os do
                # arquivo NOVO, atribuidos ao processo que roda o antigo
                # (AUD-018B). O hash vem da imagem em execucao; os metadados do
                # caminho nao descrevem esse objeto e ficam de fora.
                hash_vivo = calculate_md5("/proc/%d/exe" % self.pid)
                self.md5 = (hash_vivo if hash_vivo not in ("N/A", "ACCESS_DENIED")
                            else "N/A (not on disk)")
            elif os.path.exists(exe):
                self.md5 = calculate_md5(exe)
                st = os.stat(exe)
                self.exe_size = st.st_size
                self.exe_mtime = st.st_mtime
                self.exe_ctime = st.st_ctime
                self.exe_atime = st.st_atime
            else:
                # Binario ausente do disco (apagado ou apenas em memoria).
                self.md5 = "N/A (not on disk)"
        except Exception:
            self.md5 = "N/A"


def _atualiza_alerta_da_arvore(node):
    """
    Leva ao maximo da subarvore um ponto somado DEPOIS da primeira passada.

    O arquivo imutavel (no PID 1) e o filho zumbi entram no anomaly_score ja
    durante a acumulacao, quando tree_max_score e tree_has_alert do no ja
    tinham sido fixados: o ponto existia e o badge da arvore nao o mostrava
    (AUD-018B).
    """
    if node.anomaly_score > node.tree_max_score:
        node.tree_max_score = node.anomaly_score
    if node.anomaly_score > 0:
        node.tree_has_alert = True


class ProcessTree:
    """Manages the hierarchy of processes."""
    def __init__(self):
        self.nodes = {}
        self.prev_udp_out = 0
        self.first_scan = True

        # Get System Boot Time for absolute timestamps
        try:
            with open('/proc/uptime', 'r') as f:
                uptime_seconds = float(f.readline().split()[0])
                self.boot_time = datetime.now() - timedelta(seconds=uptime_seconds)
        except:
            self.boot_time = datetime.now()

    def reset(self):
        """
        Esvazia a arvore para que a proxima captura represente uma janela.

        Sem isto, um agente de longa duracao acumula indefinidamente processos
        que ja morreram: cada ciclo varre /proc de novo e apenas ACRESCENTA ao
        que ja estava la. As consequencias sao todas ruins e nenhuma e obvia.

        A pior delas e forense: o laudo passa a afirmar que um processo existe
        quando ele terminou horas antes, e a comparacao entre capturas nunca
        registra desaparecimento, escondendo justamente o artefato que se apagou
        depois de agir. Junto vem o crescimento sem limite do relatorio e da
        memoria do agente.

        O tempo de inicializacao e preservado: ele descreve o host, nao a
        captura, e recalcula-lo a cada ciclo so introduziria imprecisao.
        """
        self.nodes = {}
        self.prev_udp_out = 0
        self.first_scan = True

    def add_or_update(self, pid, ppid, cmd, uid, prio, loginuid=None, state="R", duration_str="", start_ts_abs=""):
        if pid == 0: return None

        if pid not in self.nodes:
            node = ProcessNode(pid, ppid, cmd, uid, prio, loginuid)
            try: node.start_time = os.path.getctime(f"/proc/{pid}")
            except: node.start_time = time.time()
            node.state = state
            node.duration_str = duration_str
            node.start_ts_abs = start_ts_abs
            node.update_static_info()
            self.nodes[pid] = node
        else:
            node = self.nodes[pid]
            # [FIX] Robust Command Logic. O comando mais longo vence quando
            # um e o outro truncado (comm de 15 caracteres contra cmdline);
            # comando DIFERENTE, que nao e prefixo do anterior, e um novo
            # execve no mesmo PID e substitui (AUD-018B).
            if cmd and cmd != "?":
                if node.cmd in ("?", "") or len(cmd) > len(node.cmd):
                    node.cmd = cmd
                elif not node.cmd.startswith(cmd):
                    node.cmd = cmd
            # Troca de pai (orfao adotado) e de usuario (setuid) entram
            # tambem, e nao so na primeira vez que o PID aparece (AUD-018B).
            if ppid is not None and ppid != node.ppid:
                node.ppid = ppid
            if uid is not None and uid != node.uid:
                node.uid = uid
                node.username = get_username(uid)

            node.state = state
            # Update dynamic metrics
            if duration_str: node.duration_str = duration_str
            if start_ts_abs: node.start_ts_abs = start_ts_abs

            if loginuid is not None:
                node.loginuid = loginuid
                node.loginuser = get_username(loginuid)

            cmd_lower = cmd.lower()
            if _eh_sessao_ssh(cmd) and "SSH" not in node.context_tags:
                node.context_tags.append("SSH")
            if _eh_sudo(cmd) and "SUDO" not in node.context_tags:
                node.context_tags.append("SUDO")

        return self.nodes[pid]

    def get(self, pid):
        return self.nodes.get(pid)

    def scan_proc_fs(self):
        print("[*] Scanning /proc...")
        my_pid = os.getpid()
        count = 0

        self._check_global_anomalies()

        # Pre-read system uptime for calculations
        try:
            with open('/proc/uptime', 'r') as uf:
                sys_uptime = float(uf.readline().split()[0])
        except: sys_uptime = 0

        for path in glob.glob('/proc/[0-9]*'):
            try:
                pid_str = os.path.basename(path)
                if not pid_str.isdigit(): continue
                pid = int(pid_str)
                if pid == my_pid: continue

                info = {}
                try:
                    with open(os.path.join(path, 'status'), 'r') as f:
                        s = f.read()
                    info = {l.split(':')[0]: l.split(':', 1)[1].strip() for l in s.splitlines() if ':' in l}
                except: continue

                prio_val = 120  # Default
                duration_str = ""
                start_ts_abs = ""

                try:
                    with open(os.path.join(path, 'stat'), 'r') as f:
                        stat_content = f.read().strip()
                        last_paren_idx = stat_content.rfind(')')
                        if last_paren_idx != -1:
                            rest = stat_content[last_paren_idx + 1:].strip().split()
                            if len(rest) >= 20:  # Ensure we have starttime field
                                nice_val = int(rest[16])
                                prio_val = 120 + nice_val

                                # [v0.70] Duration Calc
                                starttime_jiffies = int(rest[19])
                                starttime_sec = starttime_jiffies / CLK_TCK
                                duration_sec = sys_uptime - starttime_sec
                                duration_str = _format_duration(duration_sec)

                                abs_start = self.boot_time + timedelta(seconds=starttime_sec)
                                start_ts_abs = abs_start.strftime("%a, %d %b %Y at %H:%M")

                except: pass

                name = info.get('Name', '?')
                ppid = int(info.get('PPid', 0))
                uid_str = info.get('Uid', '0').split()[0]
                uid = int(uid_str) if uid_str.isdigit() else 0
                state_raw = info.get('State', 'R')
                state = state_raw.split()[0]

                luid = None
                try:
                    luid_path = os.path.join(path, 'loginuid')
                    if os.path.exists(luid_path):
                        with open(luid_path, 'r') as f:
                            val = f.read().strip()
                            if val: luid = int(val)
                except: luid = None

                try:
                    with open(os.path.join(path, 'cmdline'), 'rb') as f:
                        raw = f.read()
                        if raw:
                            full_cmd = raw.replace(b'\0', b' ').decode('utf-8', 'ignore').strip()
                            if full_cmd: name = full_cmd
                except: pass

                self.add_or_update(pid, ppid, name, uid, prio_val, luid, state, duration_str, start_ts_abs)
                count += 1

                if 'VmRSS' in info:
                    node = self.nodes.get(pid)
                    if node:
                        try: node.rss = int(info['VmRSS'].replace('kB', '')) * 1024
                        except: pass
            except Exception: continue
        print(f"[+] Static Scan Complete. Found {count} processes.")

    def _check_global_anomalies(self):
        """Runs global environment checks (Network & File System)."""
        curr_udp = _get_udp_stats()
        if not self.first_scan and curr_udp > 0:
            delta = curr_udp - self.prev_udp_out
            if delta > 2000:
                pass
        self.prev_udp_out = curr_udp
        self.first_scan = False

        bad_dirs = []
        watch_dirs = ["/tmp", "/dev/shm", "/var/tmp"]
        for d in watch_dirs:
            attrs = _check_immutable_path(d)
            if attrs:
                bad_dirs.append(f"{d} ({attrs})")

        # Alem do atributo do PROPRIO diretorio, os ARQUIVOS imutaveis dentro
        # dele: e o caso comum de anti-remocao, e era o que passava despercebido.
        bad_dirs.extend(_immutable_files_in(watch_dirs))

        self.immutable_alert = bad_dirs if bad_dirs else []

    @staticmethod
    def _apply_probe_signals(n):
        """
        Traduz os campos das 18 sondas de 2026-08-17 (ja no Node, ver
        ProcessNode.__init__) em tag + bit de anomaly_score (F-201).

        Cada campo so vira sinal quando tem dado (D-020: campo vazio nao e
        sinal, so registro de que a sonda olhou). tcp_v6_connect e
        sched_process_exit ficam de fora de proposito: ja tem seu proprio
        lugar no laudo (lista de conexoes e status de saida do processo) e
        nao sao indicio de nada por si so.
        """
        if n.cred_changes and "CRED_CHANGE" not in n.context_tags:
            n.context_tags.append("CRED_CHANGE")
        if "CRED_CHANGE" in n.context_tags: n.anomaly_score |= SCORE_CRED_CHANGE

        if n.kernel_module_loads > 0 and "KMOD_LOAD" not in n.context_tags:
            n.context_tags.append("KMOD_LOAD")
        if "KMOD_LOAD" in n.context_tags: n.anomaly_score |= SCORE_KMOD_LOAD

        if n.listening and "NEW_LISTENER" not in n.context_tags:
            n.context_tags.append("NEW_LISTENER")
        if "NEW_LISTENER" in n.context_tags: n.anomaly_score |= SCORE_NEW_LISTENER

        if n.accepted and "ACCEPTED_CONN" not in n.context_tags:
            n.context_tags.append("ACCEPTED_CONN")
        if "ACCEPTED_CONN" in n.context_tags: n.anomaly_score |= SCORE_ACCEPTED_CONN

        if n.mem_access and "MEM_ACCESS" not in n.context_tags:
            n.context_tags.append("MEM_ACCESS")
        if "MEM_ACCESS" in n.context_tags: n.anomaly_score |= SCORE_MEM_ACCESS

        if n.memfd_created > 0 and "MEMFD_CREATE" not in n.context_tags:
            n.context_tags.append("MEMFD_CREATE")
        if "MEMFD_CREATE" in n.context_tags: n.anomaly_score |= SCORE_MEMFD_CREATE

        if n.exec_mem_grants > 0 and "EXEC_MEM_GRANT" not in n.context_tags:
            n.context_tags.append("EXEC_MEM_GRANT")
        if "EXEC_MEM_GRANT" in n.context_tags: n.anomaly_score |= SCORE_EXEC_MEM_GRANT

        if n.bpf_calls > 0 and "BPF_USE" not in n.context_tags:
            n.context_tags.append("BPF_USE")
        if "BPF_USE" in n.context_tags: n.anomaly_score |= SCORE_BPF_USE

        if n.files_deleted > 0 and "FILE_DELETED" not in n.context_tags:
            n.context_tags.append("FILE_DELETED")
        if "FILE_DELETED" in n.context_tags: n.anomaly_score |= SCORE_FILE_DELETED

        if n.files_renamed > 0 and "FILE_RENAMED" not in n.context_tags:
            n.context_tags.append("FILE_RENAMED")
        if "FILE_RENAMED" in n.context_tags: n.anomaly_score |= SCORE_FILE_RENAMED

        if n.ns_changes > 0 and "NS_CHANGE" not in n.context_tags:
            n.context_tags.append("NS_CHANGE")
        if "NS_CHANGE" in n.context_tags: n.anomaly_score |= SCORE_NS_CHANGE

        if n.kexec_calls > 0 and "KEXEC_LOAD" not in n.context_tags:
            n.context_tags.append("KEXEC_LOAD")
        if "KEXEC_LOAD" in n.context_tags: n.anomaly_score |= SCORE_KEXEC_LOAD

        if n.dns_queries and "DNS_QUERY" not in n.context_tags:
            n.context_tags.append("DNS_QUERY")
        if "DNS_QUERY" in n.context_tags: n.anomaly_score |= SCORE_DNS_QUERY

        if n.tls_sni and "TLS_SNI" not in n.context_tags:
            n.context_tags.append("TLS_SNI")
        if "TLS_SNI" in n.context_tags: n.anomaly_score |= SCORE_TLS_SNI

        if n.mount_ops and "MOUNT_OP" not in n.context_tags:
            n.context_tags.append("MOUNT_OP")
        if "MOUNT_OP" in n.context_tags: n.anomaly_score |= SCORE_MOUNT_OP

        if n.pivot_roots and "PIVOT_ROOT" not in n.context_tags:
            n.context_tags.append("PIVOT_ROOT")
        if "PIVOT_ROOT" in n.context_tags: n.anomaly_score |= SCORE_PIVOT_ROOT

        # [C-170] Marcas escritas por extenso, como as demais: o teste do
        # contrato procura quem produz cada rotulo desenhavel.
        if n.time_changes and "TIME_CHANGE" not in n.context_tags:
            n.context_tags.append("TIME_CHANGE")
        if "TIME_CHANGE" in n.context_tags: n.anomaly_score |= SCORE_TIME_CHANGE

        if n.truncations and "FILE_TRUNCATED" not in n.context_tags:
            n.context_tags.append("FILE_TRUNCATED")
        if "FILE_TRUNCATED" in n.context_tags: n.anomaly_score |= SCORE_FILE_TRUNCATED

        if n.special_files and "SPECIAL_FILE" not in n.context_tags:
            n.context_tags.append("SPECIAL_FILE")
        if "SPECIAL_FILE" in n.context_tags: n.anomaly_score |= SCORE_SPECIAL_FILE

        # [F-436] Marcas por extenso, como as demais.
        if n.execveat_calls and "EXECVEAT" not in n.context_tags:
            n.context_tags.append("EXECVEAT")
        if "EXECVEAT" in n.context_tags: n.anomaly_score |= SCORE_EXECVEAT

        if n.setid_changes and "SETID_BIT" not in n.context_tags:
            n.context_tags.append("SETID_BIT")
        if "SETID_BIT" in n.context_tags: n.anomaly_score |= SCORE_SETID_BIT

        if n.kernel_primitives and "KERNEL_PRIMITIVE" not in n.context_tags:
            n.context_tags.append("KERNEL_PRIMITIVE")
        if "KERNEL_PRIMITIVE" in n.context_tags: n.anomaly_score |= SCORE_KERNEL_PRIMITIVE

    def aggregate_stats(self):
        """Bubble up stats AND BADGES using Recursive DFS."""

        # [FIX item1] Identify kernel threads: PID 2 (kthreadd) and its whole
        # subtree. TCP drop/retransmit events fired in softirq context get
        # charged to the running kernel thread (ksoftirqd, kthreadd), not to the
        # socket owner. Those are false-positive NET ERR alerts, so kernel
        # threads are excluded from NET ERR (badge, score and tree aggregation).
        # User processes always descend from PID 1, so this set is exact.
        kthread_children = {}
        for _pid, _n in self.nodes.items():
            kthread_children.setdefault(int(_n.ppid), []).append(_pid)
        self.kernel_pids = set()
        if 2 in self.nodes:
            _stack = [2]
            while _stack:
                _kp = _stack.pop()
                if _kp in self.kernel_pids:
                    continue
                self.kernel_pids.add(_kp)
                _stack.extend(kthread_children.get(_kp, []))

        for n in self.nodes.values():
            n.anomaly_score = 0

            if "UNSAFE" in n.context_tags: n.anomaly_score += SCORE_UNSAFE_LIB
            if "MINER" in n.context_tags or "GPU" in n.context_tags:
                n.anomaly_score |= SCORE_GPU
            if "EDR/AV" in n.context_tags: n.anomaly_score += SCORE_INSPECTOR
            if "NET_TOOL" in n.context_tags: n.anomaly_score += SCORE_NET_TOOL
            if "DELETED" in n.context_tags: n.anomaly_score += SCORE_DELETED
            if unsafe_path_in_cmdline(n.cmd): n.anomaly_score += SCORE_MALWARE

            self._apply_probe_signals(n)

            if n.pid not in self.kernel_pids and (n.tcp_retrans > 0 or n.tcp_drops > 0):
                n.tags_accumulated = set(n.context_tags)
                n.tags_accumulated.add("NET ERR")
                n.anomaly_score += SCORE_NET_ISSUE
            else:
                n.tags_accumulated = set(n.context_tags)
                # [FIX item1] Drop any pre-existing NET ERR tag on kernel threads
                # (set upstream by the collector) so it does not linger in the
                # filter or bubble up to kthreadd.
                if n.pid in self.kernel_pids:
                    n.tags_accumulated.discard("NET ERR")

            if n.state == 'Z' or "<defunct>" in n.cmd:
                n.anomaly_score |= SCORE_ZOMBIE
                if "ZOMBIE" not in n.tags_accumulated: n.tags_accumulated.add("ZOMBIE")
                # [F-424] A agregacao roda duas vezes por captura (motor e
                # agente); sem conferir, a linha saia em dobro no relatorio.
                motivo = f"Process is ZOMBIE/DEFUNCT. Parent: {n.ppid}"
                if motivo not in n.detection_reasons:
                    n.detection_reasons.append(motivo)

            # [v0.70] EDR Horizontal (Propagate)
            if "EDR-WAIT" in n.context_tags:
                n.tags_accumulated.add("EDR-WAIT")
                n.tags_accumulated.add("🧊")

            n.tree_has_alert = (n.anomaly_score > 0)
            n.tree_max_score = n.anomaly_score

        children_map = {}
        for pid, node in self.nodes.items():
            if node.ppid not in children_map: children_map[node.ppid] = []
            children_map[node.ppid].append(pid)

        all_pids = set(self.nodes.keys())
        roots = [pid for pid in all_pids if self.nodes[pid].ppid not in all_pids]

        for root_pid in roots:
            if root_pid != 1 and root_pid != 2:
                if 1 in self.nodes:
                    if 1 not in children_map: children_map[1] = []
                    if root_pid not in children_map[1]:
                        children_map[1].append(root_pid)

        visited = set()

        def accumulate_recursive(pid):
            if pid in visited: return self.nodes[pid]
            visited.add(pid)
            node = self.nodes[pid]

            node.tree_read = node.read_bytes_delta
            node.tree_write = node.write_bytes_delta
            node.tree_read_delta = node.read_bytes_delta
            node.tree_write_delta = node.write_bytes_delta
            node.tree_net_tx = node.net_tx_bytes
            node.tree_net_rx = node.net_rx_bytes
            node.tree_io_latency = node.io_latency_tot
            # [FIX item1] Kernel threads do not own sockets; drop their softirq-
            # attributed TCP counters so they neither alert nor bubble up.
            if node.pid in self.kernel_pids:
                node.tree_tcp_drops = 0
                node.tree_tcp_retrans = 0
            else:
                node.tree_tcp_drops = node.tcp_drops
                node.tree_tcp_retrans = node.tcp_retrans

            if pid == 1 and hasattr(self, 'immutable_alert') and self.immutable_alert:
                for alert in self.immutable_alert:
                    node.detection_reasons.append(f"Filesystem Anomaly: {alert} [+{SCORE_IMMUTABLE}]")
                    node.anomaly_score |= SCORE_IMMUTABLE
                    node.tags_accumulated.add("UNSAFE")
                _atualiza_alerta_da_arvore(node)

            if pid in children_map:
                for child_pid in children_map[pid]:
                    if child_pid in self.nodes:
                        child = accumulate_recursive(child_pid)

                        node.tree_read += child.tree_read
                        node.tree_write += child.tree_write
                        node.tree_read_delta += child.tree_read_delta
                        node.tree_write_delta += child.tree_write_delta
                        node.tree_net_tx += child.tree_net_tx
                        node.tree_net_rx += child.tree_net_rx
                        node.tree_io_latency += child.tree_io_latency
                        node.tree_tcp_drops += child.tree_tcp_drops
                        node.tree_tcp_retrans += child.tree_tcp_retrans

                        if child.state == 'Z':
                            node.anomaly_score |= SCORE_ZOMBIE
                            if "ZOMBIE_PARENT" not in node.tags_accumulated:
                                node.tags_accumulated.add("WARN")
                            _atualiza_alerta_da_arvore(node)

                        if child.tree_max_score > node.tree_max_score:
                            node.tree_max_score = child.tree_max_score
                        if child.tree_has_alert:
                            node.tree_has_alert = True

                        for tag in child.tags_accumulated:
                            if tag in TAGS_QUE_SOBEM_NA_ARVORE or "WARN" in tag:
                                node.tags_accumulated.add(tag)
            return node

        if 1 in self.nodes: accumulate_recursive(1)
        if 2 in self.nodes: accumulate_recursive(2)
        for r in roots:
            accumulate_recursive(r)

        for n in self.nodes.values():
            n.context_tags = list(n.tags_accumulated)

    def to_json(self):
        serialized_nodes = {}
        for pid, node in self.nodes.items():
            d = vars(node).copy()
            if 'tags_accumulated' in d: del d['tags_accumulated']
            d.pop('_exec_caminho', None)    # interno do motor, nao vai na captura
            if isinstance(d.get('open_files'), set): d['open_files'] = list(d['open_files'])
            if isinstance(d.get('connections'), set): d['connections'] = list(d['connections'])
            if 'network_drops_details' not in d: d['network_drops_details'] = []
            if 'detection_reasons' not in d: d['detection_reasons'] = []
            if 'cgroups' not in d: d['cgroups'] = []
            serialized_nodes[pid] = d
        return serialized_nodes
