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
#              - FEAT: Horizontal EDR Detection (Wchan check) -> EDR-WAIT badge
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import collections
import os
import pwd
import grp
import ctypes
import struct
import glob
import re
import time
# import sys
import subprocess
import shutil
from datetime import datetime, timedelta

from src.collectors.md5_do_executavel import MD5DosExecutaveis, NAO_CALCULADO
from src.collectors.medidas_da_janela import espera_por_inspecao
from src.collectors.packages import exe_apagado
from src.collectors.tetos_da_captura import MAX_COMANDO, Tetos
from src.core import badges as badges_reg
from src.core.temp_exec import (CORTE, NAO_LIDO, PASTAS_TEMPORARIAS, VIA_ABERTO, VIA_LINHA, VIA_PASTA_DO_PAI, Abertos,
                                e_script_de_instalacao, interpreta, le_linha_cortada, programa_dos_abertos,
                                programa_em_pasta_temporaria, usa_a_pasta_atual)

# ------------------------------------------------------------------------------
# CONSTANTS: BITMASK SCORING
# ------------------------------------------------------------------------------
SCORE_UNSAFE_LIB = 1
CLOCK_BOOTTIME = 7                  # of linux/time.h: Python only has the name from 3.7 on
MAX_MOTIVOS_DE_BIBLIOTECA = 20      # reasons kept one by one; above it, the total
SCORE_MALWARE = 2
SCORE_NET_TOOL = 4
SCORE_DELETED = 8
SCORE_INSPECTOR = 16
SCORE_GPU = 32
SCORE_NET_ISSUE = 64
SCORE_ZOMBIE = 128
# fanotify classes that make the kernel wait for the inspector decision
# (FAN_CLASS_CONTENT | FAN_CLASS_PRE_CONTENT, uapi/linux/fanotify.h).
FAN_CLASSES_QUE_BLOQUEIAM = 0x4 | 0x8
SCORE_IMMUTABLE = 256

# [F-201] Signals of the 18 new eBPF probes of 2026-08-17. Two of them (IPv6
# connection and process exit) do not go here: they are rendering data, not
# an indication of anything by themselves, and each one already has its own place in the report
# (existing connection list, and process exit status).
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

# [Lote 2] Signals of the probes of 2026-08-19. SNI completes the "with whom" where DNS
# does not reach (cache, fixed IP, DoH); mount and pivot_root complete setns/unshare
# in a container escape, which is the step after the namespace switch.
SCORE_TLS_SNI = 4194304
SCORE_MOUNT_OP = 8388608
SCORE_PIVOT_ROOT = 16777216
SCORE_TIME_CHANGE = 33554432
SCORE_FILE_TRUNCATED = 67108864
SCORE_SPECIAL_FILE = 134217728
# [F-436] Probes of 2026-12-01, identical in both engines.
SCORE_EXECVEAT = 268435456
SCORE_SETID_BIT = 536870912
SCORE_KERNEL_PRIMITIVE = 1073741824
# [F-820] A child created in a new namespace: whoever calls clone() stays where it was.
SCORE_NS_CHILD = 2147483648

# Folders from which a legitimate binary is normally NOT executed.
UNSAFE_EXEC_PREFIXES = PASTAS_TEMPORARIAS

# Which badges "rise" from the subtree to the parent process (the ancestor
# shows the worst signal of any descendant, not only its own). There used to be
# a THIRD hand-written tag list here (the first is the badge tag_map, the
# second was the filter bar, both unified in src/core/badges.py
# in the same session) and it was never updated: DELETED and IMMUTABLE were
# already left out before F-201, and the 13 new F-201 signals repeated the
# same mistake. The effect is visible at the tree root (PID 1): the maximum score of the
# subtree showed correctly (it does not depend on this list), but the BADGE that
# explains that score vanished, because "the number rises, the icon that
# names it does not" is exactly the kind of silent loss D-028 forbids.
# NET ERR, NEW, WARN and the loose EDR-WAIT icon are not keys of
# TAG_MAP (they have their own rendering in _render_badges), and so they come
# in here separately.
TAGS_QUE_SOBEM_NA_ARVORE = frozenset(badges_reg.TAG_MAP.keys()) | {
    "NET ERR", "NEW", "WARN", "🧊"}


def unsafe_path_in_cmdline(cmdline):
    """
    Path of a temporary folder that the command line EXECUTES, or None.

    Looking only at the start of the line, or only at /proc/PID/exe, lets the
    simplest evasion there is go by: running the payload through an interpreter.
    In "/bin/bash /dev/shm/miner.sh" the executable is bash and the line starts with
    /bin/bash, but the code that runs is in /dev/shm.

    [F-485] A path that is only an argument ("rm -rf /tmp/x") does not count.
    """
    return programa_em_pasta_temporaria(cmdline)


def _execucao_insegura(node):
    """The temporary folder path a process runs from: its executable or its script."""
    exe = getattr(node, "exe_path", None) or ""
    if exe.startswith(UNSAFE_EXEC_PREFIXES):
        return exe
    guarda = getattr(node, "guarda_programa_temporario", None)
    if guarda is None:
        return unsafe_path_in_cmdline(node.cmd)
    guarda()
    return node.temp_program


def _pasta_atual(pid):
    """Current folder of a live process, or ""."""
    try:
        pasta = os.readlink("/proc/%d/cwd" % int(pid))
    except (OSError, TypeError, ValueError):
        return ""
    return pasta if pasta.startswith("/") else ""


def _confere_com_o_inicio(inteira, vista):
    """[F-892] Whether the line of /proc has, in the same order, every piece the kernel gave at the execution."""
    posicao = 0
    for pedaco in vista.split():
        if pedaco == NAO_LIDO:
            continue
        pedaco = pedaco[:-len(CORTE)] if pedaco.endswith(CORTE) else pedaco
        achado = inteira.find(pedaco, posicao)
        if achado < 0:
            return False
        posicao = achado + len(pedaco)
    return True


def _pontua_pasta_temporaria(node, pai):
    """
    Signals of temporary folder of a process: (execution, library).

    [F-485] One fact, one signal: running from /tmp no longer adds the library
    signal, which made every case Critical. An installation script started by the
    package manager (/var/tmp/rpm-tmp.*) loses the mark.
    """
    caminho = _execucao_insegura(node)
    if caminho and e_script_de_instalacao(
            caminho, getattr(pai, "exe_path", None), getattr(pai, "uid", None), getattr(pai, "open_files", None)):
        node.detection_reasons = [r for r in node.detection_reasons
                                  if not r.startswith("Executed from unsafe path")]
        if not _tem_biblioteca_insegura(node) and "UNSAFE" in node.context_tags:
            node.context_tags.remove("UNSAFE")
        caminho = None
    elif caminho and "UNSAFE" not in node.context_tags:
        node.context_tags.append("UNSAFE")
    biblioteca = "UNSAFE" in node.context_tags and (
        not caminho or _tem_biblioteca_insegura(node))
    return bool(caminho), biblioteca


def _tem_biblioteca_insegura(node):
    return any(r.startswith("Unsafe Library Path") for r in node.detection_reasons)


# Get System Clock Ticks (usually 100) for uptime calc
try:
    CLK_TCK = os.sysconf(os.sysconf_names['SC_CLK_TCK'])
except (OSError, ValueError, KeyError, AttributeError):
    CLK_TCK = 100


# ------------------------------------------------------------------------------
# HELPER FUNCTIONS
# ------------------------------------------------------------------------------
# [F-583] Names of users and groups kept while a capture runs, None outside it: with the
# accounts in a directory service, each question may go to the network. A number without a
# name is asked again after 1 s, because the account may be created during the capture.
_NOMES = {"vistos": None}
_EXECUTAVEIS = MD5DosExecutaveis()
_TETOS = {"atual": Tetos([])}      # replaced at each capture (comecar_captura)


def _nome_guardado(tipo, numero, perguntar):
    vistos = _NOMES["vistos"]
    if vistos is not None:
        nome, quando = vistos.get((tipo, numero), (None, 0))
        if quando is None or time.monotonic() - quando < 1.0:
            return nome
    try:
        nome, quando = perguntar(numero)[0], None
    except (KeyError, TypeError, ValueError, OverflowError):
        nome, quando = str(numero), time.monotonic()
    if vistos is not None:
        vistos[(tipo, numero)] = (nome, quando)
    return nome


def get_username(uid):
    """Resolves UID to Username."""
    if uid == 4294967295 or uid == -1: return "unset"
    return _nome_guardado("u", uid, pwd.getpwuid)


def get_groupname(gid):
    """Resolves GID to the group name, or the number."""
    return _nome_guardado("g", gid, grp.getgrgid)


def comecar_captura():
    """New window: the limits per user start again and the names are asked again."""
    _EXECUTAVEIS.nova_captura()
    _TETOS["atual"] = Tetos()
    _NOMES["vistos"] = {}


def encerrar_captura():
    """The names are not kept from one capture to the next."""
    _NOMES["vistos"] = None


def tetos():
    """Limits per user of the capture in progress (tetos_da_captura.py)."""
    return _TETOS["atual"]


def _eh_sessao_ssh(cmd):
    """
    [F-206] Whether the command line is of an SSH SESSION, incoming or outgoing.

    Single source of the decision: the badge (two tree builds) and the process
    detail read this. Until 2026-10-09 there were three copies, two lighting up on
    `"ssh" in cmd` and the detail on `"sshd" in cmd`: for
    `/usr/bin/ssh-agent /usr/bin/gpg-agent ...` the badge lit up and the detail
    said SSH:No. And the substring matched any line that MENTIONED ssh, like a
    login alert curl with "Servico: sshd" in its text, measured on .161.

    Forms measured in the lab (OpenSSH of Leap 15.6 and SLES 15 SP6):
      - "sshd: root [priv]", "sshd: root@pts/0", "sshd: root@notty": session;
      - "sshd: /usr/sbin/sshd -D [listener] ...": the listening service, NOT;
      - argv[0] "ssh" (client): outgoing connection, yes;
      - ssh-agent, ssh-keygen, sshfs, sftp-server: not a session.

    PARAMETER cmd: process command line, arguments separated by spaces.
    """
    texto = (cmd or "").strip()
    if not texto:
        return False
    if texto.startswith("sshd:"):
        return "[listener]" not in texto
    return texto.split(None, 1)[0].rpartition("/")[2] == "ssh"


def _eh_sudo(cmd):
    """
    [F-256] Whether the process is sudo (or sudoedit, sudo-rs), by argv[0].

    The badge lit up for "sudo" anywhere in the line: it matched sudoers,
    pseudo and any text that mentioned sudo. Same fix as SSH (F-206):
    a single rule, read by the badge and by the detail.
    """
    texto = (cmd or "").strip()
    if not texto:
        return False
    return texto.split(None, 1)[0].rpartition("/")[2] in ("sudo", "sudoedit", "sudo-rs")


# [C-166] Format of the container ID in the cgroup line, not a substring.
# Measured on .161 on 2026-10-09 (cgroup v2, Docker 28.5.1, Podman 4.9.5):
#   Docker container : 0::/system.slice/docker-<64 hex>.scope
#   Podman container : 0::/machine.slice/libpod-<64 hex>.scope
#   HOST dockerd/containerd : 0::/system.slice/docker.service
#   HOST conmon      : 0::/machine.slice/libpod-conmon-<64 hex>.scope
# By substring the last two became containers (ids "service" and
# "conmon2026ed"). "/docker/<64 hex>" covers cgroup v1.
_CGROUP_DOCKER = re.compile(r"/docker[-/]([0-9a-f]{64})(?:\.scope)?(?:/|$)")
_CGROUP_LIBPOD = re.compile(r"/libpod-([0-9a-f]{64})\.scope(?:/|$)")
# [F-535] Kubernetes: the container id is the last part of the path, after the pod
# (systemd driver: .../kubepods-besteffort-pod<uid>.slice/cri-containerd-<64 hex>.scope;
# cgroupfs driver: /kubepods/besteffort/pod<uid>/<64 hex>). crio-conmon-<64 hex> is the
# monitor of CRI-O, a process of the host, as libpod-conmon.
_CGROUP_K8S = re.compile(r"kubepods.*/(?:cri-containerd-|crio-)?([0-9a-f]{64})(?:\.scope)?(?:/|$)")
_CGROUP_K8S_POD = re.compile(r"kubepods.*[-/]pod([0-9a-f][0-9a-f_-]{7,})")


_CGROUP_DE_USUARIO = re.compile(r"/user@\d+\.service/")


def _tem_montagens_proprias(pid):
    """True when the process is in a mount namespace other than the one of PID 1, as in every container."""
    try:
        return os.readlink("/proc/%s/ns/mnt" % pid) != os.readlink("/proc/1/ns/mnt")
    except OSError:
        return False


def _get_container_info(pid):
    """Parses cgroup to find Docker/K8s/Podman IDs."""
    c_id, c_type = None, "host"
    try:
        with open(f"/proc/{pid}/cgroup", "r", encoding="utf-8", errors="backslashreplace", newline="\n") as f:
            for line in f:
                line = line.strip()
                # [F-616] Below user@<uid>.service the user names the groups: the name alone
                # made a container of any process.
                if _CGROUP_DE_USUARIO.search(line) and not _tem_montagens_proprias(pid):
                    continue
                m = _CGROUP_DOCKER.search(line)
                if m:
                    c_id = m.group(1)[:12]
                    c_type = "docker"
                    break
                elif "kubepods" in line and "/crio-conmon-" not in line:
                    m, pod = _CGROUP_K8S.search(line), _CGROUP_K8S_POD.search(line)
                    if m or pod:
                        # Container not named by the runtime: the pod, said as such.
                        c_type = "k8s"
                        c_id = m.group(1)[:12] if m else "pod-" + pod.group(1)[:8]
                        break
                elif _CGROUP_LIBPOD.search(line):
                    c_type = "podman"
                    c_id = _CGROUP_LIBPOD.search(line).group(1)[:12]
                    break
    except Exception: pass
    return c_id, c_type


def conteiner_deste_processo():
    """
    [AUD-262] Container id of the running agent, or None on the host.

    Read by the same function as every process of the capture, so both ids are
    comparable, and from the agent itself: a command line can be written by anyone.
    """
    return _get_container_info("self")[0]


def _get_raw_cgroups(pid):
    """Reads all cgroup entries for detail display."""
    cgroups = []
    try:
        with open(f"/proc/{pid}/cgroup", "r", encoding="utf-8", errors="backslashreplace", newline="\n") as f:
            for line in f:
                cgroups.append(line.strip())
    except Exception: pass
    return cgroups


def _read_maps(pid):
    """
    Scans /proc/PID/maps to find loaded libraries.

    [F-498] Under /dev only /dev/shm counts (/run/shm on older systems), and only
    when mapped as executable:
    that is code. Shared memory of databases and browsers lives there as data.
    """
    libs = set()
    try:
        with open(f"/proc/{pid}/maps", "r", errors="replace", newline="\n") as f:
            for line in f:
                parts = line.split()
                if len(parts) > 5:
                    path = parts[5]
                    if path.startswith(("/dev/shm/", "/run/shm/")):
                        if "x" in parts[1]:
                            libs.add(path)
                    elif path.startswith("/") and not path.startswith(("/dev", "[", "/sys", "/proc")):
                        libs.add(path)
    except Exception: pass
    return list(libs)


def _read_security_context(pid):
    """Reads SELinux/AppArmor context."""
    try:
        with open(f"/proc/{pid}/attr/current", "r", encoding="utf-8", errors="backslashreplace", newline="\n") as f:
            return f.read().strip().replace('\x00', '')
    except (OSError, UnicodeDecodeError):
        return "unconfined"


def _check_fanotify(pid, descritores=None):
    """
    Parses /proc/PID/fdinfo to find Fanotify flags.

    PARAMETER descritores: numbers of the descriptors whose link names fanotify, already found
        by _ler_descritores. Opening the fdinfo of every descriptor took 1.9 s in a process
        with 100,000 of them. None: looks in all.
    """
    try:
        fd_dir = f"/proc/{pid}/fdinfo"
        if not os.path.exists(fd_dir): return False

        inspector_details = {"found": False, "mode": "Unknown", "flags": ""}

        for fd_file in os.listdir(fd_dir) if descritores is None else descritores:
            try:
                with open(os.path.join(fd_dir, fd_file), "r", errors="replace") as f:
                    content = f.read()
                    if "fanotify" in content:
                        inspector_details["found"] = True
                        match = re.search(r"fanotify flags:([0-9a-fA-F]+)", content)
                        if match:
                            hex_flags = int(match.group(1), 16)
                            inspector_details["flags"] = hex(hex_flags)
                            # Only the content CLASS blocks (fanotify_init(2):
                            # FAN_CLASS_CONTENT 0x4, FAN_CLASS_PRE_CONTENT 0x8).
                            # Until 2026-11-23 any bit set, including
                            # FAN_CLOEXEC (0x1) and FAN_NONBLOCK (0x2), became
                            # "SYNC" (AUD-018B).
                            if hex_flags & FAN_CLASSES_QUE_BLOQUEIAM:
                                inspector_details["mode"] = "SYNC (Blocking Inspection)"
                            else:
                                inspector_details["mode"] = "ASYNC (Log Only)"
                        return inspector_details
            except Exception: continue
    except Exception: pass
    return False


def _check_wchan(pid):
    """
    [v0.70 NEW] Checks /proc/pid/wchan for EDR/AV latency.
    Returns: True if blocked by security tool.
    """
    try:
        with open(f"/proc/{pid}/wchan", "r", errors="replace") as f:
            wchan = f.read().strip()
            # [F-664] Not the function where the inspector itself sleeps waiting for work.
            if espera_por_inspecao(wchan):
                return True, wchan
    except (OSError, UnicodeDecodeError):
        pass
    return False, ""


def _ler_descritores(pid, uid=0):
    """
    (names, inspectors) of /proc/PID/fd: what is open, sockets and pipes included, in the
    order of the descriptors, and the numbers of the ones that are of fanotify.
    """
    nomes, inspetores = collections.OrderedDict(), []
    try:
        fd_dir = f"/proc/{pid}/fd"
        abertos = os.listdir(fd_dir)
        for fd in abertos[:tetos().descritores(uid, len(abertos))]:
            try:
                path = os.readlink(os.path.join(fd_dir, fd))
            except OSError:
                continue
            nomes[path] = True
            if path.startswith("anon_inode:") and "fanotify" in path:
                inspetores.append(fd)
    except OSError:
        pass
    return list(nomes), inspetores


def _check_immutable_path(path):
    """Checks if a directory has immutable (i) or append-only (a) attributes."""
    if not shutil.which("lsattr"): return False
    proc = None
    try:
        cmd = ["lsattr", "-d", path]
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                universal_newlines=True, errors="backslashreplace")
        out, _ = proc.communicate(timeout=0.5)
        if out:
            attrs = out.split()[0]
            if 'i' in attrs or 'a' in attrs:
                return attrs
    except Exception:
        # On timeout lsattr stayed alive, and then a zombie: kill and
        # reap (AUD-018B).
        _encerra(proc)
    return False


def _encerra(proc):
    """Kills and reaps a subprocess that timed out (no zombie)."""
    if proc is None:
        return
    try:
        proc.kill()
        proc.wait(timeout=1)
    except Exception:
        pass


# [F-571] Ceilings of the search for immutable files, far above what a common host has:
# 15 thousand files took 0.1 to 1 second, measured on 2026-12-29 on nine hosts. Until then
# they were 50 thousand files, 2.5 seconds and 20 findings, and nothing said when one cut.
IMUTAVEIS_ACHADOS = 200
IMUTAVEIS_ARQUIVOS = 1000000
IMUTAVEIS_SEGUNDOS = 20.0
MAX_PASTAS_ESPERANDO = 20000     # [F-576] folders of common users waiting to be read
MOTIVO_IMUTAVEIS_PASTAS = "%s pastas de usuario comum sem ler: a fila de pastas chegou ao limite"
MOTIVO_IMUTAVEIS_TEMPO = "a busca de arquivos imutaveis parou no limite de %s segundos"
MOTIVO_IMUTAVEIS_ARQUIVOS = "a busca de arquivos imutaveis parou no limite de %s arquivos"
MOTIVO_IMUTAVEIS_ACHADOS = "a busca de arquivos imutaveis parou no limite de %s achados"
MOTIVO_SEM_LSATTR = "arquivos imutaveis nao conferidos: o host nao tem o %s"
MOTIVO_LSATTR_CALADO = "%s arquivo(s) sem resposta do lsattr"


def _immutable_files_in(dirs, cap=IMUTAVEIS_ACHADOS, max_scan=IMUTAVEIS_ARQUIVOS, budget_s=IMUTAVEIS_SEGUNDOS,
                        limites=None):
    """
    Immutable files now. The result used to be reused for 30 s (AUD-018B), so the end
    of a capture repeated the list of its start, or of the capture before it, and a file
    marked in between was missed (F-541). One statx per file made the reuse needless.
    """
    return _varrer_imutaveis(dirs, cap, max_scan, budget_s, limites)


_FS_REMOTOS = ("nfs", "nfs4", "cifs", "smb3", "smbfs", "9p", "ceph", "glusterfs",
               "sshfs", "afs", "lustre", "gpfs", "davfs")
_CACHE_MONTAGENS = {"quando": 0.0, "pontos": ()}


def _montagens_remotas(validade=30.0, caminho="/proc/self/mountinfo"):
    """
    Network or FUSE mount points, read from /proc/self/mountinfo and
    reused for 30 s. An os.stat on one of them, with the server down,
    can block the whole capture (AUD-018B).
    """
    agora = time.monotonic()
    if agora - _CACHE_MONTAGENS["quando"] < validade:
        return _CACHE_MONTAGENS["pontos"]
    pontos = _ler_montagens_remotas(caminho)
    _CACHE_MONTAGENS.update(quando=agora, pontos=pontos)
    return pontos


def _ler_montagens_remotas(caminho):
    pontos = []
    try:
        # [F-828] The kernel escapes only space, tab, line feed and backslash: any other separator
        # is part of the name of a folder, which a common user chooses in a FUSE mount.
        with open(caminho, errors="surrogateescape", newline="\n") as arq:
            for linha in arq:
                antes, _sep, depois = linha.partition(" - ")
                campos, tipo = antes.split(" "), depois.split(" ")[0]
                if len(campos) > 4 and (tipo in _FS_REMOTOS or tipo.startswith("fuse")):
                    pontos.append(campos[4].replace("\\040", " "))
    except OSError:
        pass
    pontos.sort(key=len, reverse=True)
    return tuple(pontos)


def _ponto_remoto(caminho, pontos=None):
    """The network or FUSE mount the path sits under, or None."""
    for ponto in (_montagens_remotas() if pontos is None else pontos):
        if ponto != "/" and (caminho == ponto or caminho.startswith(ponto + "/")):
            return ponto
    return None


def _raiz_do_processo(pid, ns_diff):
    """
    [F-671] (folder through which the files of the process are read, network mounts seen by it).

    A path opened in a container is another file on the host. ("", None) for a process in the
    mount namespace of the host.
    """
    if "mnt" not in (ns_diff or ()):
        return "", None
    return "/proc/%d/root" % pid, _ler_montagens_remotas("/proc/%d/mountinfo" % pid)


def _em_montagem_remota(caminho, pontos=None):
    """The path sits under a network or FUSE mount."""
    return _ponto_remoto(caminho, pontos) is not None


# statx(2): number of the call by architecture, and the two attributes looked for.
_STATX = {"x86_64": 332, "aarch64": 291, "ppc64le": 383, "s390x": 379}
_STATX_IMUTAVEL_OU_ANEXAR = 0x10 | 0x20
_LIBC = []


def _sem_atributo(caminho):
    """
    [F-540] True when the kernel says the file is neither immutable nor append-only.

    One call, without opening the file: thousands of files fit in the time a few
    hundred lsattr took. False when it is marked or when there is no answer (old
    kernel, filesystem that does not report the attributes): then lsattr decides.
    """
    numero = _STATX.get(os.uname().machine)
    if numero is None:
        return False
    if not _LIBC:
        _LIBC.append(ctypes.CDLL(None, use_errno=True))
    resposta = ctypes.create_string_buffer(256)
    # AT_FDCWD; AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT | AT_STATX_DONT_SYNC
    if _LIBC[0].syscall(numero, -100, os.fsencode(caminho), 0x100 | 0x800 | 0x4000, 0, resposta) != 0:
        return False
    atributos, conhecidos = (struct.unpack_from("=Q", resposta, 8)[0], struct.unpack_from("=Q", resposta, 56)[0])
    return (conhecidos & _STATX_IMUTAVEL_OU_ANEXAR == _STATX_IMUTAVEL_OU_ANEXAR
            and not atributos & _STATX_IMUTAVEL_OU_ANEXAR)


def _varrer_imutaveis(dirs, cap=IMUTAVEIS_ACHADOS, max_scan=IMUTAVEIS_ARQUIVOS, budget_s=IMUTAVEIS_SEGUNDOS,
                      limites=None):
    """
    Immutable (i) or append-only (a) files INSIDE the writable folders.

    The earlier check looked only at the attribute of the folder ITSELF (`lsattr -d`),
    and so it missed the most common and most relevant case: a FILE made
    immutable inside a writable folder. It is a current anti-removal technique:
    the artifact cannot be deleted by normal means, not even by root, without first
    removing the attribute. It was what the test scenario planted
    (`/tmp/chaos_artifacts/immutable.dat`) and it went unnoticed.

    MOST RECENT FIRST: an anti-removal artifact was just created, so the
    walk visits each folder in decreasing modification order. That way the
    freshly marked file is checked at the start, and detection does not depend on how many
    OLD files fill /tmp nor on the arbitrary os.walk order. It was the failure
    the chaos certification caught: with ~17 thousand files in /tmp the artifact
    (planted seconds before) was left for the end of the scan and the time budget ran
    out before reaching it, on one host, while on another with a lean /tmp it was
    detected. Sorting by recency, the artifact comes first on both.

    FOLDERS OF ROOT BEFORE THE OTHERS [F-571]: only root can set the attribute, and a common
    user who keeps creating files would otherwise use up the ceilings first.

    PARAMETER limites: list that receives (template, parts) of each ceiling that cut the search.
    """
    limites = [] if limites is None else limites
    if not shutil.which("lsattr"):
        limites.append((MOTIVO_SEM_LSATTR, ["lsattr"]))
        return []

    # [F-648] Each folder has its share of the ceilings, and what one does not use goes to
    # the next: a full /tmp used up the time and the files of /dev/shm and /var/tmp.
    deadline, max_files = [0.0], [0]
    achados = []
    escaneados, calados, pastas_fora = [0], [0], [0]

    def _checar(caminho):
        """
        lsattr on a SINGLE file, with its own timeout.

        Per file, not in a batch, on purpose. An lsattr on a file under
        heavy I/O (measured: the 5MB io_test.dat rewritten with fsync in a loop makes
        the batch lsattr take ~50s) BLOCKS. In a batch, that single slow file
        exceeds the timeout and takes with it the RESULT of the artifact that was in the
        same batch. Isolated, the slow file costs only its own timeout and does not
        contaminate the finding. It was the root cause the chaos certification revealed.
        """
        proc = None
        try:
            proc = subprocess.Popen(
                ["lsattr", "-d", caminho],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            out, _ = proc.communicate(timeout=1)
        except Exception:
            _encerra(proc)
            calados[0] += 1
            return
        # Only the attributes come from the output, and only from the first line: whoever creates the
        # file chooses the name, which may have a line break and text like the output of lsattr.
        partes = (out or b"").split(b"\n", 1)[0].split(None, 1)
        attrs = partes[0].decode("ascii", "replace") if len(partes) == 2 else ""
        if 'i' in attrs or 'a' in attrs:
            achados.append("%s (%s)" % (os.fsencode(caminho).decode("utf-8", "backslashreplace"), attrs))

    def _ordem(entrada):
        """Folders of root first, then the most recently changed."""
        try:
            st = entrada.stat(follow_symlinks=False)
            return (0 if getattr(st, "st_uid", 0) == 0 else 1, -st.st_mtime)
        except OSError:
            return (2, 0)

    def _mais_uma(esperando, subdirs, entrada):
        """[F-576] Keeps a folder to visit; those a common user creates have a ceiling, for the memory."""
        ordem = _ordem(entrada)
        if ordem[0] and esperando + len(subdirs) >= MAX_PASTAS_ESPERANDO:
            pastas_fora[0] += 1
        else:
            subdirs.append((ordem, entrada.path))

    def _limite():
        """The ceiling that stops the search now, or None."""
        if len(achados) >= cap:
            return (MOTIVO_IMUTAVEIS_ACHADOS, [cap])
        if escaneados[0] >= max_files[0]:
            return (MOTIVO_IMUTAVEIS_ARQUIVOS, [max_scan])
        if time.time() > deadline[0]:
            return (MOTIVO_IMUTAVEIS_TEMPO, ["%g" % budget_s])
        return None

    def _varrer(raiz):
        """
        Subfolders are visited by _ordem (the freshly planted artifact first), so
        detection does not depend on how many old files fill /tmp. Files are checked one
        by one. Returns the ceiling that stopped it, or None.

        Only REGULAR files count: immutability does not apply to a socket or
        FIFO, and lsattr on a socket BLOCKS until the timeout.
        """
        pilha = [raiz]
        while pilha:
            if time.time() > deadline[0]:
                return _limite()
            try:
                entradas = os.scandir(pilha.pop())
            except OSError:
                continue
            subdirs = []
            for e in entradas:
                try:
                    if e.is_symlink():
                        continue
                    if e.is_dir(follow_symlinks=False):
                        if time.time() > deadline[0]:
                            return _limite()
                        _mais_uma(len(pilha), subdirs, e)
                        continue
                    if not e.is_file(follow_symlinks=False):
                        continue
                except OSError:
                    continue
                corte = _limite()
                if corte:
                    return corte
                if not _sem_atributo(e.path):
                    _checar(e.path)
                escaneados[0] += 1
            subdirs.sort()
            pilha.extend(sd for _o, sd in reversed(subdirs))
        return None

    fim, pastas = time.time() + budget_s, [d for d in dirs if os.path.isdir(d)]
    for i, d in enumerate(pastas):
        agora = time.time()
        deadline[0] = agora + (fim - agora) / float(len(pastas) - i)
        max_files[0] = escaneados[0] + -(-(max_scan - escaneados[0]) // (len(pastas) - i))
        corte = _varrer(d)
        if corte and corte not in limites:
            limites.append(corte)
        if len(achados) >= cap:
            break
    if pastas_fora[0]:
        limites.append((MOTIVO_IMUTAVEIS_PASTAS, [pastas_fora[0]]))
    if calados[0]:
        limites.append((MOTIVO_LSATTR_CALADO, [calados[0]]))

    return achados[:cap]


def _get_udp_stats():
    """Reads global UDP OutDatagrams from /proc/net/snmp."""
    try:
        with open("/proc/net/snmp", "r", errors="replace") as f:
            for line in f:
                if line.startswith("Udp:"):
                    parts = line.split()
                    if parts[1].isdigit():
                        return int(parts[4])
    except Exception: pass
    return 0


def _format_duration(seconds):
    """Formats seconds into 14D 6h 35m."""
    # Integer division, not datetime(1,1,1) + timedelta: that added to a
    # date, and the day of month went back to 1 every 31 days (a 40-day process
    # showed 9), besides overflowing with a negative value (found on
    # 2026-11-20). A negative value comes from a clock set back: shows 0s.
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
    # [F-568] Fields with an initial value in which the agent writes None for "not read".
    # A field that is born None (env_risco, seguranca, ns_diff) already accepts it.
    NONE_E_NAO_LIDO = ("ns_lidos",)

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
        # [F-578] The same as start_epoch, or 0: what a server before 2.1.0 reads.
        self.start_time = 0

        # [v0.70] Time Metrics
        self.duration_str = ""
        self.start_ts_abs = ""
        # [C-155] Start instant measured by the kernel (boot time plus the starttime of
        # /proc/<pid>/stat), as epoch seconds; None when not read.
        self.start_epoch = None
        # [F-578] The starttime of /proc/<pid>/stat as the kernel gives it (clock ticks since
        # the boot). With the PID and the boot it says which process this is: it does not
        # change with the clock of the host, nor with the date of the folder /proc/<pid>,
        # which the kernel sets again when it drops its cache. None when not read.
        self.start_ticks = None
        # When the tool saw the process for the first time in this capture.
        self.first_seen = 0

        # Extended Context
        self.gpu_usage = False
        self.container_id = None
        self.container_type = "host"
        self.cgroups = []
        self.is_inspector = False
        self.inspector_data = None
        self.is_inspected = False
        self.security_context = "N/A"
        # Risky environment and effective privilege (process_security.py); None =
        # not read, which is not the same as empty (D-020).
        self.env_risco = None
        self.seguranca = None
        self.ns_diff = None
        # Namespace types compared and, on PID 1, the identifiers. Without the
        # initialization, the rebuild on the server (hasattr) discarded them.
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
        self.md5_motivo = {}            # [F-583] why it was not calculated, and the size

        # Provenance of the executable (/proc/PID/exe): resolved path, whether it was
        # deleted from disk while still running, whether it runs only in memory
        # (memfd) and the MAC times of the binary, for the timeline analysis.
        self.exe_path = ""
        self.exe_deleted = False
        self.exe_memfd = False
        self.exe_size = 0
        self.exe_mtime = 0
        self.exe_ctime = 0
        self.exe_atime = 0

        self.libs = []
        self.open_files = set()
        self.file_metadata = {}  # Stores permissions/owner
        # [F-587] {list: how many values did not fit}, and the size and SHA-256 of a command
        # line that was cut.
        self.cut_counts = {}
        self.cmd_cut = {}
        self.pid_history = []           # [F-670] processes that had this PID before, in this capture
        self._importantes = 0
        # It was set(), but engine.py writes here with .append() (comment
        # "v0.70 uses List for JSON compat", src/core/engine.py:248) inside
        # a try/except that swallowed the AttributeError silently. Every
        # outgoing connection captured by the eBPF probe (tcp_v4_connect and
        # tcp_v6_connect) was never actually stored; the list was always
        # empty, with no warning. The old snapshot comparison (removed with
        # the snapshot mode) converted to a set only when REREADING a saved
        # capture; the live collector Node was always a list in practice, only
        # the initial value was wrong.
        self.connections = []
        self.established = []           # [F-515] outgoing, open when the capture ended
        self.established_total = 0      # [F-571] how many there were; the list has a ceiling
        self.is_new = False
        self.nasceu_na_captura = False  # [F-884] it was in no reading of /proc, made before the events

        # Signals of the lifecycle, credential, module and listening probes.
        # Declared HERE, and not created on demand in the event handler,
        # because to_json serializes vars(node): a field that only comes to exist
        # when the event happens leaves the JSON in captures where it did not happen, and
        # the screen cannot tell "did not happen" from "was not collected".
        # It is rule D-020 applied at the data source.
        self.exited = False
        self.exit_code = 0
        self.cred_changes = []          # e.g. "1000->0"
        self.loginuid_at_change = None  # who logged in, at the moment of the change
        self.kernel_module_loads = 0
        self.module_args = []
        self.listening = []             # ports it started listening on
        self.accepted = []              # accepted connections (someone came in)
        self.mem_access = []            # ptrace/process_vm_readv on another pid
        self.memfd_created = 0          # fileless execution
        self.memfd_names = []
        self.exec_mem_grants = 0        # mprotect granting execution
        self.bpf_calls = 0              # eBPF use by third parties
        self.files_deleted = 0          # anti-forensics
        self.files_renamed = 0
        self.ns_changes = 0             # setns/unshare (container escape)
        self.kexec_calls = 0            # kernel switch
        self.dns_queries = []           # domains queried (destination name)

        # [Lote 2, C-022/C-023] Declared here for the same reason as the ones above:
        # to_json serializes vars(node), and a field that is only born when the event
        # happens disappears from the JSON in captures where it did not happen, making
        # "did not happen" indistinguishable from "was not collected" (D-020).
        self.tls_sni = []               # names seen in the TLS ClientHello
        self.mount_ops = []             # mounts made by this process
        self.pivot_roots = []           # filesystem root switches
        # [F-202] Names (folder/name) of deleted and renamed files.
        self.deleted_names = []
        self.renamed_names = []
        # [C-170] Date changed, file emptied or cut, special file.
        self.time_changes = []
        self.truncations = []
        self.special_files = []
        # [F-436] execveat, bit setuid/setgid ligado, io_uring e userfaultfd.
        self.execveat_calls = []
        self.modules_loaded = []        # [F-797] modules the kernel accepted, "name (letters)"
        self.refused_calls = []         # calls without the permission the kernel requires
        self.refused_execs = []         # [F-612] programs asked for and not executed
        self.setid_changes = []
        self.kernel_primitives = []
        self.ns_children = []           # [F-820] processes created in a new namespace (clone, clone3)
        # [C-168] execve arguments, when the process was not alive
        # for /proc/<pid>/cmdline.
        self.exec_args = ""
        self.args_unread = False       # [F-889] exec_args has "[?]" in place of what could not be read
        # [F-892] Program in a temporary folder that an interpreter runs, and how it is known (temp_exec.VIA_*).
        self.temp_program, self.temp_program_via = "", ""
        self._separados = None         # [program, argument, ...]; None when `cmd` says the same
        self._linha_cortada = ()       # the same, of the execution, when it reached the agent cut
        self._cmd_inteiro = True       # _separados, or `cmd`, has all the arguments
        self._abertos = Abertos()      # files opened by an interpreter since its execution, in order
        self._cwd, self._cwd_do_pai, self._descritores = "", "", []
        self._lida = False             # the line was read in /proc after the execution
        self._respostas = {}           # what was already found in each of the two lines
        self._exec_caminho = ""         # path of the last execve (internal use)
        # [F-885, F-886] Program of a process that ended before /proc/<pid>/exe was read: the one of
        # the parent, for a child that executed none, or the setuid one the kernel saw at the change.
        self.programa_provado = ""
        self._provado_em = 0            # instant of that change, monotonic ns (internal use)
        # [F-888] Setuid program of the system that took this process from a common user to root: it
        # may run the command in the same process, as pkexec does.
        self.root_por = ""
        self._root_por_em = 0           # instant of the last change of user (internal use)
        self.orfao_de_setuid = ""       # [F-887] setuid program of the same user running when it was born
        self._fim_em = 0                # instant of the end, monotonic ns (internal use)
        self._exec_em = 0               # instant of the last execve seen, monotonic ns (internal use)
        self._uid_em = 0                # instant of the user known, monotonic ns (internal use)

        self.detection_reasons = []

    def le_pasta_atual(self):
        """[F-892] Current folder; of a process that has already ended, the one of its parent, as an indication."""
        if self._exec_caminho and not usa_a_pasta_atual(self._exec_caminho):
            self._cwd = self._cwd_do_pai = ""
            return
        self._cwd = _pasta_atual(self.pid)
        self._cwd_do_pai = "" if self._cwd or not self.ppid else _pasta_atual(self.ppid)

    def _executa(self, linha, pasta=None, cortada=False):
        """What the line runs in a temporary folder. [F-895] Each line is examined once for each folder."""
        guardado = self._respostas.get(cortada)
        if guardado is None or guardado[0] is not linha:
            guardado = self._respostas[cortada] = (linha, {})
        if pasta not in guardado[1]:
            guardado[1][pasta] = (le_linha_cortada if cortada else programa_em_pasta_temporaria)(linha, pasta)
        return guardado[1][pasta]

    def _pasta_do_relativo(self, relativo):
        """
        (folder of a relative program, how it is known). What the process keeps open comes
        first: it may have changed folders after it started.
        PARAMETER relativo: the program, as if the current folder were the first temporary one.
        """
        if relativo:
            nome = "/" + relativo[len(PASTAS_TEMPORARIAS[0]):]
            for aberto in sorted(self._descritores):
                if aberto.endswith(nome):
                    return aberto[:-len(nome)] or "/", VIA_LINHA
        return (self._cwd, VIA_LINHA) if self._cwd else (self._cwd_do_pai, VIA_PASTA_DO_PAI)

    def guarda_programa_temporario(self):
        """[F-892] Finds temp_program: from the line, or from what the interpreter opened when the line is cut."""
        linha, via, suposta = self._separados or self.cmd, VIA_LINHA, False
        achado = self._executa(linha)
        relativo = None if achado else self._executa(linha, PASTAS_TEMPORARIAS[0])
        pasta, via_da_pasta = self._pasta_do_relativo(relativo)
        if not self._cmd_inteiro:
            achado = None
        elif relativo and pasta:
            achado, via = self._executa(linha, pasta), via_da_pasta
            suposta = via == VIA_PASTA_DO_PAI
        if not achado and self._linha_cortada:
            abertos = self._abertos.em_ordem()
            achado, via = programa_dos_abertos(self._executa(self._linha_cortada, None, True), abertos)
            if not achado and pasta:
                achado, via = programa_dos_abertos(self._executa(self._linha_cortada, pasta, True), abertos, pasta)
                suposta = via_da_pasta == VIA_PASTA_DO_PAI
                # [F-904] The file may be data: that is said before the folder it came from.
                via = via if not suposta or via == VIA_ABERTO else via_da_pasta
        if achado and suposta and not self._existe_no_host(achado):
            achado = None
        self.temp_program, self.temp_program_via = (achado, via) if achado else ("", "")

    def guarda_linha(self, separados, cortado, inteira=True):
        """
        [F-892] The arguments read in /proc.

        PARAMETER cortado: `cmd` has only a part of them.
        PARAMETER inteira: False when the limit of the user did not let all of them be examined.
        """
        self._lida, self._cmd_inteiro = True, inteira
        self._separados = separados if cortado or separados != self.cmd.split(" ") else None
        if not inteira:
            self._linha_cortada = separados + [CORTE]

    def _existe_no_host(self, caminho):
        """Whether the file is there; False in another mount namespace or under a network or FUSE mount."""
        if self.container_id or "mnt" in (self.ns_diff or ()) or _em_montagem_remota(caminho):
            return False
        return os.path.lexists(caminho)

    def update_static_info(self):
        """Enriches process data with static information."""
        self.le_pasta_atual()
        cid, ctype = _get_container_info(self.pid)
        if cid:
            self.container_id = cid
            self.container_type = ctype
            if "CONTAINER" not in self.context_tags: self.context_tags.append("CONTAINER")

        self.cgroups = _get_raw_cgroups(self.pid)
        self.security_context = _read_security_context(self.pid)
        # Risky environment (closed list) and effective privilege; see
        # src/collectors/process_security.py. None = not read.
        try:
            from src.collectors.process_security import coletar_do_processo
            self.env_risco, self.seguranca = coletar_do_processo(self.pid)
        except Exception:
            self.env_risco, self.seguranca = None, None
        # Namespaces that diverge from those of PID 1 (inventory; see
        # process_security.namespaces_diferentes). None = not read.
        try:
            from src.collectors.process_security import (
                ler_namespaces, namespaces_diferentes)
            from src.collectors.process_security import namespaces_do_init
            proprios = ler_namespaces(self.pid)
            self.ns_diff = namespaces_diferentes(proprios, namespaces_do_init())
            # [UX-035] Which types were actually compared; PID 1 also keeps
            # the identifiers (only once in the capture).
            self.ns_lidos = sorted(proprios) if proprios else None
            if self.pid == 1 and proprios:
                self.ns_ids = dict(proprios)
        except Exception:
            self.ns_diff = None

        # [FIX] Scan FDs correctly now
        static_files, inspetores = _ler_descritores(self.pid, self.uid)
        self._descritores = [f for f in static_files if f.startswith("/")] if interpreta(self.cmd.split(" ")[0]) else []
        for f in static_files:
            tetos().guardar(self, "open_files", f)

        # Capture Metadata (Owner/Perms) for open files
        raiz, remotas = _raiz_do_processo(self.pid, self.ns_diff)
        for f in self.open_files:
            # [F-702] Only what is new: a process that executes programs in sequence comes here each time.
            if f in self.file_metadata:
                continue
            if f.startswith("/"):
                if _em_montagem_remota(f, remotas):
                    # No stat on a network or FUSE mount (AUD-018B).
                    self.file_metadata[f] = ""
                    continue
                try:
                    # In a container a link may point outside it: only the link itself is read.
                    st = os.lstat(raiz + f) if raiz else os.stat(f)
                    mode = oct(st.st_mode & 0o777)[2:]
                    self.file_metadata[f] = f"{get_username(st.st_uid)}:{get_groupname(st.st_gid)} {mode}"
                except (OSError, ValueError, TypeError):
                    self.file_metadata[f] = ""  # Failed to stat (e.g. permission denied)

            if "/dev/nvidia" in f or "/dev/kfd" in f or "fake_dev_nvidia" in f:
                self.gpu_usage = True
                self.detection_reasons.append(f"GPU Hardware Access: {f} [+{SCORE_GPU}]")
                if "GPU" not in self.context_tags: self.context_tags.append("GPU")

        self.libs = []
        for lib in _read_maps(self.pid):
            tetos().guardar(self, "libs", lib)
        # The executable is in the map too, and it is not a library.
        try:
            proprio = os.readlink(f"/proc/{self.pid}/exe")
        except OSError:
            proprio = None
        inseguras = 0
        for lib in self.libs:
            if lib != proprio and lib.startswith(UNSAFE_EXEC_PREFIXES):
                inseguras += 1
                if inseguras <= MAX_MOTIVOS_DE_BIBLIOTECA:
                    self.detection_reasons.append(f"Unsafe Library Path: {lib} [+{SCORE_UNSAFE_LIB}]")
                if "UNSAFE" not in self.context_tags: self.context_tags.append("UNSAFE")

            if not self.gpu_usage and ("libnvidia" in lib or "libcuda" in lib):
                self.gpu_usage = True
                self.detection_reasons.append(f"GPU Library Loaded: {os.path.basename(lib)} [+{SCORE_GPU}]")
                if "MINER" not in self.context_tags: self.context_tags.append("MINER")

        if inseguras > MAX_MOTIVOS_DE_BIBLIOTECA:
            self.detection_reasons.append(
                f"Unsafe Library Path: {inseguras} in total [+{SCORE_UNSAFE_LIB}]")

        # Case-insensitive checks
        miner_names = ["xmrig", "minerd", "kryptominer", "ethminer", "chaos_miner"]
        cmd_lower = self.cmd.lower()
        if any(m in cmd_lower for m in miner_names):
            self.gpu_usage = True
            self.detection_reasons.append(f"Heuristic Name Match: '{self.cmd}' [+{SCORE_GPU}]")
            if "MINER" not in self.context_tags: self.context_tags.append("MINER")

        fano_res = _check_fanotify(self.pid, inspetores) if inspetores else False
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
        Collects the provenance of the executable from /proc/PID/exe.

        The kernel appends the " (deleted)" suffix to the link target when the
        binary is deleted while it still runs, and uses "/memfd:" when the
        code runs only in memory. Both situations are classic
        anti-forensics and fileless malware: the artifact vanishes from disk, but the
        process stays alive. Looking at the command line is not enough, since it does not
        carry that information.

        It also keeps the MAC times and the size of the binary, which support the
        timeline analysis (when the file was created/changed/accessed).
        """
        try:
            link = os.readlink(f"/proc/{self.pid}/exe")
        except Exception:
            self.md5, self.md5_motivo = "N/A", {}
            return

        exe = link
        if link.endswith(" (deleted)") and exe_apagado(link, f"/proc/{self.pid}/exe"):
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

        # The executable may be a legitimate interpreter (/bin/bash) running
        # a payload that sits in an unsafe folder; that is why the whole command
        # line is inspected too.
        unsafe = _execucao_insegura(self)
        if unsafe:
            self.detection_reasons.append(
                f"Executed from unsafe path: {unsafe} [+{SCORE_MALWARE}]")
            if "UNSAFE" not in self.context_tags:
                self.context_tags.append("UNSAFE")

        # [REV-020] [AUD-018B] Always through /proc/PID/exe, the image the process runs, and
        # never through the path: the file there may be another one, swapped by its owner or
        # by an update, and may not exist in this mount namespace (container).
        sem_arquivo = self.exe_deleted or self.exe_memfd
        md5, st, self.md5_motivo = _EXECUTAVEIS.calcular(
            "/proc/%d/exe" % self.pid, self.uid, sem_arquivo or exe.startswith(UNSAFE_EXEC_PREFIXES),
            self._ponto_remoto_do_executavel(exe))
        if self.md5_motivo:
            self.md5 = NAO_CALCULADO
        elif md5 is None:
            self.md5 = "N/A (not on disk)" if sem_arquivo else "ACCESS_DENIED"
        else:
            self.md5 = md5
        if st is not None and not sem_arquivo:
            self.exe_size = st.st_size
            self.exe_mtime = st.st_mtime
            self.exe_ctime = st.st_ctime
            self.exe_atime = st.st_atime

    def _ponto_remoto_do_executavel(self, exe):
        """Network or FUSE mount of the executable, in the mounts the process sees; None when local."""
        if self.exe_memfd:
            return None
        return _ponto_remoto(exe, _ler_montagens_remotas("/proc/%d/mountinfo" % self.pid)
                             if "mnt" in (self.ns_diff or ()) else None)


def _atualiza_alerta_da_arvore(node):
    """
    Brings to the subtree maximum a point added AFTER the first pass.

    The immutable file (on PID 1) and the zombie child enter the anomaly_score already
    during accumulation, when the node tree_max_score and tree_has_alert had
    already been fixed: the point existed and the tree badge did not show it
    (AUD-018B).
    """
    if node.anomaly_score > node.tree_max_score:
        node.tree_max_score = node.anomaly_score
    if node.anomaly_score > 0:
        node.tree_has_alert = True


MAX_ANTERIORES = 5          # processes that had the same PID, kept in the node of the present one
MAX_DO_ANTERIOR = 50        # names of each list kept of one of them
MOTIVO_PROCESSO_SEM_LEITURA = "%s processo(s) fora da arvore, porque o /proc deles nao foi lido: PID %s"
MOTIVO_PID_REUTILIZADO = "%s PID(s) usados por mais de um processo na captura: o anterior fica resumido no processo atual"


def ticks_de_inicio(pid, proc="/proc"):
    """starttime of /proc/<pid>/stat in clock ticks since the boot; None when it cannot be read."""
    try:
        with open("%s/%d/stat" % (proc, int(pid)), "r", errors="replace") as arq:
            # The name of the program may have spaces and parentheses: the fields come after the last one.
            return int(arq.read().rpartition(")")[2].split()[19])
    except (OSError, ValueError, IndexError):
        return None


class ProcessTree:
    """Manages the hierarchy of processes."""
    def __init__(self):
        self.nodes = {}
        self.pids_de_antes = set()
        self.limites = []
        self._sem_leitura = set()       # numbers of the processes not read, as in /proc
        self.pids_reutilizados = 0
        self.prev_udp_out = 0
        self.first_scan = True

        # Get System Boot Time for absolute timestamps
        try:
            with open('/proc/uptime', 'r', errors="replace") as f:
                uptime_seconds = float(f.readline().split()[0])
                self.boot_time = datetime.now() - timedelta(seconds=uptime_seconds)
        except (OSError, ValueError, IndexError):
            self.boot_time = datetime.now()

    def reset(self):
        """
        Empties the tree so the next capture represents one window.

        Without this, a long-running agent accumulates processes that already died
        indefinitely: each cycle scans /proc again and only ADDS to
        what was already there. The consequences are all bad and none is obvious.

        The worst one is forensic: the report starts asserting that a process exists
        when it ended hours before, and the comparison between captures never
        records a disappearance, hiding exactly the artifact that deleted itself
        after acting. With it comes the unbounded growth of the report and of the
        agent memory.

        The startup time is preserved: it describes the host, not the
        capture, and recomputing it each cycle would only add imprecision.
        """
        self.nodes = {}
        self.pids_de_antes = set()
        self.limites = []
        self._sem_leitura = set()       # numbers of the processes not read, as in /proc
        self.pids_reutilizados = 0
        self.prev_udp_out = 0
        self.first_scan = True

    def _pid_reutilizado(self, pid):
        """
        [F-670] Takes out of the tree the process that had this PID before the present one.

        The start the kernel gives tells the two apart. Returns the summary of the one that
        ended, for the node of the new process, or None when the process is the same.
        """
        antes = self.nodes.get(pid)
        if antes is None or antes.start_ticks is None:
            return None
        agora = ticks_de_inicio(pid)
        if agora is None or agora == antes.start_ticks:
            return None
        del self.nodes[pid]
        self.pids_reutilizados += 1
        resumo = {"cmd": antes.cmd[:1000], "uid": antes.uid, "ppid": antes.ppid, "exe_path": antes.exe_path,
                  "start_epoch": antes.start_epoch, "exit_code": antes.exit_code,
                  "context_tags": list(antes.context_tags)}
        for campo in ("connections", "listening", "cred_changes", "open_files"):
            valores = sorted(str(v) for v in getattr(antes, campo))
            if valores:
                resumo[campo], resumo["total_" + campo] = valores[:MAX_DO_ANTERIOR], len(valores)
        return (antes.pid_history + [resumo])[-MAX_ANTERIORES:]

    def _guarda_inicio(self, node, ticks):
        """Start of the process from the ticks of the kernel; without them it stays not known."""
        if ticks is None:
            return
        inicio = self.boot_time + timedelta(seconds=ticks / CLK_TCK)
        node.start_ticks = ticks
        node.start_epoch = round(time.mktime(inicio.timetuple()) + inicio.microsecond / 1e6, 3)
        node.start_time = node.start_epoch

    def _programa_do_pai(self, node):
        """
        [F-885] Program of a child that ended before /proc/<pid>/exe was read, and executed none.

        It runs the image of its parent, when it was born after the last execve of the parent: one
        that forks and only then runs sudo does not lend that name to the child. "" when not proved.
        """
        pai = self.nodes.get(node.ppid)
        # [F-887] PID 1 adopts: it is not the one that made this process.
        if node.ppid == 1 or pai is None or not pai.exe_path or not node.nasceu_na_captura or not node.start_ticks:
            return ""
        return pai.exe_path if self._nasceu_em(node) > pai._exec_em else ""

    @staticmethod
    def _nasceu_em(node):
        """Start of the process in monotonic ns, up to one clock tick before the true instant."""
        parado = time.clock_gettime(CLOCK_BOOTTIME) - time.monotonic()     # suspended time
        return (float(node.start_ticks) / os.sysconf("SC_CLK_TCK") - parado) * 1e9

    def _marca_orfaos_de_setuid(self):
        """
        [F-887] Children that a setuid program left behind and that ended before their program was read.

        The one that made the child is gone, so the program is not proved: what is said is that one
        of the same user, proved by the kernel, was running when the child was born.
        """
        orfaos = [n for n in self.nodes.values()
                  if n.exited and n.ppid == 1 and n.nasceu_na_captura and n.start_ticks and n.uid and not n.exe_path
                  and not n._exec_caminho and not n.cred_changes and not getattr(n, "root_sem_oficio", 0)]
        if not orfaos:
            return
        tique = 1e9 / os.sysconf("SC_CLK_TCK")
        setuid = [n for n in self.nodes.values() if n._provado_em and n.programa_provado and n._exec_em
                  and not getattr(n, "root_sem_oficio", 0)]
        for orfao in orfaos:
            nasceu, troca = self._nasceu_em(orfao), "%s->0" % orfao.uid
            orfao.orfao_de_setuid = next((
                n.programa_provado for n in setuid
                if n._exec_em <= nasceu + tique and (not n._fim_em or n._fim_em >= nasceu)
                and (n.uid == orfao.uid or troca in n.cred_changes)), "")

    @staticmethod
    def troca_uid(node, uid, quando=None):
        """
        User of the process at the instant `quando` (monotonic nanoseconds; None when not known).

        [F-840] The events arrive by several channels and out of order: one made before the last
        change used to put the old user back. foi_root: it was root and left. virou_root: it was
        first seen as a common user, and root came later.
        """
        if uid is None or (quando and quando < node._uid_em):
            return
        node._uid_em = max(node._uid_em, quando or 0)
        if uid == node.uid:
            return
        if node.uid == 0:
            node.foi_root = True    # what it opened before was with the power of root
            from src.collectors.process_security import privilegio_depois_de_largar_o_root
            node.seguranca = privilegio_depois_de_largar_o_root(node.pid, node.seguranca)
        elif uid == 0 and not getattr(node, "foi_root", False):
            node.virou_root = True
        node.uid = uid
        node.username = get_username(uid)

    def add_or_update(self, pid, ppid, cmd, uid, prio, loginuid=None, state="R", duration_str="",
                      start_ts_abs="", troca_identidade=True, com_sinal=False, quando=None):
        """
        Creates the node of a PID or updates it.

        troca_identidade: False for an event that is not an execve (REV-047): on a
        node that already exists, the command line and the parent stay as they are,
        because the comm of such an event is the name of the thread that produced it.

        com_sinal: what happened matters for a detection, so the process has a room of its
        own when its user is over the limit of processes. Returns None when the process is
        not kept (tetos_da_captura.py).
        """
        if pid == 0: return None

        anteriores = self._pid_reutilizado(pid) if troca_identidade else None
        if pid not in self.nodes:
            if not tetos().processo(pid, uid, lambda: com_sinal or bool(unsafe_path_in_cmdline(cmd or ""))):
                return None
            node = ProcessNode(pid, ppid, cmd, uid, prio, loginuid)
            node.nasceu_na_captura = bool(self.pids_de_antes) and pid not in self.pids_de_antes
            node.pid_history = anteriores or []
            node._uid_em = quando or 0
            node.first_seen = round(time.time(), 3)
            self._guarda_inicio(node, ticks_de_inicio(pid))
            node.state = state
            node.duration_str = duration_str
            node.start_ts_abs = start_ts_abs
            node.update_static_info()
            if not node.exe_path and not troca_identidade:
                node.programa_provado = self._programa_do_pai(node)
            self.nodes[pid] = node
        else:
            node = self.nodes[pid]
            # Robust command logic. The longest command wins when
            # one is the other truncated (15-character comm against cmdline);
            # a DIFFERENT command, which is not a prefix of the previous one, is a new
            # execve on the same PID and replaces it (AUD-018B).
            if cmd and cmd != "?":
                if node.cmd in ("?", ""):
                    node.cmd = cmd
                elif not troca_identidade:
                    pass
                elif len(cmd) > len(node.cmd):
                    node.cmd = cmd
                elif not node.cmd.startswith(cmd):
                    node.cmd = cmd
            # A parent change (adopted orphan) and a user change (setuid) are recorded
            # too, and not only the first time the PID shows up (AUD-018B).
            # [REV-047] Never from a thread event, and never to 0 (no parent).
            if ppid and ppid != node.ppid and (troca_identidade or not node.ppid):
                node.ppid = ppid
            self.troca_uid(node, uid, quando)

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
        comecar_captura()
        my_pid = os.getpid()
        count = 0

        self._check_global_anomalies()

        # Pre-read system uptime for calculations
        sys_uptime = self._uptime()

        pastas = glob.glob('/proc/[0-9]*')
        self.pids_de_antes = set(int(os.path.basename(p)) for p in pastas)
        for path in pastas:
            count += self._ler_processo(path, sys_uptime, my_pid)
        print(f"[+] Static Scan Complete. Found {count} processes.")

    @staticmethod
    def _uptime():
        """Seconds since boot; 0 when it cannot be read."""
        try:
            with open('/proc/uptime', 'r', errors="replace") as uf:
                return float(uf.readline().split()[0])
        except Exception:
            return 0

    def completar_proc_fs(self):
        """
        [F-541] Second and short pass over /proc, with the capture window already open.

        A process that is born, or runs another program, after its turn in the first
        pass and before the window opens has its event outside the window: if it
        then only waits (a shell on a socket, a sleep), no other event brings it to
        the tree. Reads only the new PIDs and the ones whose command changed.
        Returns the PIDs added.
        """
        meu, uptime, novos = os.getpid(), self._uptime(), []
        pastas = glob.glob('/proc/[0-9]*')
        antes = set(int(os.path.basename(p)) for p in pastas)
        for pid in antes.intersection(self.nodes):      # it may be older than the window
            self.nodes[pid].nasceu_na_captura = False
        self.pids_de_antes.update(antes)
        for path in pastas:
            pid = int(os.path.basename(path))
            no = self.nodes.get(pid)
            if no is not None:
                try:
                    with open(os.path.join(path, 'cmdline'), 'rb') as f:
                        # [F-895] Enough to tell a new command from the one kept.
                        agora = f.read(4 * MAX_COMANDO + 1)
                        agora = agora.replace(b'\0', b' ').decode('utf-8', 'backslashreplace').strip()
                except OSError:
                    continue
                if not agora or agora == no.cmd or (no.cmd_cut and agora.startswith(no.cmd)):
                    continue
            if self._ler_processo(path, uptime, meu):
                if no is None:
                    novos.append(pid)
                else:
                    self.nodes[pid].update_static_info()
        # [F-829] A process that ended has no folder; one that is still there was not read.
        fora = [p for p in self._sem_leitura if int(p) not in self.nodes and os.path.exists("/proc/%s/status" % p)]
        if fora:
            self.limites.append((MOTIVO_PROCESSO_SEM_LEITURA, [len(fora), ", ".join(sorted(fora, key=int)[:20])]))
        return novos

    def _ler_processo(self, path, sys_uptime, my_pid):
        """Reads one /proc/<pid> into the tree; 1 when it was added or updated, else 0."""
        try:
            pid_str = os.path.basename(path)
            if not pid_str.isdigit(): return 0
            pid = int(pid_str)
            if pid == my_pid: return 0

            info = {}
            lido_em = int(time.monotonic() * 1e9)       # the clock of the probes; before the reading
            # [F-829] The process chooses its name (PR_SET_NAME), any bytes: a strict read left it out
            # of the tree. The name cut by the kernel in the middle of a letter had the same end.
            with open(os.path.join(path, 'status'), 'r', encoding="utf-8", errors="backslashreplace", newline="\n") as f:
                s = f.read()
            info = {l.split(':')[0]: l.split(':', 1)[1].strip() for l in s.split("\n") if ':' in l}

            prio_val = 120  # Default
            duration_str = ""
            start_ts_abs = ""
            starttime_jiffies = None

            try:
                with open(os.path.join(path, 'stat'), 'r', errors="replace") as f:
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

            except Exception: pass

            name, separados, lida, inteira = info.get('Name', '?'), [], True, True
            ppid = int(info.get('PPid', 0))
            uid_str = info.get('Uid', '0').split()[0]
            uid = int(uid_str) if uid_str.isdigit() else 0
            state_raw = info.get('State', 'R')
            state = state_raw.split()[0]

            luid = None
            try:
                luid_path = os.path.join(path, 'loginuid')
                if os.path.exists(luid_path):
                    with open(luid_path, 'r', errors="replace") as f:
                        val = f.read().strip()
                        if val: luid = int(val)
            except Exception: luid = None

            try:
                with open(os.path.join(path, 'cmdline'), 'rb') as f:
                    raw, args, lida, toda = tetos().linha_de_comando(pid, uid, f)
                    if raw:
                        full_cmd = raw.replace(b'\0', b' ').decode('utf-8', 'backslashreplace').strip()
                        if full_cmd: name, separados, inteira = full_cmd, args, toda
            except Exception: pass

            name, cortado = tetos().comando(uid, name, lida)
            self.add_or_update(pid, ppid, name, uid, prio_val, luid, state, duration_str, start_ts_abs, quando=lido_em)
            if pid not in self.nodes:
                return 0
            node = self.nodes[pid]
            node.cmd_cut = cortado
            node._linha_cortada = ()
            node.guarda_linha(separados, cortado, inteira)
            self._guarda_inicio(self.nodes[pid], starttime_jiffies)

            if 'VmRSS' in info:
                node = self.nodes.get(pid)
                if node:
                    try: node.rss = int(info['VmRSS'].replace('kB', '')) * 1024
                    except Exception: pass
            return 1
        except Exception:
            self._sem_leitura.add(os.path.basename(path))
            return 0

    def completa_linhas_cortadas(self):
        """
        [F-892] Before the capture ends, the whole line of the live processes that arrived cut.

        Only of the same process (start), running the same program, and when the line still has
        what the kernel gave at the execution: a program can write over its own arguments.
        """
        prontos = []
        for pid, no in self.nodes.items():
            if no._lida or not (no._linha_cortada or no.args_unread) or no.exited or no.start_ticks is None:
                continue
            try:
                programa = os.readlink("/proc/%d/exe" % pid)
                if programa.replace(" (deleted)", "") != no.exe_path.replace(" (deleted)", ""):
                    continue
                with open("/proc/%d/cmdline" % pid, "rb") as arq:
                    if ticks_de_inicio(pid) != no.start_ticks:
                        continue
                    bruto, separados, lida, toda = tetos().linha_de_comando(pid, no.uid, arq)
            except OSError:
                continue
            inteira = bruto.replace(b"\0", b" ").decode("utf-8", "backslashreplace").strip() if lida else ""
            if ticks_de_inicio(pid) != no.start_ticks or not inteira \
                    or not _confere_com_o_inicio(inteira, no.exec_args):
                continue
            no.cmd, no.cmd_cut = tetos().comando(no.uid, inteira)
            no.guarda_linha(separados, no.cmd_cut, toda)
            no.args_unread = False
            prontos.append(no)
        return prontos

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

        # Besides the attribute of the folder ITSELF, the immutable FILES inside
        # it: it is the common anti-removal case, and it was what went unnoticed.
        self.limites = []       # [F-654] what cut the search, for the outcome of the capture
        bad_dirs.extend(_immutable_files_in(watch_dirs, limites=self.limites))

        self.immutable_alert = bad_dirs if bad_dirs else []

    @staticmethod
    def _apply_probe_signals(n):
        """
        Turns the fields of the 18 probes of 2026-08-17 (already in the Node, see
        ProcessNode.__init__) into tag + anomaly_score bit (F-201).

        Each field only becomes a signal when it has data (D-020: an empty field is not a
        signal, only a record that the probe looked). tcp_v6_connect and
        sched_process_exit are left out on purpose: they already have their own
        place in the report (connection list and process exit status) and
        are not an indication of anything by themselves.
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

        # [C-170] Marks written out in full, like the others: the contract
        # test looks for whoever produces each drawable label.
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

        if n.ns_children and "NS_CHILD" not in n.context_tags:
            n.context_tags.append("NS_CHILD")
        if "NS_CHILD" in n.context_tags: n.anomaly_score |= SCORE_NS_CHILD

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

            executa, biblioteca = _pontua_pasta_temporaria(n, self.nodes.get(n.ppid))
            if executa: n.anomaly_score += SCORE_MALWARE
            if biblioteca: n.anomaly_score += SCORE_UNSAFE_LIB
            if "MINER" in n.context_tags or "GPU" in n.context_tags:
                n.anomaly_score |= SCORE_GPU
            if "EDR/AV" in n.context_tags: n.anomaly_score += SCORE_INSPECTOR
            if "NET_TOOL" in n.context_tags: n.anomaly_score += SCORE_NET_TOOL
            if "DELETED" in n.context_tags: n.anomaly_score += SCORE_DELETED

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
                # [F-424] Aggregation runs twice per capture (engine and
                # agent); without the check, the row came out doubled in the report.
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

        def iniciar(pid):
            """The node starts with what is its own; the children come afterwards."""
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
            return node, iter(children_map.get(pid, ()))

        def somar(node, child):
            """Adds a finished child to its parent."""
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

        def acumular(raiz):
            """
            Children before the parent, with a list instead of recursion: programs that
            each start the next one make a chain longer than the recursion limit of
            Python, and the whole capture was lost.
            """
            if raiz in visited:
                return
            abertos = [iniciar(raiz)]
            while abertos:
                node, filhos = abertos[-1]
                for child_pid in filhos:
                    if child_pid not in self.nodes:
                        continue
                    if child_pid in visited:
                        somar(node, self.nodes[child_pid])
                        continue
                    abertos.append(iniciar(child_pid))
                    break
                else:
                    abertos.pop()
                    if abertos:
                        somar(abertos[-1][0], node)

        for r in [1, 2] + roots:
            if r in self.nodes:
                acumular(r)

        for n in self.nodes.values():
            n.context_tags = list(n.tags_accumulated)

    def to_json(self):
        serialized_nodes = {}
        self._marca_orfaos_de_setuid()
        for pid, node in self.nodes.items():
            d = vars(node).copy()
            if 'tags_accumulated' in d: del d['tags_accumulated']
            pedido = d.pop('_exec_caminho', None)
            d.pop('_uid_em', None)
            d.pop('_exec_em', None)
            for interno in ('_provado_em', '_root_por_em', '_fim_em'):
                d.pop(interno, None)
            if d.get('exe_path'):
                d['programa_provado'] = ""  # the program was read
            if pedido and not d.get('exe_path'):
                d['exec_path'] = pedido     # [F-620] it ended before /proc/<pid>/exe was read
            for interno in ('_importantes', '_linha_cortada', '_separados', '_cmd_inteiro', '_abertos', '_cwd', '_cwd_do_pai', '_lida', '_respostas',
                            '_descritores'):
                d.pop(interno, None)
            if isinstance(d.get('open_files'), set): d['open_files'] = list(d['open_files'])
            if isinstance(d.get('connections'), set): d['connections'] = list(d['connections'])
            if 'network_drops_details' not in d: d['network_drops_details'] = []
            if 'detection_reasons' not in d: d['detection_reasons'] = []
            if 'cgroups' not in d: d['cgroups'] = []
            serialized_nodes[pid] = d
        return serialized_nodes
