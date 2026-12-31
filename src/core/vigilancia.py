# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/vigilancia.py
# DESCRIPTION: What the eBPF probes do between captures (F-241, C-155) and the
#              escalation triggered by what they see.
#
#              Decision of 2026-11-24: three modes, chosen in the agent
#              configuration (daemon.probe_mode):
#                - "captura": probes report only during the capture window;
#                  outside it nothing is observed, and the report says so.
#                - "hibrido": outside the window only the low frequency
#                  security events are reported (program executed, kernel
#                  module, credential change, reading another process memory,
#                  fileless memory, executable memory, bpf, namespace, mount,
#                  kexec, listening socket, file removed). Each one becomes a
#                  stored record and goes through the trigger rules; a rule hit
#                  starts an escalation capture, and each NEW finding of an
#                  escalation capture triggers the next one, within limits.
#                - "continuo": every probe reports all the time; outside the
#                  window, the security events become records as in the hybrid
#                  mode, connections too, and disk I/O and opened files are
#                  summed per process instead of stored one by one.
#              The level is set inside the kernel (map si_nivel of
#              base_trace.c), so a gated probe costs a map lookup and no event.
#
# NOTES:       Compatible with Python 3.6. Pure Python: no bcc import here.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import collections
import json
import os
import stat
import threading
import time

from src.collectors.tetos_da_captura import Tetos
from src.core.identidade_do_programa import identidade, mesmo_programa
from src.core.temp_exec import (CORTE, e_script_de_instalacao, interpreta, linha_cortada, programa_de_linha_cortada,
                                programa_em_pasta_temporaria, sem_voltas)

MODO_CAPTURA = "captura"
MODO_HIBRIDO = "hibrido"
MODO_CONTINUO = "continuo"
MODOS = (MODO_CAPTURA, MODO_HIBRIDO, MODO_CONTINUO)
MODO_PADRAO = MODO_HIBRIDO

# Levels of the si_nivel map in the kernel.
NIVEL_NADA = 0
NIVEL_SEGURANCA = 1
NIVEL_TUDO = 2
NIVEL_FORA_DA_JANELA = {MODO_CAPTURA: NIVEL_NADA, MODO_HIBRIDO: NIVEL_SEGURANCA,
                        MODO_CONTINUO: NIVEL_TUDO}

# Low frequency event types (the same list as si_pode_enviar in the .c).
TIPOS_SEGURANCA = "ESMPGZBCTKLUHJVFI"
# In continuous mode, outside the window, they also become records.
TIPOS_REGISTRO_CONTINUO = TIPOS_SEGURANCA + "NAQY"
# Summed per process, never stored one by one.
TIPOS_SOMADOS = "RWO"

NOME_DO_TIPO = {
    "E": "programa executado", "S": "troca de credencial",
    "M": "modulo de kernel carregado", "P": "leitura de memoria de outro processo",
    "G": "arquivo so em memoria (memfd)", "Z": "memoria tornada executavel",
    "B": "uso de bpf()", "C": "troca ou criacao de namespace", "T": "montagem ou troca de raiz",
    "K": "kexec_load", "L": "socket passando a escutar", "U": "arquivo apagado ou renomeado",
    "N": "conexao de saida", "A": "conexao aceita",
    "H": "data de arquivo alterada", "J": "arquivo zerado ou cortado",
    "V": "arquivo especial criado",
    "F": "bit setuid ou setgid ligado", "I": "io_uring ou userfaultfd criado",
    "Q": "consulta DNS", "Y": "nome do destino TLS (SNI)",
}

# [F-702] Classes of the quota per second and per user of the probes (SI_COTA_* in common.h).
COTA_EXECUTA = 2
COTA_SETUID = 7
COTA_DO_HOST = 0xffffffff
COTA_NO_FUNDO = 0xfffffffe       # one account for who is deeper than the BCC engine walks (SI_DONO_NO_FUNDO)
CLASSES_DA_COTA = {0: "outros", 1: "pedido", COTA_EXECUTA: "execucao", 3: "fim", 4: "credencial", 5: "nome",
                   6: "descarte", COTA_SETUID: "setuid", 8: "rara", 9: "ptrace",
                   10: "escuta", 11: "data", 12: "argumentos"}
# [F-807] In a list with a ceiling, first the classes whose cut hides what comes before an exploit,
# then the ones whose cut is an informative finding, and the others: the cuts of many users in a
# frequent class do not push the first ones out.
ORDEM_DOS_CORTES = {"setuid": 0, "credencial": 0, "rara": 0, "execucao": 1, "ptrace": 1, "escuta": 1, "data": 1}
NOME_DA_CLASSE = {
    "outros": "arquivos, conexoes e outras chamadas", "pedido": "pedidos de execucao", "execucao": "programa executado",
    "fim": "fim de processo", "credencial": "troca de credencial", "nome": "nomes de DNS e TLS",
    "descarte": "pacotes descartados", "setuid": "trocas para root por programa setuid",
    "rara": "chamadas raras (memfd, bpf, namespaces, montagem, modulo recusado, acesso a outro processo)",
    "ptrace": "ptrace e memoria de outro processo", "data": "data de arquivo alterada e arquivo cortado",
    "escuta": "portas em escuta", "argumentos": "argumentos de programa executado",
}

# Ceiling of records kept between two captures. Above it, what was discarded
# is counted: the loss is stated, never silent.
MAX_REGISTROS = 5000
# [F-584] One fifth of the room is guaranteed to root and one fifth to the records without a
# trigger of the other users, in equal parts among the ones that are there. The rest is of
# whoever arrives. Above this many common users, the others share one part (user namespaces
# have thousands).
PARTES_DA_RESERVA = 5
MAX_USUARIOS_NOS_REGISTROS = 64
OUTROS_USUARIOS = -1
MAX_ARQUIVOS_POR_PROCESSO = 50
# [AUD-076] Ceiling of processes in the continuous mode sum; above it, counted.
MAX_PROCESSOS_SOMADOS = 2000

# [F-400] Configuration of a sys-inspector server on the same machine, and the
# files SQLite creates and removes next to the database at each transaction.
CONFIG_DO_SERVIDOR = "/etc/sys-inspector/config-server.yaml"
SUFIXOS_DO_BANCO = ("-journal", "-wal", "-shm")
# [F-581] The database name is kept, and the file of the configuration looked at no more than
# once per interval. Read on every removal, the YAML took 46 ms of the event thread each time.
INTERVALO_DE_CONSULTA_S = 1.0
INTERVALO_DAS_LINHAS_S = 60.0       # [F-895] after it, each user has its part of the long command lines again
_relogio = time.monotonic
_banco_guardado = {"caminho": None, "quando": 0.0, "marca": None, "banco": None, "arquivo": None}

# [F-593, F-594, F-797] What the probe read from the kernel about the caller, at the instant of
# the event (SI_M_* of src/probes/core/common.h).
M_PRIVILEGIADO, M_CAP_SETUID, M_DO_KERNEL, M_PERMITIDO, M_PROG_SETUID, M_ACEITO = 1, 2, 4, 8, 16, 32
M_PID_DE_FORA, M_NA_ABERTURA, M_SALVO_ROOT, M_ARQUIVOS_ROOT = 64, 128, 256, 512
# Letters of /proc/modules and bits of the kernel (Documentation/admin-guide/tainted-kernels.rst)
# of a module without a valid signature, out of the tree or loaded by force.
LETRAS_SEM_PROCEDENCIA = (("F", 1 << 1), ("O", 1 << 12), ("E", 1 << 13))

# The setuid programs of the distribution (sudo, su, exim4, mount, fusermount3, crontab) switch
# to root by the bit, not by an attack. Read once, when the agent starts: a bit turned on later
# does not enter the list. A shell or interpreter never enters it.
PASTAS_DE_SETUID = ("/usr/bin", "/usr/sbin", "/bin", "/sbin")
# [F-867] The helpers are in folders whose name changes with the distribution (dbus-1, polkit-1,
# libgnomesu, sssd, x86_64-linux-gnu/...): these are looked at with the folders inside them.
ARVORES_DE_SETUID = ("/usr/libexec", "/usr/lib", "/usr/lib64")
NIVEIS_DAS_ARVORES = 2
MAX_PASTAS_DE_SETUID = 20000
_setuid_do_host = None
_programas_do_pid_1 = None


def _identidade_setuid(caminho):
    """(device, inode, generation) of a setuid program owned by root, or None."""
    try:
        # A link has the target in the list by its own path.
        if not stat.S_ISREG(os.lstat(caminho).st_mode):
            return None
    except OSError:
        return None
    lida = identidade(caminho)
    st = lida and lida[3]
    return lida[:3] if lida and stat.S_ISREG(st.st_mode) and st.st_mode & stat.S_ISUID and st.st_uid == 0 else None


def _tem_o_inode(caminho, inode):
    """Cheap test before the identity is read: a common user can repeat the question."""
    try:
        return os.stat(caminho).st_ino == inode
    except OSError:
        return False


def _so_do_root(pasta):
    """True for a folder in which only root can write: what is in it was put there by root."""
    try:
        st = os.stat(pasta)
    except OSError:
        return False
    de_outro = stat.S_IWOTH | (stat.S_IWGRP if st.st_gid else 0)
    return stat.S_ISDIR(st.st_mode) and st.st_uid == 0 and not st.st_mode & de_outro


def programas_setuid(pastas=PASTAS_DE_SETUID, arvores=ARVORES_DE_SETUID):
    """
    {(device, inode, generation): path} of the setuid programs owned by root.

    PARAMETER arvores: folders looked at with NIVEIS_DAS_ARVORES levels inside them. No link is
              followed, and a folder where another user can write is not entered.
    """
    from src.core.correlation import e_interpretador
    achados = {}
    fila = collections.deque([(p, 0) for p in pastas] + [(a, NIVEIS_DAS_ARVORES) for a in arvores])
    vistas = 0
    while fila and vistas < MAX_PASTAS_DE_SETUID:
        pasta, niveis = fila.popleft()
        vistas += 1
        if not _so_do_root(pasta):
            continue
        try:
            entradas = list(os.scandir(pasta))
        except OSError:
            continue
        for entrada in entradas:
            try:
                if niveis and entrada.is_dir(follow_symlinks=False):
                    fila.append((entrada.path, niveis - 1))
                if not entrada.is_file(follow_symlinks=False) \
                        or not entrada.stat(follow_symlinks=False).st_mode & stat.S_ISUID:
                    continue
            except OSError:
                continue
            programa = None if e_interpretador(entrada.name) else _identidade_setuid(entrada.path)
            if programa is not None:
                achados.setdefault(programa, entrada.path)
    return achados


def programa_setuid_conhecido(programa):
    """
    Path of the setuid program with this (device, inode, generation), or None when it is not
    one of the system.

    The inode number alone is not enough: a program planted on another file system, or in
    another subvolume of btrfs, can have the number of sudo.
    A package update writes the program again, with another inode, at the same path: only root
    writes there, and the path was already of a setuid program when the agent started.
    """
    global _setuid_do_host
    if _setuid_do_host is None:
        _setuid_do_host = programas_setuid()
    if not programa or not programa[1]:
        return None

    def procurar():
        for conhecido, caminho in _setuid_do_host.items():
            if mesmo_programa(conhecido, programa):
                return caminho
        return None
    achado = procurar()
    if achado is None:
        for caminho in set(_setuid_do_host.values()):
            if _tem_o_inode(caminho, programa[1]):
                novo = _identidade_setuid(caminho)
                if mesmo_programa(novo, programa):
                    _setuid_do_host[novo] = caminho
                    return caminho
    return achado


def caminho_de_setuid_conhecido(caminho):
    """[F-885] True for the path of a setuid program that was in the folders of the system when the agent started."""
    global _setuid_do_host
    if _setuid_do_host is None:
        _setuid_do_host = programas_setuid()
    return bool(caminho) and caminho in _setuid_do_host.values()


def _programa(pid):
    """Program a process runs (/proc/<pid>/exe), or None when it cannot be read."""
    try:
        return os.readlink("/proc/%d/exe" % int(pid))
    except (OSError, TypeError, ValueError):
        return None


def _uid_do_processo(pid):
    """
    Real uid of a live process, or None. Not from the owner of /proc/<pid>, which is root for a
    process that a common user made undumpable.
    """
    try:
        with open("/proc/%d/status" % int(pid)) as arq:
            return next(int(linha.split()[1]) for linha in arq if linha.startswith("Uid:"))
    except (OSError, ValueError, IndexError, StopIteration):
        return None


def _do_pid_1(programa):
    """
    True when the (device, inode, generation) is of the program of PID 1, or of the one it sets
    the services up with (systemd-executor, since version 254).
    """
    global _programas_do_pid_1
    # The agent runs in a mount namespace of its own: /proc/1/exe is in the one of PID 1.
    caminhos = (("/proc/1/exe", "/proc/1/mountinfo"),
                (os.path.join(os.path.dirname(_programa(1) or "/"), "systemd-executor"), "/proc/self/mountinfo"))

    def ler():
        return [lida[:3] for lida in (identidade(*c) for c in caminhos) if lida]
    if _programas_do_pid_1 is None:
        _programas_do_pid_1 = ler()
    if not programa or not programa[1]:
        return False
    if not any(mesmo_programa(p, programa) for p in _programas_do_pid_1):
        if not any(_tem_o_inode(c, programa[1]) for c, _m in caminhos):
            return False
        _programas_do_pid_1 = ler()             # an update of systemd, without a reboot
    return any(mesmo_programa(p, programa) for p in _programas_do_pid_1)


def _programa_do(registro):
    """(device, inode, generation) of the program of a record, as the probe read them."""
    return registro.get("exe_dev"), registro.get("exe_ino"), registro.get("exe_ger")


# [F-528] How a child of systemd named "(service)" is exempted from root_sem_trocador (D-071):
#   pid1: by what the kernel says of it: it runs the program of PID 1, or was already root (default);
#   name: also by the name, the parent and the service account (a compromised service account
#         can imitate it);
#   none: never (every systemd child that changes uid to root asks for a capture).
ISENCOES_DO_SYSTEMD = ("pid1", "name", "none")
ISENCAO_PADRAO = "pid1"


def isencao_valida(valor):
    """The systemd exemption in use: the value when it is known, else the default."""
    return valor if valor in ISENCOES_DO_SYSTEMD else ISENCAO_PADRAO


def _troca_por_oficio(registro, isencao=ISENCAO_PADRAO):
    """
    True when the kernel proves that the process became root by a known way.

    [F-593] Until 2026-12-29 the name of the process exempted it, and any program chooses its
    own name: one that called itself sudo became root without firing the rule. Now the proof
    comes from the probe: the process was already root (uid, euid or saved uid), or it runs a
    setuid program that was in the folders of the system when the agent started.

    [F-868] A setuid program from outside the system counts even when it already had the effective
    uid of root: it may have been running before the agent, and drop and take root again.
    """
    marcas = int(registro.get("marcas") or 0)
    comm = str(registro.get("comm") or "")
    isencao = isencao_valida(isencao)
    if registro.get("ppid") == 1 and comm.startswith("(") and comm.endswith(")"):
        if isencao == "none":
            return False
        # [AUD-311] The name alone is not proof: a compromised service account can double-fork
        # and call itself "(x)". It counts only when the operator chose so.
        if isencao == "name" and isinstance(registro.get("uid"), int) and registro.get("uid") < 1000:
            return True
        if marcas & M_CAP_SETUID and _do_pid_1(_programa_do(registro)):
            return True
    if marcas & M_PROG_SETUID:
        return bool(programa_setuid_conhecido(_programa_do(registro)))
    return bool(marcas & M_PRIVILEGIADO)


def virou_root(registro):
    """
    [F-594] The uid or the effective uid became 0: a program with either of them has the powers of root.

    [F-861] The saved uid alone counts too: with it the process is root when it wants, and that
    second change comes from who already had the privilege. [F-882] So does the uid of the files,
    set by setfsuid: the process opens and writes the files of root with it.
    """
    return registro.get("uid") not in (0, None) and (
        0 in (registro.get("uid_novo"), registro.get("euid_novo"))
        or bool(int(registro.get("marcas") or 0) & (M_SALVO_ROOT | M_ARQUIVOS_ROOT)))


def troca_sem_oficio(event, isencao=ISENCAO_PADRAO):
    """[F-594] True when a common user reached root and the kernel shows no known way to it (F-874: isencao)."""
    registro = dict(fatos_do_evento("S", event), uid=int(event.uid), ppid=int(event.ppid),
                    comm=event.comm.decode("utf-8", "backslashreplace"))
    return virou_root(registro) and not _troca_por_oficio(registro, isencao)


def setuid_do_evento(event):
    """[F-886] Path of the setuid program of the system that ran at the change, by its identity; else ""."""
    fatos = fatos_do_evento("S", event)
    return (programa_setuid_conhecido(_programa_do(fatos)) or "") if fatos["marcas"] & M_PROG_SETUID else ""


def programa_do_evento(event):
    """Path of the program that made the change, while the process still runs it; else ""."""
    inode = int(getattr(event, "exe_ino", 0) or 0)
    return (_programa(event.pid) or "") if inode and _tem_o_inode("/proc/%d/exe" % event.pid, inode) else ""


def letras_sem_procedencia(marcas_do_modulo):
    """Letters of a module without a valid signature, out of the tree or forced ("" when none)."""
    return "".join(letra for letra, bit in LETRAS_SEM_PROCEDENCIA if int(marcas_do_modulo or 0) & bit)


def fatos_do_evento(tipo, event):
    """Fields of the record of a credential change, module load or kexec: what the kernel said of the caller."""
    marcas = int(getattr(event, "marcas", 0) or 0)
    fatos = dict((c, int(getattr(event, c, 0) or 0)) for c in ("exe_ino", "exe_dev", "exe_ger"))
    fatos["marcas"] = marcas
    if tipo == "S":
        fatos["uid_novo"] = int(getattr(event, "new_uid", -1))
        fatos["euid_novo"] = int(getattr(event, "new_euid", -1))
        if marcas & M_PROG_SETUID:
            fatos["programa"] = programa_setuid_conhecido(_programa_do(fatos))
        if marcas & M_SALVO_ROOT and not marcas & M_PROG_SETUID:
            fatos["descricao"] = "uid salvo passou a root sem programa setuid: o processo vira root quando quiser"
        elif marcas & M_ARQUIVOS_ROOT and not marcas & M_PROG_SETUID:
            fatos["descricao"] = "uid de arquivos (fsuid) passou a root sem programa setuid: le e grava como root"
        elif (marcas & (M_SALVO_ROOT | M_ARQUIVOS_ROOT) or 0 in (fatos["uid_novo"], fatos["euid_novo"])) and (
                not marcas & M_PRIVILEGIADO or marcas & M_PROG_SETUID and not fatos["programa"]):
            fatos["descricao"] = ("troca para root por programa setuid do sistema" if fatos.get("programa") else
                                  "troca para root por programa setuid fora da lista do sistema"
                                  if marcas & M_PROG_SETUID else "troca para root sem programa setuid")
    elif marcas & M_ACEITO:
        fatos["procedencia"] = letras_sem_procedencia(getattr(event, "valor", 0))
        fatos["descricao"] = ("modulo de kernel carregado, sem assinatura valida ou fora da arvore do kernel"
                              if fatos["procedencia"] else "modulo de kernel carregado")
    elif not marcas & M_PERMITIDO:
        fatos["descricao"] = "chamada de %s sem permissao, recusada pelo kernel" % (
            "carga de modulo" if tipo == "M" else "kexec")
    elif tipo == "M":
        fatos["descricao"] = ("carga automatica de modulo, pedida pelo kernel" if marcas & M_DO_KERNEL
                              else "pedido de carga de modulo de kernel")
    return fatos


FERRAMENTAS_DE_CONTA = frozenset((
    "useradd", "usermod", "userdel", "groupadd", "groupmod", "groupdel",
    "chpasswd", "adduser", "deluser", "newusers", "vipw", "vigr"))
DIRS_INSEGUROS = ("/tmp/", "/dev/shm/", "/var/tmp/", "/run/user/")

REGRAS = {
    "modulo_de_kernel": "modulo de kernel carregado",
    "modulo_sem_procedencia": "modulo de kernel sem assinatura valida ou fora da arvore do kernel",
    "modulo_automatico": "modulo de kernel carregado a pedido do proprio kernel",
    "root_sem_trocador": "processo virou root sem sudo, su ou servico conhecido",
    "memoria_alheia": "leitura de memoria de outro processo",
    "executavel_inseguro": "programa executado de /tmp, /dev/shm ou /var/tmp",
    "conta_alterada": "ferramenta de conta executada (useradd, usermod, ...)",
    "kexec": "kexec_load (troca do kernel em execucao)",
    "tentativa_de_modulo": "tentativa de carga de modulo por usuario comum, nao confirmada",
    "tentativa_de_kexec": "tentativa de troca do kernel (kexec) por usuario comum, nao confirmada",
    "setuid_acima_da_cota": "trocas para root por programa setuid acima da cota do usuario, nao examinadas",
}
# [F-585] The probe sees the call before the kernel accepts it, and any user can make a call
# that is refused. A call of who is not root has a rule, and a quota, of its own: it cannot use
# up the captures of a load made by root. Turned on and off with the rule of root.
TENTATIVA_DE = {"modulo_de_kernel": "tentativa_de_modulo", "kexec": "tentativa_de_kexec"}
# Rules turned on and off with another one: a list written in the configuration keeps its meaning.
SEGUE_A_REGRA = {"tentativa_de_modulo": "modulo_de_kernel", "modulo_automatico": "modulo_de_kernel",
                 "modulo_sem_procedencia": "modulo_de_kernel", "tentativa_de_kexec": "kexec",
                 "setuid_acima_da_cota": "root_sem_trocador"}


def _regra_da_carga(registro):
    """
    Rule of a module load or of a kexec, each one with its own quota of captures.

    [F-797] The kernel loads modules by itself, and a common user can make it do so (a socket of
    a family or an algorithm not in memory yet): these loads arrive with uid 0 and the name
    modprobe, as the ones asked for by root. What tells them apart is the origin, a kernel
    thread. A module without a valid signature or out of the tree has a capture of its own even
    so: who is already root can leave it in /lib/modules and let the kernel load it.
    """
    nome = "modulo_de_kernel" if registro.get("tipo") == "M" else "kexec"
    marcas = registro.get("marcas")
    if marcas is None:
        return nome if registro.get("uid") == 0 else TENTATIVA_DE[nome]
    if marcas & M_ACEITO:
        return "modulo_sem_procedencia" if registro.get("procedencia") else None    # the call had its own rule
    if not marcas & M_PERMITIDO:
        return TENTATIVA_DE[nome]
    return "modulo_automatico" if nome == "modulo_de_kernel" and marcas & M_DO_KERNEL else nome


def em_pasta_insegura(registro):
    """
    [F-595] True when the program of the execution is in a folder anybody can write to.

    The path of the event is the text the program gave to execve: it may be relative, have
    "//" or "..", or be a link. While the process is alive, the kernel tells the program it
    runs and the folder it is in, and what they show goes along in the record (executavel).
    LIMIT: of a process that has already ended, only the text of the event is known, and a
    script reached by a link shows its interpreter.
    """
    arquivo = str(registro.get("arquivo") or "")
    if (sem_voltas(arquivo) or "").startswith(DIRS_INSEGUROS):
        return True
    pid = registro.get("pid")
    if arquivo and not arquivo.startswith("/"):
        try:
            completo = sem_voltas(arquivo, os.readlink("/proc/%d/cwd" % int(pid))) or ""
        except (OSError, TypeError, ValueError):
            completo = ""
        if completo.startswith(DIRS_INSEGUROS):
            registro["executavel"] = completo[:256]
            return True
    programa = _programa(pid) or ""
    if programa.startswith(DIRS_INSEGUROS):
        registro["executavel"] = programa[:256]
        return True
    return False


def _linha_inteira(pid, inicio, uid, limites):
    """
    ([program, argument, ...], whether they are all there) of a live process, only of the one that started at these
    ticks; ([], False) when it is not it.
    """
    try:
        with open("/proc/%d/cmdline" % pid, "rb") as arq:
            with open("/proc/%d/stat" % pid, "r", errors="replace") as estado:
                ticks = int(estado.read().rpartition(")")[2].split()[19])
            if inicio and ticks != inicio:
                return [], False
            _bruto, linha, _lida, toda = limites.linha_de_comando(pid, uid, arq)
    except (OSError, ValueError, IndexError):
        return [], False
    return linha, toda


def _do_instalador(caminho, ppid):
    """Installation script started by the package manager of the system: the facts of the live parent."""
    abertos = []
    try:
        pasta = "/proc/%d/fd" % int(ppid)
        for fd in os.listdir(pasta)[:256]:
            try:
                abertos.append(os.readlink(os.path.join(pasta, fd)))
            except OSError:
                continue
    except (OSError, TypeError, ValueError):
        pass
    return e_script_de_instalacao(caminho, _programa(ppid), _uid_do_processo(ppid), abertos)


def script_de_pasta_insegura(registro, inicio=0, limites=None):
    """
    [F-892] Path of the script in a temporary folder that the interpreter of the record runs, or None.

    By the same rule of the capture (temp_exec.py). When the arguments arrived cut, by the whole line of
    the process while it is alive. LIMIT: of one that has already ended, only what arrived is known.
    PARAMETER limites: what each user has already used of the reading of long lines (Tetos).
    """
    arquivo, pid = str(registro.get("arquivo") or ""), int(registro.get("pid") or 0)
    if not interpreta(arquivo):
        return None
    args = registro.get("args") or ""
    linha = [arquivo] + list(getattr(args, "lista", None) or args.split())
    cortada = linha_cortada(args)
    inteira, toda = _linha_inteira(pid, inicio, registro.get("uid"), limites or Tetos()) if cortada else (linha, True)
    try:
        pasta = os.readlink("/proc/%d/cwd" % pid)
    except OSError:
        pasta = None
    caminho = programa_em_pasta_temporaria(inteira, pasta) if toda else \
        programa_de_linha_cortada(inteira + [CORTE], (), pasta)[0]
    if not caminho and cortada:
        caminho = programa_de_linha_cortada(linha, (), pasta)[0]
    if not caminho or (caminho.startswith("/var/tmp/rpm-tmp.") and _do_instalador(caminho, registro.get("ppid"))):
        return None
    return caminho


def modo_da_config(config):
    """Probe mode in the agent configuration; the default when missing or invalid."""
    valor = str(((config or {}).get("daemon") or {}).get("probe_mode") or "").strip().lower()
    return valor if valor in MODOS else MODO_PADRAO


def regra_disparada(registro, ligadas=None, isencao=ISENCAO_PADRAO):
    """
    Name of the trigger rule the record fires, or None.

    PARAMETER registro: dict from registro_do_evento.
    PARAMETER ligadas: set of active RULE names (None: all).
    PARAMETER isencao: exemption of the systemd children (ISENCOES_DO_SYSTEMD).
    """
    tipo = registro.get("tipo")
    comm = str(registro.get("comm") or "")
    arquivo = str(registro.get("arquivo") or "")
    candidatos = []
    if tipo in ("M", "K"):
        nome = "modulo_de_kernel" if tipo == "M" else "kexec"
        if ligadas is not None and nome not in ligadas:
            return None
        return _regra_da_carga(registro)
    if tipo == "P":
        candidatos.append("memoria_alheia")
    elif tipo == "S" and registro.get("cortados"):
        # [F-800] A planted setuid program may be among the changes that were not examined.
        if ligadas is None or SEGUE_A_REGRA["setuid_acima_da_cota"] in ligadas:
            candidatos, ligadas = ["setuid_acima_da_cota"], None
    elif tipo == "S":
        if virou_root(registro) and not _troca_por_oficio(registro, isencao):
            candidatos.append("root_sem_trocador")
    elif tipo == "E":
        if em_pasta_insegura(registro):
            candidatos.append("executavel_inseguro")
        if os.path.basename(arquivo) in FERRAMENTAS_DE_CONTA:
            candidatos.append("conta_alterada")
    for nome in candidatos:
        if ligadas is None or nome in ligadas:
            return nome
    return None


class RegistrosComReserva(object):
    """
    [F-584] Records under one ceiling, in which no user takes the guaranteed part of another.

    A guarantee that is not in use is available to anybody, and comes back when its owner
    needs it: with the room full, the record that leaves is of the user that holds the most
    above what is guaranteed to it. Of that user, first one without a trigger, then one of
    the rule in which it holds the most. Until 2.0.3 the first ones to arrive took the whole
    room; until 2026-12-29 the room was divided by rule, and one user with a trigger pushed
    out every record without a trigger of the others, root included.
    """

    def __init__(self, maximo, dono=None):
        self.maximo = int(maximo)
        self.garantia = self.maximo // PARTES_DA_RESERVA
        self._dono = dono or (lambda uid: uid)
        self._donos = set()
        # {(has trigger, rule or event type): {owner: [(order, record)]}}
        self.grupos = {}
        self._com, self._sem = {}, {}       # {owner: records with and without a trigger}
        self.quantos = 0
        self._ordem = 0
        self.descartados = 0
        self.descartados_por = {}

    def guardar(self, registro, gatilho, nome):
        """Keeps the record of the event type or rule `nome`; above the ceiling, one leaves."""
        uid = registro.get("uid")
        dono = None if uid is None else self._dono(uid)      # None: the user is not known, a place of its own
        if dono != 0 and dono not in self._donos:
            if len(self._donos) < MAX_USUARIOS_NOS_REGISTROS:
                self._donos.add(dono)
            else:
                dono = OUTROS_USUARIOS
        self._ordem += 1
        self.grupos.setdefault((gatilho, nome), {}).setdefault(dono, []).append((self._ordem, registro))
        conta = self._com if gatilho else self._sem
        conta[dono] = conta.get(dono, 0) + 1
        self.quantos += 1
        if self.quantos > self.maximo:
            self._descartar_um()

    def _descartar_um(self):
        """The newest record of whoever holds the most above its guarantee leaves, and is counted."""
        comuns = sum(1 for dono, n in self._sem.items() if n and dono != 0)
        parte = self.garantia // max(1, comuns)

        def acima(dono):
            com, sem = self._com.get(dono, 0), self._sem.get(dono, 0)
            return com + sem - self.garantia if dono == 0 else com + max(0, sem - parte)
        dono = max(set(self._com) | set(self._sem), key=lambda d: (acima(d), str(d)))
        sem = self._sem.get(dono, 0)
        gatilho = not (sem if dono == 0 else sem > parte)
        grupo = max((g for g in self.grupos if g[0] is gatilho), key=lambda g: len(self.grupos[g].get(dono, ())))
        self.grupos[grupo][dono].pop()
        (self._com if gatilho else self._sem)[dono] -= 1
        self.quantos -= 1
        self.descartados += 1
        chave = grupo + (dono,)
        self.descartados_por[chave] = self.descartados_por.get(chave, 0) + 1

    def em_ordem(self):
        """The records kept, in the order in which they arrived."""
        return [registro for _ordem, registro in
                sorted((par for donos in self.grupos.values() for lista in donos.values() for par in lista),
                       key=lambda par: par[0])]


class Vigilancia(object):
    """
    Records kept between two captures, with a ceiling and a count of what went past
    the ceiling. One instance per agent; recolher() delivers and resets.
    """

    def __init__(self, maximo=MAX_REGISTROS, regras=None, agora=time.time):
        self.maximo = int(maximo)
        self.regras = set(regras) if regras is not None else None
        self.escalada = None         # [F-528] the Escalada whose systemd exemption applies
        self._agora = agora
        self._registros = self._novos_registros()
        self._execucoes_recusadas = 0
        self._temporarios_do_servidor = 0
        self._novos_somados()
        self._linhas_em_parte, self._limites = 0, None
        self._novos_limites()
        self._desde = agora()
        self._interrupcoes = []
        self._guardado_em = None

    def _novos_registros(self):
        """An empty room. The ranges of /etc/subuid are read again: accounts come and go."""
        return RegistrosComReserva(self.maximo, Tetos().dono)

    def _novos_somados(self, somados=None):
        """Room of the sums per process, empty or with what guardar_em left (their users are not known)."""
        self._somados = dict(somados or {})
        self._somados_descartados = 0
        self._somados_fora = {}                                         # {account: measures not kept}
        self._somados_por_dono = {None: len(self._somados)} if self._somados else {}

    def _cabe_mais_um_somado(self, dono):
        """[F-872] A common user has up to a quarter of the room, and all of them together three quarters."""
        total, parte = len(self._somados), max(1, MAX_PROCESSOS_SOMADOS // 4)
        if total >= MAX_PROCESSOS_SOMADOS:
            return False
        if dono == 0:
            return True
        comuns = total - self._somados_por_dono.get(0, 0)
        return self._somados_por_dono.get(dono, 0) < parte and comuns < max(1, MAX_PROCESSOS_SOMADOS - parte)

    def registrar(self, registro):
        """Keeps the record and returns the rule it fires, or None."""
        regra = regra_disparada(registro, self.regras,
                                getattr(self.escalada, "isencao_systemd", ISENCAO_PADRAO))
        if regra is not None:
            registro["gatilho"] = regra
        self._registros.guardar(registro, regra is not None, regra or registro.get("tipo"))
        return regra

    def script_de_pasta_insegura(self, registro, inicio=0):
        """[F-892] Rule fired by a record already kept, now that its arguments are known, or None."""
        regra = "executavel_inseguro"
        if registro.get("gatilho") or (self.regras is not None and regra not in self.regras):
            return None
        if not 0 <= self._agora() - self._limites_desde < INTERVALO_DAS_LINHAS_S:
            self._novos_limites()
        caminho = script_de_pasta_insegura(registro, inicio, self._limites)
        if not caminho:
            return None
        registro["gatilho"] = regra
        if caminho not in str(registro.get("args") or "").split():
            registro["executavel"] = caminho[:256]
        return regra

    def _novos_limites(self):
        """[F-895] The part of each user in the reading of long command lines starts again."""
        self._linhas_em_parte += self._limites.linhas_em_parte if self._limites else 0
        self._limites, self._limites_desde = Tetos(), self._agora()

    def contar_recusada(self):
        """[F-612] A request to execute a program the kernel refused: counted, not recorded."""
        self._execucoes_recusadas += 1

    def somar(self, pid, comm, tipo, valor=0, arquivo="", inicio=0, uid=None):
        """
        Continuous mode: I/O, network and opened files summed per process.

        PARAMETER uid: user of the process; read in /proc when the event does not say it.
        PARAMETER inicio: start of the process, in the ticks of the kernel. [F-704] Another process
                  with the same PID is another sum, with "PID/start" as its key.
        """
        chave = str(int(pid))
        if inicio and self._somados.get(chave, {}).get("inicio", inicio) != inicio:
            chave = "%s/%d" % (chave, inicio)
        if chave not in self._somados:
            if uid is None:
                uid = _uid_do_processo(pid)
            dono = None if uid is None else self._registros._dono(uid)
            if not self._cabe_mais_um_somado(dono):
                self._somados_descartados += 1
                self._somados_fora[dono] = self._somados_fora.get(dono, 0) + 1
                return
            self._somados_por_dono[dono] = self._somados_por_dono.get(dono, 0) + 1
        item = self._somados.setdefault(chave, {"comm": comm, "lidos": 0, "gravados": 0, "arquivos": []})
        if inicio:
            item["inicio"] = inicio
        if tipo == "R":
            item["lidos"] += int(valor or 0)
        elif tipo == "W":
            item["gravados"] += int(valor or 0)
        elif tipo in ("TX", "RX"):
            chave = "enviados" if tipo == "TX" else "recebidos"
            item[chave] = item.get(chave, 0) + int(valor or 0)
        elif tipo == "O" and arquivo and arquivo not in item["arquivos"]:
            if len(item["arquivos"]) < MAX_ARQUIVOS_POR_PROCESSO:
                item["arquivos"].append(arquivo)
            else:
                item["arquivos_fora"] = item.get("arquivos_fora", 0) + 1

    def contar_temporario(self):
        """[F-400] A temporary file of the server database: counted, not recorded."""
        self._temporarios_do_servidor += 1

    def guardar_em(self, caminho, modo):
        """
        [F-605] Writes what no capture has taken yet, when the agent stops. Without it, the
        records between the last capture and the stop were lost with the process.
        """
        if not self._registros.quantos and not self._registros.descartados and not self._somados:
            return False
        texto = json.dumps(self.recolher(modo))
        provisorio = "%s.%d" % (caminho, os.getpid())
        with os.fdopen(os.open(provisorio, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as arq:
            arq.write(texto)
        os.replace(provisorio, caminho)
        return True

    def retomar(self, caminho):
        """
        [F-605] Brings back what guardar_em left; it goes in the next capture, which removes the
        file. The time without the agent goes along, as an interruption.
        """
        try:
            with open(caminho, "r") as arq:
                bloco = json.load(arq)
            registros = [r for r in bloco["registros"] if isinstance(r, dict)]
            desde, ate = float(bloco["desde"]), float(bloco["ate"])
        except (IOError, OSError, ValueError, TypeError, KeyError):
            return 0
        for registro in registros:
            self._registros.guardar(registro, "gatilho" in registro, registro.get("gatilho") or registro.get("tipo"))
        for perda in bloco.get("descartados_por") or []:
            chave = (bool(perda.get("regra")), perda.get("regra") or perda.get("tipo"), perda.get("uid"))
            por = self._registros.descartados_por
            por[chave] = por.get(chave, 0) + int(perda.get("quantos") or 0)
        self._registros.descartados += int(bloco.get("descartados") or 0)
        self._novos_somados(bloco.get("somados_por_processo"))
        self._somados_descartados = int(bloco.get("somados_descartados") or 0)
        self._interrupcoes = list(bloco.get("interrupcoes") or []) + [[ate, self._desde]]
        self._desde, self._guardado_em = desde, caminho
        return len(registros)

    def recolher(self, modo):
        """Block that goes in the next capture; resets the accumulated data."""
        agora = self._agora()
        guardados = self._registros
        bloco = {"modo": modo, "desde": self._desde, "ate": agora,
                 "registros": guardados.em_ordem(), "descartados": guardados.descartados}
        if guardados.descartados_por:
            bloco["descartados_por"] = [
                {"regra": nome if gatilho else "", "tipo": "" if gatilho else nome, "uid": uid, "quantos": n}
                for (gatilho, nome, uid), n in sorted(guardados.descartados_por.items(), key=lambda i: -i[1])]
        if self._somados:
            bloco["somados_por_processo"] = dict(self._somados)
        if self._somados_descartados:
            bloco["somados_descartados"] = self._somados_descartados
            bloco["somados_descartados_por"] = [
                {"uid": uid, "quantos": n} for uid, n in
                sorted(self._somados_fora.items(), key=lambda i: -i[1])[:MAX_USUARIOS_NOS_REGISTROS]]
        if self._temporarios_do_servidor:
            bloco["temporarios_do_servidor"] = self._temporarios_do_servidor
        if self._execucoes_recusadas:
            bloco["execucoes_recusadas"] = self._execucoes_recusadas
        self._novos_limites()
        if self._linhas_em_parte:
            bloco["linhas_em_parte"] = self._linhas_em_parte
            self._linhas_em_parte = 0
        if self._interrupcoes:
            bloco["interrupcoes"] = self._interrupcoes
        self._interrupcoes = []
        if self._guardado_em:
            try:
                os.unlink(self._guardado_em)
            except OSError:
                pass
            self._guardado_em = None
        self._temporarios_do_servidor = 0
        self._registros = self._novos_registros()
        self._execucoes_recusadas = 0
        self._novos_somados()
        self._desde = agora
        return bloco


def _marca_do_arquivo(caminho):
    """Inode, size and date of the file; None when there is no file to read."""
    try:
        st = os.stat(caminho)
    except (OSError, ValueError):
        return None
    return st.st_ino, st.st_size, st.st_mtime_ns


def _banco_do_servidor(caminho_config):
    """
    Path of the server database, from memory while the file does not change.

    An absent file and an invalid one are answers too: they are kept the same way, and the
    message of the loader comes out once per version of the file, not once per event.
    """
    guardado, agora = _banco_guardado, _relogio()
    mesmo = guardado["caminho"] == caminho_config
    if mesmo and 0 <= agora - guardado["quando"] < INTERVALO_DE_CONSULTA_S:
        return guardado["banco"]
    # Taken before the read: a change in between gives another mark in the next look.
    marca = _marca_do_arquivo(caminho_config)
    if not mesmo or marca != guardado["marca"]:
        guardado.update(caminho=caminho_config, marca=marca,
                        banco=_ler_banco_do_servidor(caminho_config) if marca else None)
    guardado["quando"] = agora
    return guardado["banco"]


def _ler_banco_do_servidor(caminho_config):
    """Path of the server database, as event U shows it; None if not SQLite."""
    try:
        from src.utils.config_loader import load_config
        guarda = (load_config(caminho_config) or {}).get("storage") or {}
    except (Exception, SystemExit):
        return None
    if str(guarda.get("type") or "sqlite").lower() != "sqlite" or not guarda.get("sqlite_path"):
        return None
    pasta, nome = os.path.split(str(guarda["sqlite_path"]))
    _banco_guardado["arquivo"] = str(guarda["sqlite_path"])
    return os.path.join(os.path.realpath(pasta), nome)


def temporario_do_servidor(pid, arquivo, config=CONFIG_DO_SERVIDOR, proc="/proc", uid=0):
    """
    [F-400] True when the removed file is a SQLite temporary of the server database
    and the process is the sys-inspector server.

    With server and agent on the same machine, 228 of the 276 records of an
    interval were these removals. The name is compared first, with the one kept in
    memory, so nothing is read for any other file, whoever removes it; in doubt, the
    event stays as a record.

    [F-599] The command line is written by the process itself: the removal by any user but the
    one that owns the database of the server, known by the kernel, is always a record.
    [F-700] The path is compared whole. Of one with more folders than the probe reads, what the
    probe read is compared.
    """
    nome = str(arquivo or "")
    if not nome.endswith(SUFIXOS_DO_BANCO):
        return False
    banco, nome = _banco_do_servidor(config), nome.rsplit("-", 1)[0]
    if not banco or not (banco.endswith(nome[3:]) if nome.startswith(".../") else banco == nome):
        return False
    try:
        if uid != 0 and uid != os.stat(_banco_guardado["arquivo"]).st_uid:
            return False
        with open("%s/%d/cmdline" % (proc, int(pid)), "rb") as fh:
            args = fh.read(4096).split(b"\0")
    except (IOError, OSError, ValueError):
        return False
    return b"--mode" in args[:-1] and args[args.index(b"--mode") + 1] == b"server"


def registro_do_evento(tipo, pid, ppid, uid, comm, arquivo="", agora=None, **extra):
    """Durable record of a kernel event observed outside the window."""
    reg = {"ts": float(agora if agora is not None else time.time()), "tipo": tipo,
           "descricao": NOME_DO_TIPO.get(tipo, tipo), "pid": int(pid), "ppid": int(ppid),
           "uid": None if uid is None else int(uid), "comm": str(comm or "")[:16], "arquivo": str(arquivo or "")[:256]}
    for chave, valor in extra.items():
        if valor not in (None, ""):
            reg[chave] = valor
    return reg


# ------------------------------------------------------------------------------
# ESCALADA
# ------------------------------------------------------------------------------
# Rules whose event only root can cause: they name the capture when others wait with them.
REGRAS_DE_ROOT = ("modulo_sem_procedencia", "modulo_de_kernel", "kexec")
# Captures of a whole chain: this many times max_chain, plus the first one of each rule.
FATOR_DO_GERAL = 2


MAX_REGRAS_SUGERIDAS = 20


def juntar_por_regra(antigas, novas):
    """
    [F-598] The suggestions with one line per rule: the first instant and description, how many
    times it was asked for (quantos) and the last instant (ultima). Until 2026-12-29 only the
    last 20 were kept, and a program run in a loop erased the ones of the other rules.
    """
    por_regra = collections.OrderedDict()
    for sugestao in list(antigas or []) + list(novas or []):
        gatilho = sugestao.get("gatilho") if isinstance(sugestao.get("gatilho"), dict) else sugestao
        regra = str(gatilho.get("regra") or "?")
        vezes = _inteiro(sugestao.get("quantos"), 1, 1, 10 ** 9)
        ultima = sugestao.get("ultima") or sugestao.get("quando")
        if regra in por_regra:
            junta = por_regra[regra]
            junta["quantos"] = junta.get("quantos", 1) + vezes
            junta["ultima"] = max(ultima or 0, junta.get("ultima") or junta.get("quando") or 0)
        elif len(por_regra) < MAX_REGRAS_SUGERIDAS:
            por_regra[regra] = dict(sugestao, **({"quantos": vezes, "ultima": ultima} if vezes > 1 else {}))
    return list(por_regra.values())


class CargaNoKernel(object):
    """
    [F-585] Tells whether a call seen by the probe changed the kernel: a module that was not in
    /proc/modules, or a kernel image loaded by kexec. It is the second source: the probe on the
    module_load tracepoint already names each module the kernel accepted.

    [F-797] A new module that an automatic load explains is not blamed on the refused call of
    somebody else, which would spend the captures of root. Without a valid signature or out of
    the tree, it asks for a capture anyway.
    """

    ESPERA = 10.0                # a module enters the list some time after the call
    ARQUIVOS_DO_KEXEC = ("/sys/kernel/kexec_loaded", "/sys/kernel/kexec_crash_loaded")

    def __init__(self, modulos="/proc/modules", agora=time.time):
        self._modulos = modulos
        self._agora = agora
        self._ate = 0.0
        self._do_root = self._automatica = 0.0
        self._aceitos = collections.OrderedDict()       # {module already seen by the tracepoint: None}
        self._visto = self._ler()

    def _ler(self):
        """({module: its letters}, images loaded by kexec); a part that cannot be read is None."""
        try:
            with open(self._modulos, "r", errors="replace") as arq:
                nomes = {}
                for linha in arq:
                    campos = linha.split()
                    if campos:                      # the letters come last: "nome ... Live 0x0 (OE)"
                        nomes[campos[0]] = campos[-1].strip("()") if campos[-1].startswith("(") else ""
        except (IOError, OSError):
            nomes = None
        imagens = set()
        for caminho in self.ARQUIVOS_DO_KEXEC:
            try:
                with open(caminho, "r", errors="replace") as arq:
                    if arq.read(8).strip() not in ("", "0"):
                        imagens.add(os.path.basename(caminho))
            except (IOError, OSError):
                continue
        return nomes, frozenset(imagens)

    def anotar(self, registro):
        """A load or kexec call arrived: the list is worth reading for the next seconds."""
        if registro.get("tipo") in ("M", "K"):
            self._ate = self._agora() + self.ESPERA
            marcas = registro.get("marcas")
            if marcas is not None and marcas & M_ACEITO:
                self._aceitos[registro.get("arquivo")] = None
                while len(self._aceitos) > 1000:
                    self._aceitos.popitem(last=False)
            elif _regra_da_carga(registro) == "modulo_automatico":
                self._automatica = self._agora()
            elif registro.get("uid") == 0 if marcas is None else marcas & M_PERMITIDO:
                self._do_root = self._agora()      # it already has its own trigger

    def conferir(self):
        """[trigger] of what entered the kernel since the last look; nothing is read without a call."""
        agora = self._agora()
        if agora > self._ate:
            return []
        antes, self._visto = self._visto, self._ler()
        gatilhos = []
        novos = [] if None in (self._visto[0], antes[0]) else sorted(
            set(self._visto[0]) - set(antes[0]) - set(self._aceitos))
        suspeitos = [n for n in novos if set(self._visto[0][n]) & set("FOE")]
        if suspeitos:
            gatilhos.append({"regra": "modulo_sem_procedencia", "modulos": suspeitos,
                             "descricao": REGRAS["modulo_sem_procedencia"] + ": " + ", ".join(suspeitos)[:200]})
        if agora - self._do_root < self.ESPERA:
            return gatilhos
        novos = [n for n in novos if n not in suspeitos]
        if novos and agora - self._automatica >= self.ESPERA:
            gatilhos.append({"regra": "modulo_de_kernel", "modulos": novos,
                             "descricao": "modulo de kernel carregado, confirmado pela lista de modulos: %s"
                                          % ", ".join(novos)[:200]})
        if self._visto[1] - antes[1]:
            gatilhos.append({"regra": "kexec", "descricao": "imagem de kernel carregada por kexec, confirmada"})
        return gatilhos


class Escalada(object):
    """
    Escalation limits: each trigger asks for a full capture; each NEW
    finding of it asks for the next. Locks: minimum interval between escalation
    captures, maximum number of captures of a chain and maximum duration of a chain.

    [F-585] The maximum (max_chain) is per rule, and the chain as a whole has
    FATOR_DO_GERAL times it. The first capture of each rule does not depend on the
    whole: programs run from /tmp by a common user no longer leave the load of a kernel
    module without its capture, as with the single count of 2.0.3. Rules that wait
    together are served by one capture, which names them all.

    [F-582] A trigger refused by the ceiling, or ignored during the test scenario, is
    counted by rule. The log gets one line when that starts and one with the totals
    when it ends (recolher_avisos): the record of each event stays in the capture, and
    a program run in a loop does not fill the log.
    """

    def __init__(self, config=None, agora=time.time):
        cfg = (((config or {}).get("daemon") or {}).get("escalation") or {})
        self.ligada = bool(cfg.get("enabled", True))
        self.intervalo_minimo = _inteiro(cfg.get("min_interval"), 120, 30, 86400)
        self.max_cadeia = _inteiro(cfg.get("max_chain"), 3, 1, 20)
        self.janela_da_cadeia = _inteiro(cfg.get("chain_window"), 3600, 60, 86400)
        self.duracao = _inteiro(cfg.get("capture_duration"), 30, 5, 600)
        regras = cfg.get("rules")
        self.regras = (set(r for r in regras if r in REGRAS)
                       if isinstance(regras, (list, tuple)) else set(REGRAS))
        # [C-113] auto: the trigger becomes a capture; suggest: it becomes a suggestion for the
        # operator to decide on the screen. [C-115] recipe: how many captures.
        self.modo = cfg.get("mode") if cfg.get("mode") in ("auto", "suggest") else "auto"
        self.receita = cfg.get("recipe") if cfg.get("recipe") in ("agora", "rajada") else "agora"
        self.isencao_systemd = isencao_valida(cfg.get("systemd_exemption"))
        self.sugestoes = []
        self._agora = agora
        # [AUD-074] The trigger arrives through the probe reading thread and the main
        # loop consumes it: the escalation state only changes under the lock.
        self._trava = threading.RLock()
        self._pendentes = collections.OrderedDict()     # {rule: first trigger}
        self._ultima = 0.0
        self._cadeia = 0                 # captures of the chain, of any rule
        self._por_regra = {}             # {rule: captures of the chain}
        self._inicio_cadeia = 0.0
        self.teto_atingido = None        # {quando, cadeia, max_cadeia, recusados: {rule: n}}
        self._no_cenario = None          # {rule: n} while the scenario runs
        self._avisos = []

    @property
    def pendente(self):
        """The trigger that names the next capture: one that only root causes, else the first."""
        for regra in REGRAS_DE_ROOT:
            if regra in self._pendentes:
                return self._pendentes[regra]
        return next(iter(self._pendentes.values()), None)

    @property
    def max_geral(self):
        return self.max_cadeia * FATOR_DO_GERAL

    def _cabe(self, regra):
        """True when the chain still has a capture for the rule. Under the lock."""
        feitas = self._por_regra.get(regra, 0)
        return not feitas or (feitas < self.max_cadeia and self._cadeia < self.max_geral)

    def _contar(self, contagem, gatilho):
        regra = str(gatilho.get("regra") or "?")
        contagem[regra] = contagem.get(regra, 0) + 1

    def _fechar_teto(self):
        """The ceiling no longer holds: the totals go to the log. Under the lock."""
        if self.teto_atingido is not None:
            self._avisos.append({"aviso": "fim_do_teto", "por_regra": self.teto_atingido["recusados"]})
            self.teto_atingido = None

    def _terminar_cadeia(self):
        self._fechar_teto()
        self._cadeia = 0
        self._por_regra = {}
        self._inicio_cadeia = 0.0

    def _vencer_cadeia(self, agora):
        if self._inicio_cadeia and agora - self._inicio_cadeia > self.janela_da_cadeia:
            self._terminar_cadeia()

    def ignorar_no_cenario(self, gatilho):
        """A trigger during the test scenario: counted, and it asks for nothing."""
        with self._trava:
            if self._no_cenario is None:
                self._no_cenario = {}
                self._avisos.append({"aviso": "cenario", "descricao": gatilho.get("descricao")})
            self._contar(self._no_cenario, gatilho)

    def recolher_avisos(self, cenario_de_pe=False, parando=False):
        """
        What the log still has to say, in order; empties the list.

        Called by the main loop too: a chain expires, and a scenario ends, without
        any trigger arriving afterwards. parando: the agent is stopping.
        """
        with self._trava:
            self._vencer_cadeia(self._agora())
            if parando:
                self._fechar_teto()
            if self._no_cenario is not None and (parando or not cenario_de_pe):
                self._avisos.append({"aviso": "fim_do_cenario", "por_regra": self._no_cenario})
                self._no_cenario = None
            avisos, self._avisos = self._avisos, []
        return avisos

    def pedir(self, gatilho):
        """
        Asks for an escalation capture. Returns True when the request stays pending.
        gatilho: dict with rule and description, and the record or finding that caused it.
        """
        if not self.ligada:
            return False
        with self._trava:
            agora = self._agora()
            if self.modo == "suggest":
                # [C-113] Nothing is captured on its own: the request stays as a
                # suggestion, sent in the heartbeat, and the operator decides.
                self.sugestoes = juntar_por_regra(self.sugestoes, [{"quando": agora, "gatilho": gatilho}])
                return False
            self._vencer_cadeia(agora)
            regra = str(gatilho.get("regra") or "?")
            if regra in self._pendentes:
                return True
            if not self._cabe(regra):
                if self.teto_atingido is None:
                    self.teto_atingido = {"quando": agora, "cadeia": self._cadeia,
                                          "max_cadeia": self.max_cadeia, "recusados": {}}
                if regra not in self.teto_atingido["recusados"]:
                    self._avisos.append({"aviso": "teto", "max_cadeia": self.max_cadeia, "max_geral": self.max_geral,
                                         "regra": regra, "descricao": gatilho.get("descricao")})
                self._contar(self.teto_atingido["recusados"], gatilho)
                return False
            self._pendentes[regra] = gatilho
            return True

    def aplicar(self, ajustes):
        """
        [C-112] Per-agent adjustments coming from the server, already validated (dict
        key -> value). A missing key keeps the current value.
        """
        with self._trava:
            if "enabled" in ajustes:
                self.ligada = bool(ajustes["enabled"])
            if ajustes.get("mode") in ("auto", "suggest"):
                self.modo = ajustes["mode"]
            if ajustes.get("recipe") in ("agora", "rajada"):
                self.receita = ajustes["recipe"]
            if ajustes.get("systemd_exemption") in ISENCOES_DO_SYSTEMD:
                self.isencao_systemd = ajustes["systemd_exemption"]
            if "min_interval" in ajustes:
                self.intervalo_minimo = _inteiro(ajustes["min_interval"], 120, 30, 86400)
            if "max_chain" in ajustes:
                self.max_cadeia = _inteiro(ajustes["max_chain"], 3, 1, 20)
            if "capture_duration" in ajustes:
                self.duracao = _inteiro(ajustes["capture_duration"], 30, 5, 600)
            # The ceiling refuses nothing any more: turned off, only suggesting, or raised.
            recusados = (self.teto_atingido or {}).get("recusados") or {}
            if not self.ligada or self.modo == "suggest" or any(self._cabe(regra) for regra in recusados):
                self._fechar_teto()

    def recolher_sugestoes(self):
        """Suggestions accumulated since the last heartbeat (and empties them)."""
        with self._trava:
            saida, self.sugestoes = self.sugestoes, []
        return saida

    def devolver_sugestoes(self, sugestoes):
        """[AUD-116] Undelivered suggestions go back to the queue, under the lock."""
        with self._trava:
            self.sugestoes = juntar_por_regra(sugestoes, self.sugestoes)

    def tem_pendente(self, regra=None):
        """There is an escalation waiting, of any rule or of this one (read under the lock)."""
        with self._trava:
            return regra in self._pendentes if regra else bool(self._pendentes)

    def pronta(self):
        """Trigger to serve now, respecting the minimum interval, or None."""
        with self._trava:
            if not self._pendentes:
                return None
            if self._ultima and self._agora() - self._ultima < self.intervalo_minimo:
                return None
            return self.pendente

    def iniciar(self):
        """The escalation capture started: consumes the pending ones, advances the chain."""
        with self._trava:
            gatilho = self.pendente
            outros = [g for g in self._pendentes.values() if g is not gatilho]
            for regra in self._pendentes:
                self._por_regra[regra] = self._por_regra.get(regra, 0) + 1
            self._pendentes.clear()
            agora = self._agora()
            if not self._cadeia:
                self._inicio_cadeia = agora
            self._cadeia += 1
            self._ultima = agora
            regra = str((gatilho or {}).get("regra") or "?")
            cadeia, total = self._por_regra.get(regra, 1), self._cadeia
        from src.core.heartbeat import RECEITAS
        receita = RECEITAS.get(self.receita) or RECEITAS["agora"]
        return {"gatilho": gatilho, "outros_gatilhos": outros, "cadeia": cadeia, "max_cadeia": self.max_cadeia,
                "total_da_cadeia": total, "max_geral": self.max_geral,
                "intervalo_minimo": self.intervalo_minimo,
                "duracao": receita["duracao"] or self.duracao,
                "receita": self.receita, "capturas": receita["capturas"]}

    def encerrar_cadeia(self):
        """No new finding: the chain ends and the next escalation starts again from 1."""
        with self._trava:
            self._terminar_cadeia()


def chave_do_achado(achado):
    """Identity of a finding to tell whether it is new."""
    return (str(achado.get("title") or ""), str(achado.get("target") or ""))


def achados_novos(achados, conhecidos, severidades=("Critical", "High", "Medium")):
    """Findings of severity Medium or above that were not in `conhecidos`."""
    return [a for a in (achados or []) if a.get("severity") in severidades
            and chave_do_achado(a) not in conhecidos]


def _inteiro(valor, padrao, minimo, maximo):
    try:
        numero = int(valor)
    except (TypeError, ValueError):
        return padrao
    return max(minimo, min(maximo, numero))
