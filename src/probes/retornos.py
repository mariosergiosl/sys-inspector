# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/probes/retornos.py
# DESCRIPTION: Return probes with room for many simultaneous calls, the returns the kernel
#              missed (F-697), and the runs of the probes it skipped (F-883).
#
# WHY: A kretprobe follows a fixed number of calls at the same time, and a return above it
#      never reaches the probe: bytes, operations and accepted connections stay out of the
#      sums. The number can only be asked for through the tracing folder of the kernel, which
#      also counts what was missed (kprobe_profile). Until 2026-12-30 the CO-RE engine kept
#      the kernel default where fexit was refused, and neither engine read that count.
#
# LIMITS: Without the tracing folder (a container that does not mount it) the default is what
#      there is, and the functions left with it are named in the capture.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import binascii
import os
import platform
import re

GRUPO = "sys_inspector"
SIMULTANEOS = 4096
FUNCOES = ("vfs_read", "vfs_write", "vfs_readv", "vfs_writev", "inet_csk_accept")
PASTAS = ("/sys/kernel/tracing", "/sys/kernel/debug/tracing")
# r_<function>_bcc_<pid> is the name BCC gives; r_<function>_si_<pid>_<random> is the one from here.
_NOME = re.compile(r"^r_(\w+?)_(?:bcc_(\d+)|si_(\d+)_[0-9a-f]+)$")


def pasta_do_rastreio(pastas=PASTAS):
    """The tracing folder, or None when it is not mounted."""
    for pasta in pastas:
        if os.path.exists(os.path.join(pasta, "kprobe_events")):
            return pasta
    return None


def _escrever(pasta, linha):
    # Not open(..., "a"): it seeks to the end of the file, and the kernel refuses that here.
    fd = os.open(os.path.join(pasta, "kprobe_events"), os.O_WRONLY | os.O_APPEND)
    try:
        os.write(fd, (linha + "\n").encode("ascii"))
    finally:
        os.close(fd)


def criar(funcao, simultaneos, pasta=None):
    """Name of a new return event of the function, in GRUPO. Raises OSError when refused."""
    pasta = pasta or pasta_do_rastreio()
    if pasta is None:
        raise OSError("tracefs nao montado")
    # The PID may repeat in another container: two agents never share a name.
    nome = "r_%s_si_%d_%s" % (funcao, os.getpid(), binascii.hexlify(os.urandom(4)).decode("ascii"))
    _escrever(pasta, "r%d:%s/%s %s" % (simultaneos, GRUPO, nome, funcao))
    return nome


def remover(nome, pasta=None, grupo=GRUPO):
    pasta = pasta or pasta_do_rastreio()
    if pasta is not None:
        _escrever(pasta, "-:%s/%s" % (grupo, nome))


def limpar_abandonados(pasta=None, vivo=lambda pid: os.path.exists("/proc/%d" % pid)):
    """
    [F-803] Removes the return events an agent killed without the chance to detach left.

    Each one holds memory of the kernel for SIMULTANEOS calls until the next boot, and every
    kill added five. Those of BCC are recognised by the function and by that number, which is
    not a default of any tool. An event in use is refused by the kernel, and stays.
    """
    pasta, fora = pasta or pasta_do_rastreio(), 0
    try:
        with open(os.path.join(pasta or "", "kprobe_events")) as arq:
            linhas = arq.read().split("\n")
    except (IOError, OSError):
        return 0
    for linha in linhas:
        evento = re.match(r"^r%d:(%s|kprobes)/(\S+) " % (SIMULTANEOS, GRUPO), linha)
        partes = _NOME.match(evento.group(2)) if evento else None
        if partes and partes.group(1) in FUNCOES and not vivo(int(partes.group(2) or partes.group(3))):
            try:
                remover(evento.group(2), pasta, evento.group(1))
                fora += 1
            except OSError:
                pass
    return fora


def puladas(programas, pasta="/proc/self/fdinfo"):
    """
    [F-883] {program: runs the kernel skipped since it was loaded}, of {program: descriptor}.

    A kprobe or a tracepoint does not run while another eBPF program, or a read of a map, holds
    the same CPU. In a preemptible kernel that lasts a whole turn of another process: its
    executions and files are not seen. The kernel counts it since 6.7 (trace_call_bpf); the count of
    the fexit programs is older, 5.12. See conta_as_puladas for a zero that is not a measure.
    """
    saida = {}
    for nome, fd in programas.items():
        try:
            with open(os.path.join(pasta, str(int(fd)))) as arq:
                quantas = re.search(r"(?m)^recursion_misses:\s*([0-9]+)", arq.read())
        except (IOError, OSError):
            continue
        if quantas and int(quantas.group(1)):
            saida[nome] = int(quantas.group(1))
    return saida


def conta_as_puladas(totais, release=None):
    """
    [F-883] Whether this kernel counts the kprobes and tracepoints it skips, of {program: runs}.

    Until 6.6 the field exists and stays at 0. A count above zero shows a kernel that counts, also
    an older one of a distribution that brought the change back.
    """
    if any(n for nome, n in totais.items() if not nome.startswith("si_fx_")):
        return True
    versao = re.match(r"([0-9]+)[.]([0-9]+)", release or platform.release())
    return bool(versao) and (int(versao.group(1)), int(versao.group(2))) >= (6, 7)


def perdidos(pasta=None, pid=None):
    """{function: returns the kernel missed since the probe was attached}, for this process."""
    pasta, pid = pasta or pasta_do_rastreio(), pid or os.getpid()
    saida = {}
    try:
        with open(os.path.join(pasta or "", "kprobe_profile")) as arq:
            linhas = arq.read().split("\n")
    except (IOError, OSError):
        return saida
    for linha in linhas:
        colunas = linha.split()
        partes = _NOME.match(colunas[0]) if len(colunas) == 3 else None
        if partes and int(partes.group(2) or partes.group(3)) == pid and colunas[2].isdigit():
            saida[partes.group(1)] = saida.get(partes.group(1), 0) + int(colunas[2])
    return saida
