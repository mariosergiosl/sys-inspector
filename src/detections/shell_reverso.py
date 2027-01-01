# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/detections/shell_reverso.py
# DESCRIPTION: Reverse shell (C-039): a command interpreter whose standard
#              input or output is a socket. It is the shape of `bash -i >& /dev/tcp/..`,
#              `nc -e /bin/sh`, `socat exec:sh` and of the shell opened by an
#              exploited service: the shell talks to the network instead of a terminal.
#              Signal measured in the host /proc at capture time (descriptors
#              0, 1 and 2 point to "socket:[inode]").
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os

from src.core.findings import Finding, SEV_HIGH, SRC_HEURISTIC, CONF_PROBABLE, make_referral
from src.detections._comum import caminho, nome_do_programa, descricao_do_processo

META = {
    "nome": "shell_reverso",
    "versao": "1.2",
    "descricao": "Interpretador de comandos com entrada ou saida padrao num socket",
    "custo": "captura",
    "precisa": ["processos"],
    "motor_minimo": "1.4.1",
    "emite": ["T1059.004"],
}

SHELLS = frozenset(("sh", "bash", "dash", "zsh", "ksh", "mksh", "ash", "fish", "tcsh", "csh",
                    "busybox", "rbash"))


def descritores_em_socket(contexto, pid):
    """{fd: target} of descriptors 0, 1 and 2 that point to a socket."""
    saida = {}
    for fd in ("0", "1", "2"):
        try:
            alvo = os.readlink(caminho(contexto, "/proc", str(pid), "fd", fd))
        except OSError:
            continue
        if alvo.startswith("socket:"):
            saida[fd] = alvo
    return saida


def inodes_de_rede(contexto, pid=None):
    """
    [AUD-138] Inodes of the TCP and UDP sockets (IPv4 and IPv6) of the network of the
    process, or of the host without pid. None when no table can be read (no way to tell
    them apart). [F-575] Until 2026-12-29 only the tables of the host were read, and a
    reverse shell inside a container, which has its own, gave no finding.
    """
    pasta = "/proc/%s/net" % pid if pid else "/proc/net"
    inodes, leu = set(), False
    for tabela in ("tcp", "tcp6", "udp", "udp6"):
        try:
            with open(caminho(contexto, pasta, tabela), "r", errors="replace") as arq:
                # [F-571] Line by line: a ceiling of 8 MB left out the last connections.
                next(arq, None)
                leu = True
                for linha in arq:
                    partes = linha.split(None, 10)
                    if len(partes) > 9 and partes[9].isdigit() and partes[9] != "0":
                        inodes.add(partes[9])
        except OSError:
            continue
    return inodes if leu else None


def _rede_do_processo(contexto, pid, lidas):
    """Inodes of the network of the process, each network read once; the host tables when its own cannot be read."""
    try:
        rede = os.readlink(caminho(contexto, "/proc", str(pid), "ns", "net"))
    except OSError:
        rede = None
    if rede not in lidas:
        lidas[rede] = inodes_de_rede(contexto, pid) if rede else None
        if lidas[rede] is None:
            lidas[rede] = inodes_de_rede(contexto)
    return lidas[rede]


def _inode(alvo):
    return alvo[len("socket:["):-1] if alvo.startswith("socket:[") else ""


def detectar(contexto):
    achados = []
    lidas = {}
    for pid, no in (contexto.processos or {}).items():
        if not isinstance(no, dict) or no.get("exited"):
            continue
        programa = nome_do_programa(no)
        if programa not in SHELLS:
            continue
        sockets = descritores_em_socket(contexto, pid)
        rede = _rede_do_processo(contexto, pid, lidas) if sockets else None
        if rede is not None:
            # A local socket (AF_UNIX, the one of systemd and journald) is not a reverse
            # shell: only what is in the network tables counts.
            sockets = dict((fd, a) for fd, a in sockets.items() if _inode(a) in rede)
        # Input AND output on the socket: an interactive terminal shell never has that.
        if "0" not in sockets or "1" not in sockets:
            continue
        achados.append(Finding(
            title="Reverse shell: %s with standard input and output on a socket" % programa,
            severity=SEV_HIGH, source=SRC_HEURISTIC, category="process",
            target=descricao_do_processo(pid, no),
            description=("The command interpreter reads its commands from a network socket "
                         "and writes the answers back to it, instead of a terminal. That is "
                         "the shape of a reverse shell or of a shell opened by an exploited "
                         "service."),
            evidence={"pid": pid, "descritores": sockets,
                      "conexoes": (list(no.get("connections") or []) + list(no.get("established") or []))[:10],
                      "ppid": no.get("ppid"), "uid": no.get("uid")},
            technique="T1059.004", confidence=CONF_PROBABLE,
            recommendation=("Identify the remote end in the connections of the process and "
                            "of its parent, and isolate the host before ending the process."),
            referral=make_referral(
                "Captura de trafego e da memoria do processo antes de encerra-lo",
                "o comando que chega pelo socket so existe em transito e na memoria",
                "pid %s" % pid)))
    return achados
