# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/collectors/conexoes_abertas.py
# DESCRIPTION: Outgoing TCP connections already established when the capture ends,
#              per process (F-515): /proc/<pid>/net/tcp and tcp6 crossed with the
#              sockets of /proc/<pid>/fd.
#
# WHY: The probes only see the connection made DURING the capture. A program that
#      stays connected, such as the payload of an intrusion, had an empty list and
#      its finding came out Medium instead of High (measured on 2026-12-23).
#      Kept apart from "connections": that list feeds the timeline and the
#      comparison, which would repeat the same connection at every capture.
#
# COST: measured on 2026-12-23 with 884 descriptors and 4 network namespaces:
#       about 3 ms for the descriptors and 0.5 ms for each table.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os

from src.collectors.packages import _endereco_hex

ESTABELECIDA, ESCUTA = "01", "0A"
MAX_POR_PROCESSO = 50           # connections kept per process
MAX_REDES = 64                  # network namespaces read per capture
MAX_BYTES = 16 * 1024 * 1024    # of each table

_IPV4_EM_IPV6 = "::ffff:"


def ler_saidas(textos):
    """
    {inode: "IPv4 -> 10.0.0.5:443"} from the tables of one network namespace.

    A connection whose local port is listening in the same namespace came from
    outside (sshd, web server) and is left out.
    """
    linhas, portas_em_escuta = [], set()
    for texto in textos:
        for linha in texto.splitlines()[1:]:
            campos = linha.split()
            if len(campos) < 10 or campos[3] not in (ESTABELECIDA, ESCUTA):
                continue
            porta_local = campos[1].rsplit(":", 1)[-1]
            if campos[3] == ESCUTA:
                portas_em_escuta.add(porta_local)
            elif campos[9] != "0":
                linhas.append((porta_local, campos[2], campos[9]))
    saidas = {}
    for porta_local, remoto, inode in linhas:
        if porta_local in portas_em_escuta:
            continue
        try:
            ip, porta = _endereco_hex(remoto)
        except (ValueError, OSError):
            continue
        if ip.startswith(_IPV4_EM_IPV6) and "." in ip:
            ip = ip[len(_IPV4_EM_IPV6):]
        saidas[inode] = ("IPv6 -> [%s]:%d" if ":" in ip else "IPv4 -> %s:%d") % (ip, porta)
    return saidas


def _tabelas(proc, pid):
    textos = []
    for nome in ("tcp", "tcp6"):
        try:
            with open(os.path.join(proc, str(pid), "net", nome), "r") as arq:
                textos.append(arq.read(MAX_BYTES))
        except (IOError, OSError):
            continue
    return textos


def _inodes_de_socket(proc, pid):
    pasta = os.path.join(proc, str(pid), "fd")
    try:
        descritores = os.listdir(pasta)
    except OSError:
        return []
    inodes = []
    for fd in descritores:
        try:
            alvo = os.readlink(os.path.join(pasta, fd))
        except OSError:
            continue
        if alvo.startswith("socket:["):
            inodes.append(alvo[len("socket:["):-1])
    return inodes


def _e_local(texto):
    return " 127." in texto or "[::1]" in texto


def preencher(nos, proc="/proc"):
    """
    Fills node.established of each live process of the tree.

    PARAMETER nos: {pid: ProcessNode}. Returns the number of processes with a connection.
    """
    por_rede, com_conexao = {}, 0
    for pid, no in nos.items():
        if getattr(no, "exited", False):
            continue
        inodes = _inodes_de_socket(proc, pid)
        if not inodes:
            continue
        try:
            rede = os.readlink(os.path.join(proc, str(pid), "ns", "net"))
        except OSError:
            continue
        if rede not in por_rede:
            if len(por_rede) >= MAX_REDES:
                continue
            por_rede[rede] = ler_saidas(_tabelas(proc, pid))
        saidas = por_rede[rede]
        vistas = set(saidas[i] for i in inodes if i in saidas) - set(no.connections or [])
        if vistas:
            # Off the host first: they are the ones that must survive the limit.
            no.established = sorted(vistas, key=lambda x: (_e_local(x), x))[:MAX_POR_PROCESSO]
            com_conexao += 1
    return com_conexao
