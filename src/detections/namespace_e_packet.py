# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/detections/namespace_e_packet.py
# DESCRIPTION: Process in a user namespace other than the host's holding an
#              AF_PACKET socket (rule AM-001-L5, C-205).
#
# WHY: a common user may create a user namespace, become root inside it and then
#      open raw sockets that the kernel only gives to root (CAP_NET_RAW in the
#      namespace). That sequence is the entry of several privilege escalations
#      through the packet socket code of the kernel. Measured on 2026-12-22 on
#      .161 (Leap 15.6): testmec3 ran "unshare -Urn" and opened
#      socket(AF_PACKET, SOCK_RAW); the socket shows in /proc/<pid>/net/packet
#      (the list of the net namespace of that process, with the inode) and as
#      "socket:[inode]" in /proc/<pid>/fd, and /proc/<pid>/ns/user differs from
#      that of PID 1. On the same host, with no test, no process held such a
#      socket, and one process (upowerd) ran in another user namespace.
#
# HOW: no new probe. At capture time the module reads, once per net namespace,
#      the packet list, and only in the namespaces that have one it matches the
#      descriptors of the processes. A process in the host user namespace holding
#      the socket (dhclient, tcpdump, NetworkManager) is routine and stays out.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import time

from src.core.findings import Finding, SEV_HIGH, SEV_MEDIUM, SRC_HEURISTIC, CONF_CONFIRMED, make_referral
from src.detections._comum import caminho, root_primeiro

META = {
    "nome": "namespace_e_packet",
    "versao": "1.1",
    "descricao": "Processo em namespace de usuario proprio com socket AF_PACKET",
    "custo": "captura",
    "precisa": ["processos"],
    "motor_minimo": "2.0.0",
    "emite": ["T1068"],
}

# [F-571] Until 2026-12-29 the module stopped at 5,000 processes and 4,096 descriptors of each
# one, and ended as complete. Only the processes in another user namespace whose network
# has such a socket have their descriptors read, so the time limit is enough.
TETO_S = 30.0
MOTIVO_TEMPO = "a procura de sockets AF_PACKET parou no limite de %s segundos"
TETO_POR_USUARIO_S = 10.0
MOTIVO_DESCRITORES = "%s processos sem a leitura dos descritores: limite de %s segundos por usuario"
MOTIVO_SEM_PID_1 = "namespace de usuario do host (%s) nao lido"


class Prazo(Exception):
    """The time to read the descriptors of a process ended."""


def _link(contexto, *partes):
    try:
        return os.readlink(caminho(contexto, *partes))
    except OSError:
        return None


def inodes_de_packet(contexto, pid):
    """Inodes of the AF_PACKET sockets of the net namespace of the process."""
    inodes = set()
    try:
        with open(caminho(contexto, "proc", str(pid), "net", "packet"), errors="replace") as arq:
            next(arq, None)
            for linha in arq:
                campos = linha.split()
                if len(campos) >= 9 and campos[-1].isdigit():
                    inodes.add(campos[-1])
    except (OSError, IOError):
        pass
    return inodes


def sockets_do_processo(contexto, pid, prazo=None):
    """
    Inodes of the sockets among the descriptors of the process.

    [F-624] Stops at the deadline: a process may have a million descriptors.
    """
    saida = set()
    try:
        fds = os.listdir(caminho(contexto, "proc", str(pid), "fd"))
    except OSError:
        return saida
    for n, fd in enumerate(fds):
        if prazo is not None and n % 256 == 0 and time.time() > prazo:
            raise Prazo()
        alvo = _link(contexto, "proc", str(pid), "fd", fd) or ""
        if alvo.startswith("socket:[") and alvo.endswith("]"):
            saida.add(alvo[8:-1])
    return saida


def detectar(contexto):
    host_user = _link(contexto, "proc", "1", "ns", "user")
    if not host_user:
        contexto.limites.append((MOTIVO_SEM_PID_1, ["/proc/1/ns/user"]))
        return []
    prazo = time.time() + TETO_S
    por_rede, gasto, sem_ler = {}, {}, 0
    achados = []
    for chave, no in root_primeiro(contexto.processos):
        if time.time() > prazo:
            contexto.limites.append((MOTIVO_TEMPO, ["%g" % TETO_S]))
            break
        if no.get("exited"):
            continue
        pid = no.get("pid") or chave
        if str(pid) in ("0", "1") or not str(pid).isdigit():
            continue
        ns_user = _link(contexto, "proc", str(pid), "ns", "user")
        if not ns_user or ns_user == host_user:
            continue
        ns_net = _link(contexto, "proc", str(pid), "ns", "net") or "pid %s" % pid
        if ns_net not in por_rede:
            por_rede[ns_net] = inodes_de_packet(contexto, pid)
        if not por_rede[ns_net]:
            continue
        dono, inicio = contexto.tetos.dono(no.get("uid")), time.time()
        resta = TETO_S if dono == 0 else TETO_POR_USUARIO_S - gasto.get(dono, 0.0)
        try:
            seus = sockets_do_processo(contexto, pid, min(prazo, inicio + resta)) & por_rede[ns_net]
        except Prazo:
            sem_ler += 1
            continue
        finally:
            gasto[dono] = gasto.get(dono, 0.0) + time.time() - inicio
        if not seus:
            continue
        viu_unshare = bool(no.get("ns_changes"))
        severidade = SEV_HIGH if viu_unshare or no.get("uid") not in (0, "0") else SEV_MEDIUM
        exe = no.get("exe_path") or no.get("cmd") or "?"
        achados.append(Finding(
            title="AF_PACKET socket inside its own user namespace: pid %s (%s)" % (pid, os.path.basename(str(exe))),
            severity=severidade, source=SRC_HEURISTIC, category="privilege", target="pid %s" % pid,
            description=DESCRICAO,
            evidence={"pid": pid, "exe": exe, "uid_no_host": no.get("uid"), "ns_user": ns_user,
                      "ns_user_do_host": host_user, "ns_net": ns_net, "sockets": sorted(seus)[:20], "total_de_sockets": len(seus),
                      "troca_de_namespace_vista": no.get("ns_changes") or 0},
            technique="T1068" if severidade == SEV_HIGH else "", confidence=CONF_CONFIRMED,
            recommendation=RECOMENDACAO,
            referral=make_referral(
                "Aquisicao de memoria do host e linha do tempo da sessao do usuario",
                "a escalada pode ter vindo de uma falha do kernel, que a captura nao mostra",
                "pid %s" % pid) if severidade == SEV_HIGH else None))
    if sem_ler:
        contexto.limites.append((MOTIVO_DESCRITORES, [sem_ler, "%g" % TETO_POR_USUARIO_S]))
    return achados


DESCRICAO = (
    "This process runs in a user namespace other than the host's and holds a raw packet socket (AF_PACKET). A "
    "common user can create a user namespace, become root inside it and open such a socket; that is the usual "
    "first step of privilege escalations through the packet socket code of the kernel. Rootless containers that "
    "capture traffic do the same, and then the container is known.")
RECOMENDACAO = (
    "Identify who started the process and the namespace (the user, the parent, the container), and compare the "
    "kernel with the fixes for the packet socket flaws; without a reason, end the process. Setting "
    "user.max_user_namespaces to 0 blocks the sequence where common users do not need namespaces.")
