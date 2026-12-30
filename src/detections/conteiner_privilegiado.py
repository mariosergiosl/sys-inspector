# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/detections/conteiner_privilegiado.py
# DESCRIPTION: Container started with full privilege (--privileged), one finding
#              per container (C-204).
#
# WHY: Measured on 2026-12-22 on .161 with Podman and with Docker 28.5.1, in a
#      common container, a privileged one, one with only SYS_ADMIN and one with
#      Seccomp off, each run by root and by uid 990. CapEff does not separate
#      them: the privileged container run by a common user has CapEff zero.
#      What only the privileged one shows, for both users, is a bounding set
#      (CapBnd) equal to that of PID 1 of the host with Seccomp off. A container
#      with partial power (one high capability more, or only Seccomp off) does
#      not match and becomes Info. There are legitimate privileged containers
#      (Kubernetes components, the agent itself when run that way), so the
#      finding is Medium, and the agent's own container is named, not hidden.
#      /proc gives no image or container name: the finding carries the
#      container id and runtime, which the runtime resolves to both.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

from src.core.findings import Finding, SEV_INFO, SEV_MEDIUM, SRC_HEURISTIC, CONF_CONFIRMED, make_referral
from src.detections._comum import descricao_do_processo

META = {
    "nome": "conteiner_privilegiado",
    "versao": "1.0",
    "descricao": "Conteiner iniciado com privilegio total (--privileged) ou com poder parcial do host",
    "custo": "captura",
    "precisa": ["processos"],
    "motor_minimo": "2.0.0",
    "emite": ["T1611"],
}

# Bits of the capabilities that give a container the host (CAP_SYS_MODULE,
# CAP_SYS_PTRACE, CAP_SYS_ADMIN, CAP_BPF); runtimes leave them out by default.
CAPS_DO_HOST = {16: "CAP_SYS_MODULE", 19: "CAP_SYS_PTRACE", 21: "CAP_SYS_ADMIN", 39: "CAP_BPF"}


def _bits(hexa):
    try:
        return int(str(hexa), 16)
    except (TypeError, ValueError):
        return None


def _seg(no):
    return no.get("seguranca") or {}


def _pid1(processos):
    no = processos.get("1") or processos.get(1)
    return no if isinstance(no, dict) else None


def e_o_agente(no, conteiner_do_agente):
    """
    [AUD-262] By the container the agent reads for itself, never by the command line:
    any process with "sys-inspector" in its arguments passed for the agent.
    """
    return bool(conteiner_do_agente) and no.get("container_id") == conteiner_do_agente


def classificar(no, bnd_host):
    """('privilegiado' | 'parcial' | '', extra capabilities of the host) for a container process."""
    seg = _seg(no)
    bnd = _bits(seg.get("cap_bnd"))
    sem_seccomp = seg.get("seccomp") == 0
    if bnd is None:
        # Capture before C-204: Seccomp off is still a fact, full privilege is not proven.
        return ("parcial", []) if sem_seccomp else ("", [])
    if bnd_host is not None and bnd == bnd_host and sem_seccomp:
        return "privilegiado", []
    extras = [n for b, n in sorted(CAPS_DO_HOST.items()) if bnd & (1 << b)]
    if extras or sem_seccomp:
        return "parcial", extras
    return "", []


def detectar(contexto):
    processos = contexto.processos or {}
    host = _pid1(processos)
    bnd_host = _bits(_seg(host).get("cap_bnd")) if host else None
    por_conteiner = {}
    for pid, no in processos.items():
        if not isinstance(no, dict) or not no.get("container_id"):
            continue
        # [F-616] In a user namespace of its own (rootless), those bits have no power over the host.
        if "user" in (no.get("ns_diff") or ()):
            continue
        tipo, extras = classificar(no, bnd_host)
        if not tipo:
            continue
        item = por_conteiner.setdefault(no["container_id"], {"tipo": tipo, "pids": [], "extras": set(),
                                                             "no": (pid, no), "agente": False,
                                                             "sem_seccomp": False})
        if tipo == "privilegiado" and item["tipo"] != "privilegiado":
            item["tipo"], item["no"] = tipo, (pid, no)
        item["pids"].append(pid)
        item["extras"].update(extras)
        item["agente"] = item["agente"] or e_o_agente(no, contexto.conteiner_do_agente)
        item["sem_seccomp"] = item["sem_seccomp"] or _seg(no).get("seccomp") == 0
    achados = []
    for cid, item in sorted(por_conteiner.items()):
        pid, no = item["no"]
        privilegiado = item["tipo"] == "privilegiado"
        if privilegiado:
            titulo = ("Privileged container of the Sys-Inspector agent" if item["agente"]
                      else "Privileged container (full host privilege)")
            descricao = DESCRICAO_AGENTE if item["agente"] else DESCRICAO_PRIVILEGIADO
        else:
            titulo = "Container with part of the host privilege"
            descricao = DESCRICAO_PARCIAL
        achados.append(Finding(
            title=titulo, severity=SEV_MEDIUM if privilegiado else SEV_INFO, source=SRC_HEURISTIC,
            category="container", target=descricao_do_processo(pid, no), description=descricao,
            evidence={"container_id": cid, "container_type": no.get("container_type"),
                      "pids": sorted(item["pids"], key=lambda p: int(p) if str(p).isdigit() else 0)[:20],
                      "total_de_pids": len(item["pids"]),
                      "cap_bnd": _seg(no).get("cap_bnd"), "cap_bnd_host": _seg(host).get("cap_bnd") if host else None,
                      "seccomp_desligado": item["sem_seccomp"], "caps_do_host": sorted(item["extras"]),
                      "agente": item["agente"]},
            technique="T1611" if privilegiado and not item["agente"] else "", confidence=CONF_CONFIRMED,
            recommendation=RECOMENDACAO,
            referral=make_referral(
                "Configuracao do conteiner no runtime (inspect) e das montagens do host",
                "a captura mostra o privilegio, nao a imagem nem quem iniciou o conteiner",
                "conteiner %s" % cid) if privilegiado and not item["agente"] else None))
    return achados


DESCRICAO_PRIVILEGIADO = (
    "A process of this container keeps the same capability bounding set as PID 1 of the host and runs with "
    "Seccomp off, which is what the runtime gives a container started with --privileged. From it, root inside "
    "the container reaches the host devices, loads kernel modules and mounts the host file system. Kubernetes "
    "components and monitoring agents may run this way on purpose.")
DESCRICAO_AGENTE = (
    "The Sys-Inspector agent itself runs in this container with full host privilege (same capability bounding "
    "set as PID 1 and Seccomp off). It is shown so the operator sees it; it is expected when the agent was "
    "deployed as a privileged container.")
DESCRICAO_PARCIAL = (
    "A process of this container has part of the host privilege: a high capability that runtimes leave out by "
    "default (CAP_SYS_ADMIN, CAP_SYS_MODULE, CAP_SYS_PTRACE or CAP_BPF) in its bounding set, or Seccomp off. "
    "It is not the full --privileged mode, so this is information.")
RECOMENDACAO = (
    "Confirm in the runtime (podman inspect or docker inspect with the container id) the image, who started it "
    "and why it needs this privilege; without a reason, start it again without --privileged.")
