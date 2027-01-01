# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/cota_das_sondas.py
# DESCRIPTION: Findings of the events a user made above the quota per second of the probes
#              (F-801).
#
# WHY: The quota keeps one user from taking the place of the others, and it also lets a user
#      hide its own calls behind a burst of them. What was cut has no detail, so the user and
#      the kind of call are what is left to say, as a finding and not only as a count.
#
# LIMITS: Measured on 2026-12-30, with a common user on kernels 6.4 and 6.12. A loop of the
#      shell runs 2,400 to 3,400 programs per second and a debugger makes over 170,000 ptrace
#      calls, so these two, and the ports of a DNS resolver, are informative. Compiling with
#      make -j4 and podman reached none of the limits. The other classes went over theirs only
#      in a loop made for it.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

from src.core.findings import Finding, SEV_INFO, SEV_MEDIUM, SRC_EBPF, CONF_HEURISTIC
from src.core.vigilancia import COTA_NO_FUNDO

# Class of src/core/vigilancia.py (CLASSES_DA_COTA) -> (severity, what it is).
CLASSES = {
    "setuid": (SEV_MEDIUM, "changes to root by a setuid program"),
    "credencial": (SEV_MEDIUM, "changes of credentials"),
    "rara": (SEV_MEDIUM, "memfd, bpf, namespaces, mounts, io_uring, special files, refused module loads and requests "
                         "to take or write in another process"),
    "execucao": (SEV_INFO, "programs executed"),
    "ptrace": (SEV_INFO, "ptrace and memory of another process"),
    "escuta": (SEV_INFO, "ports bound"),
    "data": (SEV_INFO, "dates of files changed and files cut"),
}
MAX_USUARIOS = 20

ALVO_NO_FUNDO = "User namespaces nested above 8 levels"
TITULO = "Calls of a user above the quota of the probes"
TITULO_COMUM = "Repeated calls of a user above the quota of the probes, within reach of common use"
DESCRICAO = (
    "This user made more calls in one second than the probes record for one user. Common use does not reach "
    "these numbers: the calls that were cut have no detail in the capture, and a burst like this one hides the "
    "calls that come before an exploit.")
DESCRICAO_COMUM = (
    "This user made more calls in one second than the probes record for one user. A shell loop, a debugger or a "
    "DNS resolver reaches these numbers. The calls that were cut have no detail in the capture.")
DESCRICAO_ROOT = (
    "A process of root repeated these calls more often than the probes record in one second. A tool that reads the "
    "maps of the BPF programs reaches these numbers. The calls that were cut have no detail in the capture.")
RECOMENDACAO = (
    "Identify the process of this user that repeats the calls (processes of the capture, system log of the same "
    "minute) and look at what else the user did in the interval.")


def achados_da_cota(bloco):
    """One finding for each user and severity, from cortados_por_usuario of the capture block."""
    linhas = (bloco or {}).get("cortados_por_usuario") if isinstance(bloco, dict) else None
    juntos = {}
    for linha in linhas if isinstance(linhas, list) else []:
        if isinstance(linha, dict) and linha.get("tipo") in CLASSES and isinstance(linha.get("uid"), int):
            # [F-830] Root is limited only in the rare calls, which its own tools repeat.
            severidade = CLASSES[linha["tipo"]][0] if linha["uid"] else SEV_INFO
            juntos.setdefault((severidade, linha["uid"]), {})[linha["tipo"]] = int(linha.get("quantos") or 0)
    achados = []
    for (severidade, uid), tipos in sorted(juntos.items(), key=lambda i: (i[0][0] != SEV_MEDIUM, -sum(i[1].values()))):
        medio = severidade == SEV_MEDIUM
        achados.append(Finding(
            title=TITULO if medio else TITULO_COMUM, severity=severidade, source=SRC_EBPF, category="process",
            target="UID %d" % uid if uid != COTA_NO_FUNDO else ALVO_NO_FUNDO,
            description=DESCRICAO if medio else DESCRICAO_COMUM if uid else DESCRICAO_ROOT,
            evidence={"uid": uid, "cortados": tipos, "o_que": [CLASSES[t][1] for t in sorted(tipos)],
                      "intervalo": [bloco.get("desde"), bloco.get("ate")]},
            confidence=CONF_HEURISTIC, recommendation=RECOMENDACAO))
    fora = len(achados) - MAX_USUARIOS
    if fora > 0:
        achados = achados[:MAX_USUARIOS]
        achados[-1].evidence["outros_usuarios"] = fora
    return achados
