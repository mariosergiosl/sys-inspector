# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/reconciliacao.py
# DESCRIPTION: The capture as a check of the kernel records (C-155): every process
#              alive in the capture that started between the previous capture and
#              this window must have a "program executed" record (type E) kept by
#              the probes outside the window.
#
# WHY: Since C-155 (2026-11-24) the security events seen outside the window are
#      records with the kernel instant. What was missing is the inverse reading:
#      the capture confronting what the records tell. A process that the capture
#      sees, started in the interval, with no execution record means the probes
#      did not see it: an event lost by the kernel, probes detached, or a launch
#      that avoided them. When the kernel declared losses, the check cannot
#      conclude and says so, instead of accusing.
#
# LIMITS: Only processes that started between the captures and are still alive at
#      this one are checked; one that started and ended in the interval exists only
#      in the records. A child created by fork without a new program has no record
#      of its own: a process whose parent runs the same executable, or whose
#      executable has a record in the interval (a program that daemonizes), counts
#      as explained. Without the kernel start instant (start_epoch, captures before
#      2.1.0) nothing is checked.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

from src.core.findings import Finding, SEV_INFO, SEV_LOW, SRC_EBPF, CONF_HEURISTIC

# Seconds kept off each edge of the interval: the probe attach, the window opening
# and the clock of /proc/<pid>/stat (jiffies) do not line up to the second.
MARGEM = 5.0
MAX_LISTADOS = 20

NAO_OBSERVADO = "nao_observado"
CONFERIDO = "conferido"
COM_PERDA = "com_perda"


def _num(valor):
    try:
        return float(valor)
    except (TypeError, ValueError):
        return None


def _kernel_thread(proc):
    return proc.get("pid") == 2 or proc.get("ppid") == 2 or not (proc.get("exe_path") or "").strip()


def reconciliar(payload, margem=MARGEM):
    """
    (summary, findings) of the check. summary["situacao"] is nao_observado (no
    records: old agent or probes only in the window), conferido or com_perda.
    """
    payload = payload or {}
    bloco = payload.get("eventos_entre_capturas")
    if not isinstance(bloco, dict) or bloco.get("modo") == "captura":
        return {"situacao": NAO_OBSERVADO}, []
    desde, ate = _num(bloco.get("desde")), _num(bloco.get("ate"))
    duracao = _num(payload.get("capture_duration")) or 0.0
    if desde is None or ate is None:
        return {"situacao": NAO_OBSERVADO}, []
    fim = ate - duracao
    registros = [r for r in (bloco.get("registros") or []) if isinstance(r, dict) and r.get("tipo") == "E"]
    pids_com_registro = set(str(r.get("pid")) for r in registros)
    exes_com_registro = set(str(r.get("arquivo") or "") for r in registros)
    processos = payload.get("processes") or {}
    por_pid = dict((str(p.get("pid", k)), p) for k, p in processos.items() if isinstance(p, dict))
    avaliados, sem_registro = 0, []
    for pid, proc in sorted(por_pid.items(), key=lambda i: int(i[0]) if i[0].isdigit() else 0):
        inicio = _num(proc.get("start_epoch"))
        if inicio is None or proc.get("exited") or _kernel_thread(proc):
            continue
        if not (desde + margem < inicio < fim - margem):
            continue
        avaliados += 1
        if pid in pids_com_registro:
            continue
        exe = str(proc.get("exe_path") or "").replace(" (deleted)", "")
        pai = por_pid.get(str(proc.get("ppid")))
        if exe in exes_com_registro or (pai and str(pai.get("exe_path") or "").replace(" (deleted)", "") == exe):
            continue
        sem_registro.append({"pid": pid, "ppid": proc.get("ppid"), "cmd": (proc.get("cmd") or "")[:200],
                             "exe_path": exe, "inicio": inicio})
    try:
        perdidos = int(payload.get("eventos_perdidos") or 0) + int(bloco.get("descartados") or 0)
    except (TypeError, ValueError):
        perdidos = 0
    resumo = {"situacao": COM_PERDA if perdidos else CONFERIDO, "desde": desde, "ate": fim,
              "avaliados": avaliados, "sem_registro": sem_registro[:MAX_LISTADOS],
              "total_sem_registro": len(sem_registro), "perdidos": perdidos}
    if not sem_registro:
        return resumo, []
    alvo = ", ".join("%s (%s)" % (s["pid"], s["exe_path"].rsplit("/", 1)[-1]) for s in sem_registro[:5])
    achado = Finding(
        title=("Processes started between captures with no kernel record" if not perdidos
               else "Processes started between captures not reconcilable (kernel dropped events)"),
        severity=SEV_INFO if perdidos else SEV_LOW, source=SRC_EBPF, category="process",
        target=alvo, description=DESCRICAO_COM_PERDA if perdidos else DESCRICAO,
        evidence={"processos": sem_registro[:MAX_LISTADOS], "total": len(sem_registro), "avaliados": avaliados,
                  "perdidos": perdidos, "intervalo": [desde, fim]},
        confidence=CONF_HEURISTIC, recommendation=RECOMENDACAO)
    return resumo, [achado]


DESCRICAO = (
    "These processes are alive in this capture and started between the previous capture and this window, but "
    "the probes kept no execution record for them, and the kernel declared no lost events. The probes did not "
    "see the launch: they were detached at that moment, or the program was started in a way that avoided them.")
DESCRICAO_COM_PERDA = (
    "These processes started between the previous capture and this window with no execution record, but the "
    "kernel dropped events in the same interval, so the missing record may be one of them. The check cannot "
    "conclude.")
RECOMENDACAO = (
    "Compare the start of each process with the agent log (restarts, probes detached) and with the system log "
    "of the same minute; a process with no explanation goes to memory acquisition.")
