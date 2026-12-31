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

from src.core.entrada_do_agente import inteiro_do_texto
from src.core.findings import Finding, SEV_INFO, SEV_LOW, SRC_EBPF, CONF_HEURISTIC

# Seconds kept off each edge of the interval: the probe attach, the window opening
# and the clock of /proc/<pid>/stat (jiffies) do not line up to the second.
MARGEM = 5.0
MAX_LISTADOS = 20

NAO_OBSERVADO = "nao_observado"
CONFERIDO = "conferido"
COM_PERDA = "com_perda"
REGRAS_DE_EXECUCAO = ("executavel_inseguro", "conta_alterada")
OUTROS_USUARIOS = -1           # as in src/core/vigilancia.py
SEM_LOGIN = 4294967295


def _num(valor):
    try:
        return float(valor)
    except (TypeError, ValueError):
        return None


def _kernel_thread(proc):
    return proc.get("pid") == 2 or proc.get("ppid") == 2 or not (proc.get("exe_path") or "").strip()


def _quem_perdeu(bloco):
    """
    [F-596] The users whose execution records the agent left out, or None when it is not
    known. Until 2026-12-29 one record left out, of any kind and user, suspended the check of
    the whole host: a program run in a loop was enough.
    """
    fora = _inteiro(bloco.get("descartados"))
    por = [d for d in (bloco.get("descartados_por") or []) if isinstance(d, dict)] \
        if isinstance(bloco.get("descartados_por"), list) else []
    if sum(_inteiro(d.get("quantos")) for d in por) != fora:
        return None
    return set(d.get("uid") if isinstance(d.get("uid"), int) else OUTROS_USUARIOS for d in por
               if d.get("tipo") == "E" or d.get("regra") in REGRAS_DE_EXECUCAO)


def _inteiro(valor):
    numero = _num(valor)
    return int(numero) if numero is not None and abs(numero) < 1e15 else 0


def _sem_conclusao(proc, perderam):
    """Whether the record of this process may be one of those left out."""
    if perderam is None:
        return True
    # The login user too: the program that became root was recorded with the user that ran it.
    donos = [u for u in (proc.get("uid"), proc.get("loginuid")) if isinstance(u, int) and u != SEM_LOGIN]
    # Left out under a shared place, or an address of a user namespace, counted for its owner.
    comuns = any(u != 0 for u in perderam)
    return any(u in perderam or (comuns and u != 0 and (u >= 65536 or OUTROS_USUARIOS in perderam)) for u in donos)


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
    # [F-605] While the agent was stopped nothing was recorded, and there is nothing to check.
    paradas = [(p[0], p[1]) for p in (bloco.get("interrupcoes") or []) if isinstance(p, list) and len(p) == 2
               and _num(p[0]) is not None and _num(p[1]) is not None] \
        if isinstance(bloco.get("interrupcoes"), list) else []
    registros = [r for r in (bloco.get("registros") or []) if isinstance(r, dict) and r.get("tipo") == "E"]
    pids_com_registro = set(str(r.get("pid")) for r in registros)
    exes_com_registro = set(str(r.get("arquivo") or "") for r in registros)
    processos = payload.get("processes") or {}
    por_pid = dict((str(p.get("pid", k)), p) for k, p in processos.items() if isinstance(p, dict))
    avaliados, sem_registro, donos = 0, [], {}
    for pid, proc in sorted(por_pid.items(), key=lambda i: inteiro_do_texto(i[0]) or 0):
        inicio = _num(proc.get("start_epoch"))
        if inicio is None or proc.get("exited") or _kernel_thread(proc):
            continue
        if not (desde + margem < inicio < fim - margem) or any(a - margem < inicio < b + margem for a, b in paradas):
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
        donos[pid] = proc
    perdidos = _inteiro(payload.get("eventos_perdidos"))
    # Events the kernel lost may be of anybody; a record the agent left out has an owner.
    perderam = None if perdidos else _quem_perdeu(bloco)
    perdidos += _inteiro(bloco.get("descartados"))
    # [F-702] The quota per second cut executions, each one of a known user.
    cortadas = [c for c in bloco.get("cortados_por_usuario") or [] if isinstance(c, dict) and c.get("tipo") == "execucao"]
    perdidos += sum(_inteiro(c.get("quantos")) for c in cortadas)
    if perderam is not None:
        perderam = perderam | set(c["uid"] if isinstance(c.get("uid"), int) else OUTROS_USUARIOS for c in cortadas)
    grupos = [[s for s in sem_registro if _sem_conclusao(donos[s["pid"]], perderam) is bool(incerto)]
              for incerto in (0, 1)] if perdidos else [sem_registro, []]
    parcial = perdidos and perderam is not None
    resumo = {"situacao": COM_PERDA if perdidos and not parcial else CONFERIDO, "desde": desde, "ate": fim,
              "avaliados": avaliados, "sem_registro": sem_registro[:MAX_LISTADOS],
              "total_sem_registro": len(sem_registro), "perdidos": perdidos}
    if parcial and perderam:
        resumo["usuarios_sem_conclusao"] = sorted(perderam)[:MAX_LISTADOS]
    achados = []
    for incerto, lista in enumerate(grupos):
        if not lista:
            continue
        achados.append(Finding(
            title=("Processes started between captures not reconcilable (kernel dropped events)" if incerto
                   else "Processes started between captures with no kernel record"),
            severity=SEV_INFO if incerto else SEV_LOW, source=SRC_EBPF, category="process",
            target=", ".join("%s (%s)" % (s["pid"], s["exe_path"].rsplit("/", 1)[-1]) for s in lista[:5]),
            description=DESCRICAO_COM_PERDA if incerto else DESCRICAO,
            evidence={"processos": lista[:MAX_LISTADOS], "total": len(lista), "avaliados": avaliados,
                      "perdidos": perdidos if incerto else 0, "intervalo": [desde, fim]},
            confidence=CONF_HEURISTIC, recommendation=RECOMENDACAO))
    return resumo, achados


DESCRICAO = (
    "These processes are alive in this capture and started between the previous capture and this window, but "
    "the probes kept no execution record for them, and the kernel declared no lost events. The probes did not "
    "see the launch: they were detached at that moment, or the program was started in a way that avoided them.")
DESCRICAO_COM_PERDA = (
    "These processes started between the previous capture and this window with no execution record, but the "
    "kernel or the agent left events out in the same interval, so the missing record may be one of them. The check cannot "
    "conclude.")
RECOMENDACAO = (
    "Compare the start of each process with the agent log (restarts, probes detached) and with the system log "
    "of the same minute; a process with no explanation goes to memory acquisition.")
