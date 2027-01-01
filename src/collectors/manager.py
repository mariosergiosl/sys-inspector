# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/collectors/manager.py
# DESCRIPTION: Shared parts of collection: metrics summary, composition of
#              findings and the link between a static finding and a running process.
#
# [2026-08-19] The CollectionManager class left this file together with the
#              snapshot, live and local-live modes (C-134). It was the THIRD
#              implementation of the act of collecting, next to
#              LiveController._collection_loop and DaemonController
#              .collect_and_store, and the three diverged: C-132 was the symptom,
#              collect_findings() received the process tree in the daemon and
#              did NOT receive it in the other two, which therefore skipped memory
#              forensics silently. With a single path, that defect stops
#              existing instead of needing a fix.
#
#              What is left in this file are FUNCTIONS, not an orchestrator:
#              each one does one thing and the daemon composes them.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import re
import logging
from src.collectors.persistence import collect_persistence
from src.core.findings import desfecho_da_leitura, do_coletor, sort_findings, dedupe_findings


def summarize_metrics(processes):
    """
    Summarizes the hot metrics of a capture from the already aggregated tree
    (aggregate_stats runs in engine.stop). Feeds the structured columns of the
    'snapshots' table (cpu_avg, mem_used_mb, pids_count, alert_score), used
    for the timeline and ordering by alert without decrypting the blob. Helper
    shared by snapshot and daemon to keep a single model.

    PARAMETER processes: dict pid -> process data (data['processes']).
    Returns a dict with keys cpu, mem, pids, score.
    """
    nodes = list(processes.values()) if processes else []

    pids = len(nodes)

    def _number(value, cast):
        """
        Converts a capture value, tolerating missing or malformed data.

        This summary runs on EVERY capture: letting an exception escape because
        of a single process with an odd value would cost the whole collection, which
        is exactly what cannot be lost in an investigation.
        """
        try:
            return cast(value or 0)
        except (TypeError, ValueError):
            return cast(0)

    # CPU: average utilization per core over the period. cpu_usage_pct is already
    # computed over the capture window; it is summed per process and divided by
    # the number of cores to get an average occupation percentage.
    total_cpu = sum(_number(p.get("cpu_usage_pct"), float) for p in nodes)
    ncpu = os.cpu_count() or 1
    cpu_avg = round(total_cpu / ncpu, 1)

    # Alert score: peak anomaly_score in the tree (most suspicious process).
    score = max((_number(p.get("anomaly_score"), int) for p in nodes), default=0)

    # Used memory (MB) from /proc/meminfo: MemTotal - MemAvailable.
    mem_used = 0
    try:
        info = {}
        with open("/proc/meminfo", "r", errors="replace") as f:
            for line in f:
                parts = line.split(":")
                if len(parts) == 2:
                    info[parts[0].strip()] = int(parts[1].strip().split()[0])
        if "MemTotal" in info and "MemAvailable" in info:
            mem_used = int((info["MemTotal"] - info["MemAvailable"]) / 1024)
    except Exception:
        mem_used = 0

    return {"cpu": cpu_avg, "mem": mem_used, "pids": pids, "score": score}


# Target of a finding that points to a process: "pid:1234".
_ALVO_PID = re.compile(r'^pid:(\d+)\Z')


def _pid_declarado(finding):
    """
    The PID the finding itself already names, when there is one.

    Two sources, in this order: the `target` field in the "pid:NNNN" format, which
    is how the runtime collectors identify the object, and `evidence["pid"]`.
    Returns None when the finding is not about a process (a kernel, file
    or hosts finding has no PID, and that is not missing data).
    """
    alvo = str(finding.get("target") or "")
    m = _ALVO_PID.match(alvo)
    if m:
        return int(m.group(1))
    pid = (finding.get("evidence") or {}).get("pid")
    try:
        return int(pid) if pid is not None else None
    except (TypeError, ValueError):
        return None


def correlate_findings_with_processes(findings, processes):
    """
    Links each finding to the processes it refers to, in TWO ways.

    1. By declared PID. A runtime finding (writable-and-executable memory,
       replaced binary, odd library) ALREADY knows the PID: it is in the
       title, the target and the evidence. This path exists since 2026-08-20 and
       fixes a gap from before: the finding with the most precise
       identification possible was exactly the only one that never got the shortcut to
       the tree, because the correlation could only match a PATH.

    2. By reported path. A persistence finding points to a
       FILE (the unit, the cron entry), not to a PID. The forensic value
       shows when that path is actually running: persistence stops
       being theoretical and becomes ongoing activity.

    The two ways answer different questions and so they coexist. The absence
    of the shortcut still means something: in case 2, that the planted
    artifact is not running now; in case 1, that the process already ended
    between the detection and the report assembly.

    PARAMETER findings: list of dicts (Finding.to_dict).
    PARAMETER processes: dict pid -> process data (data['processes']).
    """
    if not findings or not processes:
        return findings

    # The capture keys arrive as text in JSON and as int in the live object.
    # Normalizing once keeps the shortcut from vanishing because of the key type,
    # the kind of defect nobody looks for when "the button does not show".
    por_pid = {}
    for pid, proc in processes.items():
        try:
            por_pid[int(pid)] = proc
        except (TypeError, ValueError):
            continue

    # [F-674] By executable, and one search per reference in the command lines: the cost was
    # the number of findings times the number of processes.
    por_exe, por_referencia = {}, {}
    for pid, proc in por_pid.items():
        por_exe.setdefault(str(proc.get("exe_path") or ""), []).append(pid)

    for finding in findings:
        matches = []

        # --- 1. PID the finding already names ---------------------------------
        declarado = _pid_declarado(finding)
        if declarado is not None and declarado in por_pid:
            matches.append(declarado)

        # --- 2. Reported path, executed by someone ---------------------------
        evidence = finding.get("evidence") or {}
        reference = str(evidence.get("reference") or "")
        if len(reference) >= 4:
            if reference not in por_referencia:
                por_referencia[reference] = [
                    pid for pid, proc in por_pid.items()
                    if str(proc.get("exe_path") or "") == reference or reference in str(proc.get("cmd") or "")]
            matches.extend(por_referencia[reference])

        # --- 3. The target itself is the running executable --------------------
        # Until 2026-11-23 the finding target was ignored (AUD-021): a finding
        # about a binary (target = its path) only got the shortcut if the
        # path was also in evidence["reference"]. Here only an exact match
        # with the executable counts; matching the target inside the command line
        # would link a configuration file to any editor that opened it.
        alvo = str(finding.get("target") or "")
        if alvo.startswith("/") and len(alvo) >= 4:
            matches.extend(por_exe.get(alvo, []))

        if matches:
            finding["related_pids"] = sorted(set(matches))

    return findings


def _registra(desfecho, coletor, situacao, motivo=None):
    """Adds the outcome of a collector, when there is a list for it."""
    if desfecho is None:
        return
    item = {"coletor": coletor, "situacao": situacao}
    if motivo:
        item["motivo"] = str(motivo)[:200]
    desfecho.append(item)


def _pasta_de_estado(config):
    """Folder of the agent where the detections keep their state, or None."""
    banco = ((config or {}).get("storage") or {}).get("sqlite_path") or ""
    return os.path.dirname(os.path.abspath(banco)) if banco else None


def _contexto_dos_modulos(processos, config):
    """State between captures for the kernel module layers of the rootkit collector."""
    from src.collectors.process_tree import conteiner_deste_processo
    from src.detections import Contexto
    pasta = _pasta_de_estado(config)
    return Contexto(processos=processos, config=config, estado_dir=pasta if pasta and os.path.isdir(pasta) else None,
                    conteiner_do_agente=conteiner_deste_processo())


def collect_findings(processos=None, config=None, desfecho=None, deteccao=None, janela=None,
                     entre_capturas=None):
    """
    Runs the static finding collectors and returns the normalized list,
    deduplicated and sorted by severity (most severe first).

    Today it covers the persistence enumeration; new sources (integrity, SCAP)
    come in here and automatically inherit deduplication and ordering, keeping
    a single point of Finding composition.

    PARAMETER config: agent configuration. Serves directed acquisition
              (C-043): the Acquirer is born HERE, one per capture, because the total
              byte budget is per capture. A long-lived object would accumulate
              spending across captures and turn acquisition off on its own after
              a few hours, without warning (the agent failure that goes silent, D-015).
    PARAMETER janela: measures of the whole window (disks, waits for an inspector).
    PARAMETER entre_capturas: what the probes saw since the previous capture.
    """
    # [F-282] desfecho: list that receives, per collector, completed, failed (with
    # the reason) or not executed. Without it, a collector that failed and one that
    # found nothing were the same absence of findings, and the report reader
    # concluded "clean host" where the check did not even run (reference: the three
    # outcomes of HexisForensics, D-038).
    findings = []
    acquirer = None
    try:
        from src.core.acquisition import Acquirer
        acquirer = Acquirer(config)
    except Exception as exc:
        logging.getLogger("CollectorMgr").error(
            f"[COLLECT] Acquirer indisponivel: {exc}")
    try:
        findings.extend(collect_persistence(desfecho))
    except Exception as exc:
        logging.getLogger("CollectorMgr").error(f"[COLLECT] Persistence failed: {exc}")
        _registra(desfecho, "persistence", "falhou", exc)
    try:
        from src.collectors.hidden import collect_hidden
        falhas = []
        findings.extend(do_coletor(collect_hidden(falhas), "hidden processes"))
        _registra(desfecho, "hidden processes", "falhou" if falhas else "concluido", "; ".join(falhas))
    except Exception as exc:
        logging.getLogger("CollectorMgr").error(f"[COLLECT] Hidden scan failed: {exc}")
        _registra(desfecho, "hidden processes", "falhou", exc)
    # [C-037] Rootkit: the hidden process detector above catches whoever hides a
    # PROCESS; this one catches whoever hides itself inside the kernel, crossing the
    # three module lists and the taint. They are different questions, hence two
    # collectors and not one.
    try:
        from src.collectors.rootkit import collect_rootkit
        falhas = []
        findings.extend(do_coletor(collect_rootkit(acquirer=acquirer, entre_capturas=entre_capturas, falhas=falhas,
                                                   contexto=_contexto_dos_modulos(processos, config)), "rootkit"))
        _registra(desfecho, "rootkit", "incompleto" if falhas else "concluido", "; ".join(falhas))
    except Exception as exc:
        logging.getLogger("CollectorMgr").error(f"[COLLECT] Rootkit scan failed: {exc}")
        _registra(desfecho, "rootkit", "falhou", exc)
    # Reuses the tree already collected instead of scanning /proc again: the extra
    # cost on the inspected host stays close to zero.
    if processos:
        try:
            from src.collectors.memory_forensics import collect_memory_forensics
            limites = []
            findings.extend(do_coletor(collect_memory_forensics(processos, acquirer, limites), "memory forensics"))
            if desfecho is not None:
                desfecho.append(dict({"coletor": "memory forensics"}, **desfecho_da_leitura([], limites)))
        except Exception as exc:
            logging.getLogger("CollectorMgr").error(
                f"[COLLECT] Memory forensics failed: {exc}")
            _registra(desfecho, "memory forensics", "falhou", exc)
    else:
        _registra(desfecho, "memory forensics", "nao executado",
                  "captura sem arvore de processos")
    # Local accounts and kernel posture (C-040, C-041, Part 4 of the audit).
    from src.collectors import host_posture
    for rotulo, carregar in (("accounts", host_posture.collect_accounts),
                             ("kernel posture",
                              host_posture.collect_kernel_posture)):
        try:
            nao_lidas, limites = [], []
            partes = (nao_lidas, limites) if rotulo == "accounts" else ()
            findings.extend(do_coletor(carregar(*partes), rotulo))
            if desfecho is not None:
                desfecho.append(dict({"coletor": rotulo}, **desfecho_da_leitura(nao_lidas, limites)))
        except Exception as exc:
            logging.getLogger("CollectorMgr").error(
                f"[COLLECT] {rotulo} failed: {exc}")
            _registra(desfecho, rotulo, "falhou", exc)
    if processos:
        try:
            from src.collectors.process_security import collect_process_security
            findings.extend(do_coletor(collect_process_security(processos), "process privileges"))
            _registra(desfecho, "process privileges", "concluido")
        except Exception as exc:
            logging.getLogger("CollectorMgr").error(
                f"[COLLECT] Process privileges failed: {exc}")
            _registra(desfecho, "process privileges", "falhou", exc)
    else:
        _registra(desfecho, "process privileges", "nao executado",
                  "captura sem arvore de processos")
    # [C-120 to C-122] Detection mechanisms as modules (src/detections),
    # discovered at load time, with their own version. deteccao receives the inventory
    # (version of the set and of each module) that goes in the capture.
    try:
        from src import detections
        from src.collectors.process_tree import conteiner_deste_processo
        estado = _pasta_de_estado(config)
        novos, inventario = detections.executar(
            detections.Contexto(processos=processos, config=config, estado_dir=estado,
                                acquirer=acquirer, conteiner_do_agente=conteiner_deste_processo(),
                                janela=janela), desfecho)
        findings.extend(novos)
        if deteccao is not None:
            deteccao.update({"versao": detections.VERSAO_DOS_MECANISMOS,
                             "modulos": inventario})
    except Exception as exc:
        logging.getLogger("CollectorMgr").error(f"[COLLECT] Detection modules failed: {exc}")
        _registra(desfecho, "detection modules", "falhou", exc)
    return sort_findings(dedupe_findings(findings))
