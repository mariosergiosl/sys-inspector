# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/detections/espera_por_inspetor.py
# DESCRIPTION: Programs held by another one that inspects the files they open
#              (C-211). A security agent in blocking mode (fanotify content classes)
#              makes the kernel stop the process until it answers; when it answers
#              slowly, the service times out although nothing is wrong with it. One
#              finding with who inspects, who waits, how many and for how long.
#
#              An agent that works through a kernel module or eBPF, without
#              fanotify, does not leave this sign.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

from src.core.findings import Finding, SEV_MEDIUM, SRC_HEURISTIC, CONF_PROBABLE
from src.detections._comum import nome_do_programa

META = {
    "nome": "espera_por_inspetor",
    "versao": "1.0",
    "descricao": "Processos parados a espera de um programa que inspeciona os arquivos abertos",
    "custo": "captura",
    "precisa": ["inspecao"],
    "motor_minimo": "2.0.0",
    "emite": [],
}

# A thread caught waiting in this share of the readings, or a process caught in this
# many in a row: the usual wait lasts microseconds and is almost never caught.
MIN_PARTE = 0.3
MIN_SEGUIDAS = 2


def detectar(contexto):
    m = contexto.inspecao or {}
    leituras, esperando = m.get("leituras") or 0, m.get("esperando") or []
    if not leituras or not esperando:
        return []
    parte = float(m.get("leituras_com_espera") or 0) / leituras
    seguidas = max(e.get("seguidas") or 0 for e in esperando)
    # One coincidence in a short capture is not a wait.
    if (m.get("leituras_com_espera") or 0) < 2 or (parte < MIN_PARTE and seguidas < MIN_SEGUIDAS):
        return []
    processos = contexto.processos or {}

    def nome(pid):
        no = processos.get(str(pid)) or processos.get(pid) or {}
        return nome_do_programa(no) or "pid %s" % pid
    inspetores = sorted(set(nome(p) for p in m.get("inspetores") or []))
    return [Finding(
        title="Processes held by the inspection of %s" % ", ".join(inspetores),
        severity=SEV_MEDIUM, source=SRC_HEURISTIC, category="performance",
        target=", ".join(inspetores),
        description=("A program that inspects the files opened by the others was making them wait: the "
                     "kernel holds each one until the answer comes. A service in this state answers "
                     "late or times out, with no error of its own."),
        evidence={
            "inspetores": ["pid %s (%s)" % (p, nome(p)) for p in m.get("inspetores") or []],
            "esperando": ["pid %s (%s): %d de %d leituras, ate %d thread(s)"
                          % (e["pid"], e.get("programa") or nome(e["pid"]), e["leituras"], leituras,
                             e.get("fios") or 1) for e in esperando[:20]],
            "processos_esperando": m.get("total_esperando") or len(esperando),
            "parte_do_tempo_com_espera": "%d%%" % round(parte * 100)},
        confidence=CONF_PROBABLE,
        recommendation=("Compare the service with the inspection suspended for a short, authorized test. "
                        "If the wait disappears, ask the vendor for an exclusion of the folders and "
                        "programs of the service, or for the non-blocking mode."))]
