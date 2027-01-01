# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/detections/nome_de_thread_do_kernel.py
# DESCRIPTION: Program that shows itself with the name of a kernel thread (C-210,
#              T1036), such as [kworker/u8:3]. The kernel threads have no executable
#              and descend from kthreadd (pid 2); a process with an executable and
#              the name between brackets chose that name to go unnoticed in the
#              process list.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import re

from src.core.findings import (Finding, SEV_HIGH, SEV_MEDIUM, SRC_HEURISTIC, CONF_CONFIRMED,
                               make_referral)
from src.detections._comum import DIRS_DE_PROGRAMA_INSTALADO, nome_do_programa

META = {
    "nome": "nome_de_thread_do_kernel",
    "versao": "1.0",
    "descricao": "Programa comum que se apresenta com o nome de uma thread do kernel",
    "custo": "captura",
    "precisa": ["processos"],
    "motor_minimo": "2.0.0",
    "emite": ["T1036"],
}

ENTRE_COLCHETES = re.compile(r"^\[[^\[\]]{1,60}\]")
# Names only the kernel uses, for the disguise without brackets.
NOMES_DO_KERNEL = re.compile(
    r"^(kworker/|ksoftirqd/|migration/|kthreadd$|rcu_(sched|preempt|gp|par_gp|tasks)|cpuhp/|"
    r"kswapd\d|jbd2/|kcompactd\d|khugepaged$|kdevtmpfs$|kauditd$|watchdog/|irq/\d)")


def nome_disfarcado(no, do_host=()):
    """
    The kernel thread name the process shows, or "". Between brackets it counts only when
    the kernel uses the name, here (do_host) or in general: some services also write
    their title between brackets.
    """
    cmd = (no.get("cmd") or "").strip()
    m = ENTRE_COLCHETES.match(cmd)
    if m:
        dentro = m.group(0)[1:-1]
        return m.group(0) if dentro in do_host or NOMES_DO_KERNEL.match(dentro) else ""
    primeiro = cmd.split(" ")[0]
    return primeiro if NOMES_DO_KERNEL.match(primeiro) else ""


def detectar(contexto):
    achados = []
    do_host = set((n.get("cmd") or "").strip("[]") for n in (contexto.processos or {}).values()
                  if isinstance(n, dict) and str(n.get("ppid")) == "2")
    for pid, no in sorted((contexto.processos or {}).items(), key=lambda x: int(x[0])):
        if not isinstance(no, dict) or not no.get("exe_path"):
            continue            # kernel thread, or executable not read
        nome = nome_disfarcado(no, do_host)
        if not nome or str(no.get("ppid")) == "2" or str(pid) == "2":
            continue
        exe = no.get("exe_path")
        instalado = exe.startswith(DIRS_DE_PROGRAMA_INSTALADO) and not no.get("exe_deleted")
        achados.append(Finding(
            title="Program disguised as the kernel thread %s" % nome,
            severity=SEV_MEDIUM if instalado else SEV_HIGH, source=SRC_HEURISTIC,
            category="process", target="pid %s (%s)" % (pid, nome_do_programa(no)),
            description=("This process shows the name of a kernel thread, but it has an executable, "
                         "which kernel threads do not have. The name was chosen to go unnoticed in the "
                         "process list."),
            evidence={"pid": pid, "nome_mostrado": nome, "executavel": exe,
                      "ppid": no.get("ppid"), "uid": no.get("uid")},
            technique="T1036", confidence=CONF_CONFIRMED,
            recommendation=("Find who started it and when, and preserve the executable and the memory "
                            "before ending the process."),
            referral=make_referral(
                "Copia do executavel e da memoria do processo",
                "o nome mostrado e falso: so o executavel diz o que esta rodando",
                "pid %s" % pid)))
    return achados
