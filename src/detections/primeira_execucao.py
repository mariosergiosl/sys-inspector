# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/detections/primeira_execucao.py
# DESCRIPTION: Baseline of the host itself (C-059): executables that never
#              ran in the previous captures of this agent. After
#              CAPTURAS_PARA_A_BASE captures, what shows up for the first time
#              becomes a Low finding, one per capture, with the list. A package
#              update also produces new executables: that is why it is Low and why
#              the finding says whether the file belongs to a package (evidence), so
#              the reader can separate routine from the rest.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

from src.core.findings import Finding, SEV_LOW, SRC_HEURISTIC, CONF_CONFIRMED
from src.detections._comum import do_root, ler_estado, gravar_estado

META = {
    "nome": "primeira_execucao",
    "versao": "1.1",
    "descricao": "Executavel nunca visto nas capturas anteriores do host",
    "custo": "captura",
    "precisa": ["processos", "estado"],
    "motor_minimo": "1.4.1",
    "emite": [],
}

CAPTURAS_PARA_A_BASE = 5
MAX_VISTOS = 20000
MAX_NA_LISTA = 30


def detectar(contexto):
    estado = ler_estado(contexto, "primeira_execucao", {})
    ordem = [v for v in (estado.get("vistos") or []) if isinstance(v, str)]
    vistos = set(ordem)
    capturas = int(estado.get("capturas") or 0)
    agora, do_dono = set(), set()
    for no in (contexto.processos or {}).values():
        if isinstance(no, dict):
            exe = (no.get("exe_path") or "").replace(" (deleted)", "")
            if exe.startswith("/"):
                agora.add(exe)
                if do_root(no):
                    do_dono.add(exe)
    # [F-571] What root ran comes first: the list shows only the first ones.
    novos = sorted(agora - vistos, key=lambda e: (e not in do_dono, e))
    # [AUD-138] Arrival order: those seen now go to the end, and the cut
    # removes those not seen for the longest time.
    atualizada = [v for v in ordem if v not in agora] + sorted(agora)
    gravar_estado(contexto, "primeira_execucao", {
        "capturas": capturas + 1, "vistos": atualizada[-MAX_VISTOS:]})
    if capturas < CAPTURAS_PARA_A_BASE or not novos:
        return []
    return [Finding(
        title="%d executable(s) never seen on this host before" % len(novos),
        severity=SEV_LOW, source=SRC_HEURISTIC, category="baseline",
        target=", ".join(novos[:3]) + (" ..." if len(novos) > 3 else ""),
        description=("These executables ran now and in none of the previous %d captures "
                     "of this agent. Package updates also produce new executables; the "
                     "rest is what changed in how the host is used." % capturas),
        evidence={"executaveis": novos[:MAX_NA_LISTA], "total": len(novos),
                  "capturas_na_base": capturas,
                  # A full base forgets the oldest ones, which then come back as new.
                  "base_no_limite": len(ordem) >= MAX_VISTOS},
        confidence=CONF_CONFIRMED)]
