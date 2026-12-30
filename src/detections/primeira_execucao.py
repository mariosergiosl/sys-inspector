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

import collections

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


def cortar(ordem, usuario, do_root_):
    """
    [F-628] The base inside its ceiling: what leaves is the oldest one of who has the most.

    One user running 20,000 programs took out those of everybody, which came back as new.
    Those of root count half, so root keeps twice the part of a user.

    PARAMETER ordem: programs, from the one not seen for the longest time.
    PARAMETER usuario: {program: uid}; a program of a base of a former version has none.
    """
    filas = {}
    for exe in ordem:
        filas.setdefault("root" if exe in do_root_ else str(usuario.get(exe, "?")), collections.deque()).append(exe)
    saem = set()
    for _ in range(len(ordem) - MAX_VISTOS):
        maior = max(filas, key=lambda u: len(filas[u]) / (2.0 if u == "root" else 1.0))
        saem.add(filas[maior].popleft())
    return [e for e in ordem if e not in saem]


def detectar(contexto):
    estado = ler_estado(contexto, "primeira_execucao", {})
    ordem = [v for v in (estado.get("vistos") or []) if isinstance(v, str)]
    vistos = set(ordem)
    capturas = int(estado.get("capturas") or 0)
    agora, do_dono, usuario = set(), set(), dict(estado.get("de") or {})
    for no in (contexto.processos or {}).values():
        if isinstance(no, dict):
            exe = (no.get("exe_path") or "").replace(" (deleted)", "")
            if exe.startswith("/"):
                agora.add(exe)
                if do_root(no):
                    do_dono.add(exe)
                    usuario.pop(exe, None)
                elif exe not in vistos:
                    usuario.setdefault(exe, no.get("uid"))
    # [F-571] What root ran comes first: the list shows only the first ones.
    novos = sorted(agora - vistos, key=lambda e: (e not in do_dono, e))
    # [AUD-138] Arrival order: those seen now go to the end, and the cut
    # removes those not seen for the longest time.
    atualizada = [v for v in ordem if v not in agora] + sorted(agora)
    if len(atualizada) > MAX_VISTOS:
        atualizada = cortar(atualizada, usuario, do_dono | set(estado.get("do_root") or []))
    guardados = set(atualizada)
    gravar_estado(contexto, "primeira_execucao", {
        "capturas": capturas + 1, "vistos": atualizada,
        "do_root": sorted((do_dono | set(estado.get("do_root") or [])) & guardados),
        "de": dict((e, u) for e, u in usuario.items() if e in guardados)})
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
