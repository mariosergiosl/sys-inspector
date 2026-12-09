# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/detections/primeira_execucao.py
# DESCRIPTION: Linha de base do proprio host (C-059): executaveis que nunca
#              rodaram nas capturas anteriores deste agente. Depois de
#              CAPTURAS_PARA_A_BASE capturas, o que aparece pela primeira vez
#              vira um achado Low, um so por captura, com a lista. Atualizacao
#              de pacote tambem gera executavel novo: por isso e Low e por isso
#              o achado diz se o arquivo pertence a pacote (evidencia), para
#              quem le separar a rotina do resto.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

from src.core.findings import Finding, SEV_LOW, SRC_HEURISTIC, CONF_CONFIRMED
from src.detections._comum import ler_estado, gravar_estado

META = {
    "nome": "primeira_execucao",
    "versao": "1.0",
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
    agora = set()
    for no in (contexto.processos or {}).values():
        if isinstance(no, dict):
            exe = (no.get("exe_path") or "").replace(" (deleted)", "")
            if exe.startswith("/"):
                agora.add(exe)
    novos = sorted(agora - vistos)
    # [AUD-138] Ordem de chegada: os vistos agora vao para o fim, e o corte
    # tira os que nao aparecem ha mais tempo.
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
                  "capturas_na_base": capturas},
        confidence=CONF_CONFIRMED)]
