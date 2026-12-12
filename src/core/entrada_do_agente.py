# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/entrada_do_agente.py
# DESCRIPTION: Type checks for what an agent sends in clear or inside the capture,
#              before the server stores it or builds a screen from it.
#
#              A compromised host holds valid agent credentials, so everything
#              it sends is untrusted input. Until 2026-12-12 the capture metrics,
#              the findings summary and the process fields were stored and
#              rendered with whatever type the agent chose: a PID sent as text
#              became script in the report (REV-001), a number sent as text
#              stopped the report and the panel (REV-002, REV-022).
#
#              Rule: a field the server knows keeps the type of its initial
#              value; a value of another type is replaced by the default and the
#              field name is recorded, so the screen can say the capture carried
#              an invalid value instead of hiding the whole capture.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import math

from src.core.findings import SEVERITY_ORDER

# Numeric columns of the capture summary (collectors/manager.summarize_metrics).
METRICAS_INTEIRAS = ("pids", "score")
METRICAS_REAIS = ("cpu", "mem")

# Fields of the process taken from the constructor, never from the loop: the
# PID comes from the dictionary key and is the identity of the node.
_CAMPOS_DO_CONSTRUTOR = ("pid", "ppid")


def numero_finito(valor):
    """
    Returns valor as int or float when it is a finite number, otherwise None.

    Booleans count as numbers (the database stores them as 0 and 1). Text is
    never converted: a legitimate agent always sends numbers, and accepting
    "12" would hide a tampered capture.
    """
    if isinstance(valor, bool):
        return int(valor)
    if isinstance(valor, int):
        return valor
    if isinstance(valor, float) and math.isfinite(valor):
        return valor
    return None


def inteiro_tolerante(valor, padrao=0):
    """Integer value for counters read back from storage; default when not a finite number."""
    numero = numero_finito(valor)
    if numero is None:
        return padrao
    return int(numero)


def real_tolerante(valor, padrao=0.0):
    """Float value for averages read back from storage; default when not a finite number."""
    numero = numero_finito(valor)
    if numero is None:
        return padrao
    return float(numero)


def sanear_metricas(bruto):
    """Capture metrics reduced to the known keys, each one a finite number."""
    if not isinstance(bruto, dict):
        return {}
    limpo = {}
    for chave in METRICAS_INTEIRAS:
        if chave in bruto:
            limpo[chave] = inteiro_tolerante(bruto.get(chave))
    for chave in METRICAS_REAIS:
        if chave in bruto:
            limpo[chave] = real_tolerante(bruto.get(chave))
    return limpo


def sanear_resumo_achados(bruto):
    """
    Findings summary reduced to the known severities, each one a count >= 0.

    Returns {} for anything that is not a dict, so readers can always do
    resumo.get("High", 0) + ... without a type check of their own.
    """
    if not isinstance(bruto, dict):
        return {}
    limpo = {}
    for nivel in SEVERITY_ORDER:
        if nivel in bruto:
            limpo[nivel] = max(0, inteiro_tolerante(bruto.get(nivel)))
    return limpo


def _ajusta_ao_tipo(padrao, valor):
    """
    Value converted to the type of the field default.

    Returns (accepted, value). When not accepted, value is the default.
    """
    if isinstance(padrao, bool):
        if isinstance(valor, bool):
            return True, valor
        if numero_finito(valor) in (0, 1):
            return True, bool(valor)
        return False, padrao
    if isinstance(padrao, (int, float)):
        numero = numero_finito(valor)
        if numero is None:
            return False, padrao
        return True, numero
    if isinstance(padrao, str):
        if isinstance(valor, str):
            return True, valor
        if numero_finito(valor) is not None:
            return True, str(valor)
        return False, padrao
    if isinstance(padrao, (list, set)):
        if not isinstance(valor, (list, tuple, set)):
            return False, padrao
        if isinstance(padrao, set):
            try:
                return True, set(valor)
            except TypeError:
                return False, padrao
        return True, list(valor)
    if isinstance(padrao, dict):
        if isinstance(valor, dict):
            return True, valor
        return False, padrao
    # Default None: optional block (security context, namespaces, inspector).
    # Any JSON value is accepted; the screens escape text and test the type.
    return True, valor


def reconstruir_arvore(json_data, tree_cls, node_cls):
    """
    Rebuilds the process tree of a capture with each known field in its type.

    PARAMETER json_data: decrypted capture (dict with "processes").
    PARAMETER tree_cls: ProcessTree class (passed in to keep this module free of /proc).
    PARAMETER node_cls: ProcessNode class.
    Returns the tree. A node with rejected fields gets invalid_fields, a sorted list.
    """
    tree = tree_cls()
    brutos = json_data.get("processes") if isinstance(json_data, dict) else None
    if not isinstance(brutos, dict):
        return tree
    for chave, pdata in brutos.items():
        pid = numero_finito(chave) if not isinstance(chave, str) else None
        if isinstance(chave, str) and chave.strip().lstrip("-").isdigit():
            pid = int(chave)
        if pid is None or not isinstance(pdata, dict):
            continue
        pid = int(pid)
        invalidos = []
        ppid = numero_finito(pdata.get("ppid", 0))
        if ppid is None:
            invalidos.append("ppid")
            ppid = 0
        uid = numero_finito(pdata.get("uid", 0))
        if uid is None:
            invalidos.append("uid")
            uid = 0
        prio = numero_finito(pdata.get("prio", 120))
        if prio is None:
            invalidos.append("prio")
            prio = 120
        loginuid = pdata.get("loginuid")
        if loginuid is not None and numero_finito(loginuid) is None:
            invalidos.append("loginuid")
            loginuid = None
        cmd = pdata.get("cmd", "?")
        if not isinstance(cmd, str):
            invalidos.append("cmd")
            cmd = "?"
        node = node_cls(pid, int(ppid), cmd, int(uid), prio,
                        int(loginuid) if loginuid is not None else None)
        for campo, valor in pdata.items():
            if campo in _CAMPOS_DO_CONSTRUTOR or not isinstance(campo, str):
                continue
            if not hasattr(node, campo) or campo.startswith("_"):
                continue
            aceito, ajustado = _ajusta_ao_tipo(getattr(node, campo), valor)
            if aceito:
                setattr(node, campo, ajustado)
            elif campo not in invalidos:
                invalidos.append(campo)
        if invalidos:
            node.invalid_fields = sorted(invalidos)
        tree.nodes[pid] = node
    return tree
