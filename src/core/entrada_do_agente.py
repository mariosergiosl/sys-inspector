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

import json
import math
import re

from src.core.findings import SEVERITY_ORDER

# No measure of a host passes it, and a larger one overflows a conversion or a date.
MAIOR_NUMERO = 2 ** 70
MAIOR_INTEIRO = 2 ** 63 - 1          # largest integer of the database
MAIOR_PID = 2 ** 31 - 1              # pid_t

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
        return valor if abs(valor) <= MAIOR_NUMERO else None
    if isinstance(valor, float) and math.isfinite(valor):
        return valor if abs(valor) <= MAIOR_NUMERO else None
    return None


def inteiro_do_texto(texto, maximo=MAIOR_INTEIRO):
    """
    The number a text from outside carries, only with the digits 0 to 9; None for anything else.

    [F-877] str.isdigit() also accepts digits int() refuses, as a superscript two, and a number of
    any size, which the database refuses: a link with one of them answered error 500.
    """
    texto = str("" if texto is None else texto).strip()
    if not re.match(r"[0-9]{1,19}\Z", texto) or int(texto) > maximo:
        return None
    return int(texto)


def pid_da_chave(chave):
    """
    PID of a key of the processes of a capture; None when it is not one (F-875).

    One way only to write each number: "007" would take the place of "7".
    """
    pid = inteiro_do_texto(chave, MAIOR_PID) if isinstance(chave, str) else None
    return pid if pid is not None and str(pid) == chave else None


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


# Fields of the delivery envelope by type. They travel outside the encrypted
# content, so whoever holds the agent token writes them freely.
_ENVELOPE_DICIONARIOS = ("host", "metrics", "custody", "findings_summary")
_ENVELOPE_TEXTOS = ("capture_type", "agent_public_key")
_HOST_TEXTOS = ("hostname", "ip_address", "os_info", "os_id", "os_version_id", "fqdn", "clock_source")
_HOST_NUMEROS = ("cycle_seconds", "capture_every", "host_uptime", "agent_uptime", "clock_offset")
_HOST_LISTAS = ("hostnames", "ip_addresses")
_CUSTODIA_TEXTOS = ("digest", "previous_digest", "agent_uuid", "agent_key_fingerprint",
                    "agent_key_event", "agent_key_store", "signature", "signature_algorithm")
# [F-680] Ceilings of what travels in clear beside the capture. Far above what an agent
# sends: a name has at most 255 characters, a public key about 800.
MAX_TEXTO_DO_ENVELOPE = 8192
MAX_NOMES_DO_HOST = 64
MAX_OUTRA_CHAVE = 65536          # unknown or free block, as JSON
_ENVELOPE_CONHECIDAS = _ENVELOPE_DICIONARIOS + _ENVELOPE_TEXTOS + (
    "agent_uuid", "bundle", "agent_key_change", "loss")
# Written by the server while it processes an entry, never accepted from the agent.
_SO_DO_SERVIDOR = ("perda_anterior", "gravada_depois", "envelope_invalido")


def _tirar_tipo_errado(origem, nome, textos=(), numeros=(), listas=()):
    """Copy of a dict without the known fields of the wrong type, and the names taken out."""
    limpo, fora = dict(origem), []
    for campo in textos:
        if limpo.get(campo) is not None and not (
                isinstance(limpo[campo], str) and len(limpo[campo]) <= MAX_TEXTO_DO_ENVELOPE):
            fora.append(campo)
    for campo in numeros:
        if limpo.get(campo) is not None and numero_finito(limpo[campo]) is None:
            fora.append(campo)
    for campo in listas:
        if limpo.get(campo) is not None and not (
                isinstance(limpo[campo], list) and len(limpo[campo]) <= MAX_NOMES_DO_HOST
                and all(isinstance(v, str) and len(v) <= MAX_TEXTO_DO_ENVELOPE for v in limpo[campo])):
            fora.append(campo)
    for campo in fora:
        del limpo[campo]
    return limpo, ["%s.%s" % (nome, campo) for campo in fora]


def _tirar_grandes(origem, nome, fora_da_conta):
    """Copy without the free or unknown entries that, as JSON, go over the ceiling; and their names."""
    limpo, fora = dict(origem), []
    sobra = MAX_OUTRA_CHAVE
    for campo in list(limpo):
        if campo in fora_da_conta:
            continue
        try:
            tamanho = len(json.dumps(limpo[campo])) + len(str(campo))
        except (TypeError, ValueError, RecursionError):
            tamanho = MAX_OUTRA_CHAVE + 1
        if tamanho > sobra:
            del limpo[campo]
            fora.append(("%s.%s" % (nome, campo))[:100])
        else:
            sobra -= tamanho
    return limpo, fora[:20]


def sanear_host(bruto):
    """Host identity with each known field in its type; returns (dict, fields refused)."""
    if bruto is not None and not isinstance(bruto, dict):
        return {}, ["host"]
    limpo, fora = _tirar_tipo_errado(bruto or {}, "host", _HOST_TEXTOS, _HOST_NUMEROS, _HOST_LISTAS)
    if limpo.get("capabilities") is not None and not isinstance(limpo["capabilities"], dict):
        del limpo["capabilities"]
        fora.append("host.capabilities")
    limpo, grandes = _tirar_grandes(limpo, "host", _HOST_TEXTOS + _HOST_NUMEROS + _HOST_LISTAS)
    return limpo, fora + grandes


def sanear_envelope(bruto):
    """
    Delivery envelope with each known field in its type, before anything is stored.

    A field of the wrong type is left out and named, and the capture goes on: it is
    evidence, and refusing it would let a host hide a capture by sending it broken.
    Until 2026-12-29 a "host" that was a list raised after the write, and the capture
    stayed without custody check, alerts and events.
    Returns (envelope, names of the refused fields). host, metrics, custody and
    findings_summary are always dicts.
    """
    if not isinstance(bruto, dict):
        return dict((c, {}) for c in _ENVELOPE_DICIONARIOS), ["envelope"]
    limpo, fora = _tirar_tipo_errado(bruto, "envelope", _ENVELOPE_TEXTOS)
    for campo in _SO_DO_SERVIDOR:
        limpo.pop(campo, None)
    for campo in _ENVELOPE_DICIONARIOS:
        if limpo.get(campo) is None:
            limpo[campo] = {}
        elif not isinstance(limpo[campo], dict):
            limpo[campo] = {}
            fora.append(campo)
    for campo in ("agent_key_change", "loss"):
        if limpo.get(campo) is not None and not isinstance(limpo[campo], dict):
            del limpo[campo]
            fora.append(campo)
    limpo["host"], fora_do_host = sanear_host(limpo["host"])
    # A custody field taken out changes the signed record: the signature check fails.
    limpo["custody"], fora_da_custodia = _tirar_tipo_errado(limpo["custody"], "custody", _CUSTODIA_TEXTOS)
    limpo, grandes = _tirar_grandes(limpo, "envelope", _ENVELOPE_CONHECIDAS)
    for campo in ("custody", "metrics", "findings_summary", "agent_key_change", "loss"):
        if isinstance(limpo.get(campo), dict):
            limpo[campo], mais = _tirar_grandes(limpo[campo], campo, ())
            grandes += mais
    return limpo, fora + fora_do_host + fora_da_custodia + grandes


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
        pid = pid_da_chave(chave) if isinstance(chave, str) else numero_finito(chave)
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
            if valor is None and campo in getattr(node_cls, "NONE_E_NAO_LIDO", ()):
                setattr(node, campo, None)
                continue
            aceito, ajustado = _ajusta_ao_tipo(getattr(node, campo), valor)
            if aceito:
                setattr(node, campo, ajustado)
            elif campo not in invalidos:
                invalidos.append(campo)
        # [F-748] And the ones that left before, when the capture was opened (forma_da_captura).
        antes = pdata.get("invalid_fields")
        invalidos += [c for c in (antes if isinstance(antes, list) else []) if isinstance(c, str) and c not in invalidos]
        if invalidos:
            node.invalid_fields = sorted(invalidos)
        tree.nodes[pid] = node
    return tree
