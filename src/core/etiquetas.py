# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/etiquetas.py
# DESCRIPTION: Agent labels (environment, criticality and owner) to group
#              the hosts and filter the Hosts screen. Environment and owner are short
#              free text; criticality is a closed scale. A value out of format is
#              discarded, never stored.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import re

CAMPOS = ("ambiente", "criticidade", "dono")
CRITICIDADES = ("baixa", "media", "alta", "critica")
TAMANHO_MAXIMO = 40
_RE_TEXTO = re.compile(r"^[A-Za-z0-9 ._@-]+\Z")


def _texto(valor):
    valor = " ".join(str(valor or "").split())[:TAMANHO_MAXIMO]
    return valor if valor and _RE_TEXTO.match(valor) else ""


def validar(campos):
    """Valid labels of the form (dict with only the filled fields)."""
    saida = {}
    for campo in ("ambiente", "dono"):
        valor = _texto((campos or {}).get(campo))
        if valor:
            saida[campo] = valor
    criticidade = str((campos or {}).get("criticidade") or "").strip().lower()
    if criticidade in CRITICIDADES:
        saida["criticidade"] = criticidade
    return saida


def campos_recusados(campos):
    """
    [REV-044] Names of the label fields that were filled and failed validation.
    An empty field is not refused: it removes the label.
    """
    recusados = []
    for campo in ("ambiente", "dono"):
        bruto = str((campos or {}).get(campo) or "").strip()
        if bruto and not _texto(bruto):
            recusados.append(campo)
    criticidade = str((campos or {}).get("criticidade") or "").strip().lower()
    if criticidade and criticidade not in CRITICIDADES:
        recusados.append("criticidade")
    return recusados


def filtro_do_pedido(args):
    """Hosts screen filter from the query (parse_qs); only valid fields."""
    return validar(dict((k, (v or [""])[0]) for k, v in (args or {}).items()
                        if k in CAMPOS))


def casa(etiquetas, filtro):
    """Does the host pass the filter? Case-insensitive comparison."""
    for campo, valor in (filtro or {}).items():
        if str((etiquetas or {}).get(campo) or "").lower() != valor.lower():
            return False
    return True
