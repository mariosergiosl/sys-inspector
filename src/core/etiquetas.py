# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/etiquetas.py
# DESCRIPTION: Etiquetas dos agentes (ambiente, criticidade e dono) para agrupar
#              os hosts e filtrar a tela Hosts. Ambiente e dono sao texto curto
#              livre; criticidade e uma escala fechada. Valor fora do formato e
#              descartado, nunca gravado.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import re

CAMPOS = ("ambiente", "criticidade", "dono")
CRITICIDADES = ("baixa", "media", "alta", "critica")
TAMANHO_MAXIMO = 40
_RE_TEXTO = re.compile(r"^[A-Za-z0-9 ._@-]+$")


def _texto(valor):
    valor = " ".join(str(valor or "").split())[:TAMANHO_MAXIMO]
    return valor if valor and _RE_TEXTO.match(valor) else ""


def validar(campos):
    """Etiquetas validas do formulario (dict so com os campos preenchidos)."""
    saida = {}
    for campo in ("ambiente", "dono"):
        valor = _texto((campos or {}).get(campo))
        if valor:
            saida[campo] = valor
    criticidade = str((campos or {}).get("criticidade") or "").strip().lower()
    if criticidade in CRITICIDADES:
        saida["criticidade"] = criticidade
    return saida


def filtro_do_pedido(args):
    """Filtro da tela Hosts a partir da query (parse_qs); so campos validos."""
    return validar(dict((k, (v or [""])[0]) for k, v in (args or {}).items()
                        if k in CAMPOS))


def casa(etiquetas, filtro):
    """O host passa no filtro? Comparacao sem diferenca de maiusculas."""
    for campo, valor in (filtro or {}).items():
        if str((etiquetas or {}).get(campo) or "").lower() != valor.lower():
            return False
    return True
