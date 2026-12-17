# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/textos_do_agente.py
# DESCRIPTION: [F-480] Text the agent stores ready in the capture (SCAP check
#              reason, collector finding) also carries the template and the
#              variable parts; the server builds the text in the request language.
#              The stored text stays the same (CSV, JSON, API and old captures
#              without a template), and an old capture is recognized by the text itself.
#
# AUTHOR: Mario Luz
# ==============================================================================
"""Texts the agent records with a template and variable parts, shown in the request language."""

import re

from src.core.i18n import EN, t, traduzir_frase

SUFIXO_MOLDE = "_molde"
SUFIXO_PARTES = "_partes"

# [F-480] Findings whose text the collector stores in English (title and description in the
# payload, like the others) and that carry a Portuguese template for the pt-BR screen.
# Each item: (title, description), templates in Portuguese without accents, catalogue
# keys; the English of each template in the catalogue is exactly the stored text.
MOLDE_ARQUIVO_DE_CREDENCIAL = (
    "Arquivo de credencial aberto por programa inesperado (PID %s)",
    "%s abriu %s durante a captura. So ferramentas de autenticacao e de contas "
    "tem motivo para ler hashes de senha; qualquer outro programa fazendo isso e "
    "candidato a extracao de credenciais.",
)
ACHADOS_COM_MOLDE = (MOLDE_ARQUIVO_DE_CREDENCIAL,)


def gravar(destino, campo, molde, *partes):
    """Stores in destino[campo] the built text, and next to it the template and the parts."""
    partes = [str(p) for p in partes]
    destino[campo] = molde % tuple(partes)
    destino[campo + SUFIXO_MOLDE] = molde
    destino[campo + SUFIXO_PARTES] = partes
    return destino[campo]


def montar(molde, partes, idioma=None):
    """Template in the language with the parts, which are data and stay as they came. None if it does not fit."""
    if not isinstance(molde, str) or not isinstance(partes, (list, tuple)) \
            or molde.count("%s") != len(partes) or "%" in molde.replace("%s", ""):
        return None
    try:
        return t(molde, idioma) % tuple(str(p) for p in partes)
    except (TypeError, ValueError):
        return None


def no_idioma(origem, campo, idioma=None):
    """Text of origem[campo] in the language: by the stored template, or by the catalogue (old capture)."""
    origem = origem if isinstance(origem, dict) else {}
    texto = montar(origem.get(campo + SUFIXO_MOLDE), origem.get(campo + SUFIXO_PARTES), idioma)
    if texto is not None:
        return texto
    return traduzir_frase(str(origem.get(campo) or ""), idioma)


def _padrao_do_ingles(molde):
    """Expression that recognizes the text stored in English by the template (parts in the groups)."""
    ingles = t(molde, EN)
    return re.compile("^" + "(.*?)".join(re.escape(p) for p in ingles.split("%s")) + "$", re.S)


def partes_do_achado(achado):
    """
    Template and parts of the finding title and description: the stored ones (field
    'textos'), or those recognized in the English text of an old capture. None if
    the finding has no template.
    """
    textos = achado.get("textos")
    if isinstance(textos, dict) and textos:
        return textos
    titulo, descricao = achado.get("title") or "", achado.get("description") or ""
    for molde_t, molde_d in ACHADOS_COM_MOLDE:
        mt, md = _padrao_do_ingles(molde_t).match(titulo), _padrao_do_ingles(molde_d).match(descricao)
        if mt and md:
            return {"title": [molde_t, list(mt.groups())], "description": [molde_d, list(md.groups())]}
    return None


def achado_no_idioma(achado, idioma=None):
    """Copy of the finding with title and description in the language; without a template, the finding itself."""
    if not isinstance(achado, dict):
        return achado
    textos = partes_do_achado(achado)
    if not textos:
        return achado
    copia = dict(achado)
    for campo in ("title", "description"):
        par = textos.get(campo)
        if isinstance(par, (list, tuple)) and len(par) == 2:
            texto = montar(par[0], par[1], idioma)
            if texto is not None:
                copia[campo] = texto
    return copia


def achados_no_idioma(achados, idioma=None):
    """List of findings with the text of those that have a template in the request language."""
    if not isinstance(achados, list):
        return achados
    return [achado_no_idioma(a, idioma) for a in achados]
