# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/textos_do_agente.py
# DESCRIPTION: [F-480] Texto que o agente grava pronto na captura (motivo da
#              verificacao SCAP, achado de coletor) leva tambem o molde e as
#              partes variaveis; o servidor monta o texto no idioma do pedido.
#              O texto gravado continua igual (CSV, JSON, API e capturas antigas
#              sem molde), e a captura antiga e reconhecida pelo proprio texto.
#
# AUTHOR: Mario Luz
# ==============================================================================
"""Texts the agent records with a template and variable parts, shown in the request language."""

import re

from src.core.i18n import EN, t, traduzir_frase

SUFIXO_MOLDE = "_molde"
SUFIXO_PARTES = "_partes"

# [F-480] Achados cujo texto o coletor grava em ingles (titulo e descricao no
# payload, como os demais) e que levam molde em portugues para a tela pt-BR.
# Cada item: (titulo, descricao), moldes em portugues sem acento, chaves do
# catalogo; o ingles de cada molde no catalogo e exatamente o texto gravado.
MOLDE_ARQUIVO_DE_CREDENCIAL = (
    "Arquivo de credencial aberto por programa inesperado (PID %s)",
    "%s abriu %s durante a captura. So ferramentas de autenticacao e de contas "
    "tem motivo para ler hashes de senha; qualquer outro programa fazendo isso e "
    "candidato a extracao de credenciais.",
)
ACHADOS_COM_MOLDE = (MOLDE_ARQUIVO_DE_CREDENCIAL,)


def gravar(destino, campo, molde, *partes):
    """Grava em destino[campo] o texto montado, e ao lado o molde e as partes."""
    partes = [str(p) for p in partes]
    destino[campo] = molde % tuple(partes)
    destino[campo + SUFIXO_MOLDE] = molde
    destino[campo + SUFIXO_PARTES] = partes
    return destino[campo]


def montar(molde, partes, idioma=None):
    """Molde no idioma com as partes, que sao dado e ficam como vieram. None se nao fecha."""
    if not isinstance(molde, str) or not isinstance(partes, (list, tuple)) \
            or molde.count("%s") != len(partes) or "%" in molde.replace("%s", ""):
        return None
    try:
        return t(molde, idioma) % tuple(str(p) for p in partes)
    except (TypeError, ValueError):
        return None


def no_idioma(origem, campo, idioma=None):
    """Texto de origem[campo] no idioma: pelo molde gravado, ou pelo catalogo (captura antiga)."""
    origem = origem if isinstance(origem, dict) else {}
    texto = montar(origem.get(campo + SUFIXO_MOLDE), origem.get(campo + SUFIXO_PARTES), idioma)
    if texto is not None:
        return texto
    return traduzir_frase(str(origem.get(campo) or ""), idioma)


def _padrao_do_ingles(molde):
    """Expressao que reconhece o texto gravado em ingles pelo molde (partes nos grupos)."""
    ingles = t(molde, EN)
    return re.compile("^" + "(.*?)".join(re.escape(p) for p in ingles.split("%s")) + "$", re.S)


def partes_do_achado(achado):
    """
    Molde e partes de titulo e descricao do achado: os gravados (campo
    'textos'), ou os reconhecidos no texto em ingles da captura antiga. None se
    o achado nao tem molde.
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
    """Copia do achado com titulo e descricao no idioma; sem molde, o proprio achado."""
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
    """Lista de achados com o texto dos que tem molde no idioma do pedido."""
    if not isinstance(achados, list):
        return achados
    return [achado_no_idioma(a, idioma) for a in achados]
