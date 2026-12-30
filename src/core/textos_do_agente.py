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

from src.core.i18n import EN, INGLES, t, traduzir_frase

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
MOLDE_TENTATIVA_DE_CREDENCIAL = (
    "Tentativa de abrir arquivo de credencial sem permissao de leitura (PID %s)",
    "%s pediu para abrir %s durante a captura, e o arquivo nao permite a leitura por este processo. "
    "Os hashes de senha nao foram lidos; a tentativa diz o que o processo procurava.",
)
ACHADOS_COM_MOLDE = (MOLDE_ARQUIVO_DE_CREDENCIAL, MOLDE_TENTATIVA_DE_CREDENCIAL)


def gravar(destino, campo, molde, *partes):
    """Stores in destino[campo] the built text, and next to it the template and the parts."""
    partes = [str(p) for p in partes]
    destino[campo] = molde % tuple(partes)
    destino[campo + SUFIXO_MOLDE] = molde
    destino[campo + SUFIXO_PARTES] = partes
    return destino[campo]


def _molde_no_idioma(molde, idioma):
    """Template in the language; reasons joined by "; " are looked up one by one."""
    texto = t(molde, idioma)
    return texto if texto != molde else "; ".join(t(m, idioma) for m in molde.split("; "))


def montar(molde, partes, idioma=None):
    """Template in the language with the parts, which are data and stay as they came. None if it does not fit."""
    if not isinstance(molde, str) or not isinstance(partes, (list, tuple)) \
            or molde.count("%s") != len(partes) or "%" in molde.replace("%s", ""):
        return None
    try:
        return _molde_no_idioma(molde, idioma) % tuple(str(p) for p in partes)
    except (TypeError, ValueError):
        return None


def no_idioma(origem, campo, idioma=None):
    """Text of origem[campo] in the language: by the stored template, or by the catalogue (old capture)."""
    origem = origem if isinstance(origem, dict) else {}
    texto = montar(origem.get(campo + SUFIXO_MOLDE), origem.get(campo + SUFIXO_PARTES), idioma)
    if texto is not None:
        return texto
    return traduzir_frase(str(origem.get(campo) or ""), idioma)


def motivo_do_coletor(desfecho, idioma=None):
    """Outcome of a collector in one line, in the language of the request: name, state and reason."""
    linha = "%s: %s" % (traduzir_frase(str(desfecho.get("coletor") or "?"), idioma),
                        traduzir_frase(str(desfecho.get("situacao") or "?"), idioma))
    return linha + (" (%s)" % traduzir_frase(no_idioma(desfecho, "motivo", idioma), idioma) if desfecho.get("motivo") else "")


def _partes_pelo_ingles(molde, texto):
    """
    Parts of the text stored in English by the template, or None. [F-564] Piece by piece
    (str.find), in linear time: an expression with several lazy groups goes back and forth.
    """
    fixos = t(molde, EN).split("%s")
    fim = len(texto) - len(fixos[-1])
    if not texto.startswith(fixos[0]) or not texto.endswith(fixos[-1]) or fim < len(fixos[0]):
        return None
    pos, partes = len(fixos[0]), []
    for fixo in fixos[1:-1]:
        corte = texto.find(fixo, pos, fim)
        if corte < 0:
            return None
        partes.append(texto[pos:corte])
        pos = corte + len(fixo)
    return partes + [texto[pos:fim]]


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
        do_titulo = _partes_pelo_ingles(molde_t, titulo)
        da_descricao = do_titulo and _partes_pelo_ingles(molde_d, descricao)
        if da_descricao:
            return {"title": [molde_t, do_titulo], "description": [molde_d, da_descricao]}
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


# [F-532] Types of timeline event whose subject is written by the tool. In the others (processes,
# connections, journal, audit) the subject is data of the host and stays as it came.
_ASSUNTO_DA_FERRAMENTA = ("kernel.observed", "finding.raised", "persistence.created", "capture.taken",
                          "host.signal", "inferred.series")
_FIM_DO_ASSUNTO = re.compile(r"^(.*) \((zerado|cortado para \d+ bytes)\)$", re.S)
GATILHO_DOS_VITAIS = "gatilho dos vitais"
# Written by eventfmt.formata_escuta at the end of the subject, after the name of the program.
ESCUTA_SEM_REDE = "local (nao IP)"


def assunto_do_evento(evento, idioma=None):
    """Subject of a timeline event in the language; a command, a path and a name stay as they came."""
    assunto = str(evento.get("subject") or "")
    if evento.get("type") not in _ASSUNTO_DA_FERRAMENTA or (
            evento.get("type") == "inferred.series" and (evento.get("detail") or {}).get("pid") is not None):
        return assunto
    inicio, separador, resto = assunto.partition(": ")
    if not separador or inicio not in INGLES:
        return traduzir_frase(assunto, idioma)
    if inicio == GATILHO_DOS_VITAIS:
        return t(inicio, idioma) + separador + traduzir_frase(resto, idioma)
    fim = _FIM_DO_ASSUNTO.match(resto)
    if fim:
        resto = "%s (%s)" % (fim.group(1), traduzir_frase(fim.group(2), idioma))
    elif resto.endswith(ESCUTA_SEM_REDE):
        resto = resto[:-len(ESCUTA_SEM_REDE)] + t(ESCUTA_SEM_REDE, idioma)
    return t(inicio, idioma) + separador + resto


def descricao_do_modulo(linha, idioma=None):
    """[F-532] Line of a marked kernel module (rootkit.py), part by part: name and load, file, hash, owner."""
    partes = str(linha).split("; ")
    if len(partes) < 2:
        return traduzir_frase(linha, idioma)
    partes = ["; ".join(partes[:2])] + partes[2:]
    return "; ".join(traduzir_frase(p, idioma) for p in partes)
