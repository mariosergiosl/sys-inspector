# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/reports/modelo.py
# DESCRIPTION: Generic report model and common filters (F-464).
#
#              A report is a list of sections; each section has columns and
#              rows (lists of simple values). Outputs read only this
#              model, and no report builds HTML or CSV on its own.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================
import calendar
import datetime
import math
import time


class TextoDoServidor(str):
    """
    [AUD-217] A cell value written by the server in a data column
    ("(sem etiqueta)" among the user labels): the HTML shows it in the
    request language; CSV and JSON receive it as plain text. With a template
    ("%d de %d"), the HTML translates the template and puts the parts back.
    """

    def __new__(cls, texto, molde=None, partes=()):
        novo = str.__new__(cls, texto)
        novo.molde, novo.partes = molde, tuple(partes)
        return novo

    @classmethod
    def de_molde(cls, molde, *partes):
        """Text built from the template, which keeps template and parts for the HTML."""
        return cls(molde % partes, molde, partes)


class Secao(object):
    """
    A report table: title, columns, rows and an optional note.
    pilulas: names of the columns whose value is a state (becomes a pill in the HTML);
    numericas: names of the right-aligned columns;
    traduzidas: columns whose text is written by the server (state, reason,
    what to do), which the HTML shows in the request language. The other columns
    carry host data and stay as they came (AUD-217).
    """

    def __init__(self, titulo, colunas, linhas=None, nota=None, pilulas=(), numericas=(),
                 traduzidas=()):
        self.titulo = titulo
        self.colunas = list(colunas)
        self.linhas = [list(l) for l in (linhas or [])]
        self.nota = nota
        self.pilulas = set(pilulas)
        self.numericas = set(numericas)
        self.traduzidas = set(traduzidas)

    def para_dict(self):
        """Forma serializavel da secao (saida JSON)."""
        return {"titulo": self.titulo, "colunas": self.colunas,
                "linhas": self.linhas, "nota": self.nota}


class Relatorio(object):
    """Result of a catalogue report."""

    def __init__(self, chave, titulo, filtros=None, gerado_em=None):
        self.chave = chave
        self.titulo = titulo
        self.filtros = dict(filtros or {})
        self.gerado_em = time.time() if gerado_em is None else gerado_em
        self.resumo = []
        self.secoes = []
        # [D-020] What the report CANNOT measure (missing source, ceiling
        # reached, filter that does not apply): always shown.
        self.transparencia = []
        # [AUD-217] A warning built from template and parts: the HTML translates the template and the
        # text parts; CSV and JSON carry the ready text, as before.
        self.partes_dos_avisos = {}
        # [UX-040] What the report is for and the standards it supports; the
        # catalogue fills it from the entry (gerar_relatorio).
        self.para_que = None
        self.normas = ()
        self.times = ()

    def avisar(self, texto, *partes, **opcoes):
        """
        Row of the transparency block (D-020). With parts, the text is the template
        ("Sem captura completa legivel: %s."); opcoes["dado"] lists the indexes
        of the parts that are host data (name, path) and are never translated.
        """
        if partes:
            molde = texto
            texto = molde % partes
            self.partes_dos_avisos[texto] = (molde, partes, tuple(opcoes.get("dado", ())))
        if texto and texto not in self.transparencia:
            self.transparencia.append(texto)

    def acrescentar_resumo(self, rotulo, valor):
        """Row of the summary panel at the top (label, value)."""
        self.resumo.append((rotulo, valor))

    def secao(self, titulo, colunas, linhas=None, nota=None, pilulas=(), numericas=(),
              traduzidas=()):
        """Adds and returns a section."""
        nova = Secao(titulo, colunas, linhas, nota, pilulas, numericas, traduzidas)
        self.secoes.append(nova)
        return nova

    def para_dict(self):
        """Forma serializavel do relatorio inteiro (saida JSON)."""
        return {"relatorio": self.chave, "titulo": self.titulo,
                "gerado_em": self.gerado_em, "filtros": self.filtros,
                "resumo": [{"rotulo": r, "valor": v} for r, v in self.resumo],
                "secoes": [s.para_dict() for s in self.secoes],
                "transparencia": list(self.transparencia),
                "para_que": self.para_que, "normas": list(self.normas),
                "times": list(self.times)}


FILTROS_COMUNS = ("agente", "ambiente", "criticidade", "dono", "desde", "ate", "perfil")


def ler_filtros(parametros):
    """
    Common filters from a dict of parameters (HTTP query or command
    line). An empty value is ignored; desde/ate become a number (epoch) or
    are dropped when they are not a number.
    """
    filtros = {}
    for chave in FILTROS_COMUNS:
        valor = parametros.get(chave)
        if isinstance(valor, (list, tuple)):
            valor = valor[0] if valor else None
        if valor is None or str(valor).strip() == "":
            continue
        valor = str(valor).strip()[:128]
        if chave in ("desde", "ate"):
            valor = data_do_filtro(valor, fim_do_dia=(chave == "ate"))
            if valor is None:
                continue
        filtros[chave] = valor
    return filtros


def data_do_filtro(texto, fim_do_dia=False):
    """
    Filter date as UTC epoch: accepts epoch or YYYY-MM-DD (the whole day
    in UTC; in "ate", up to the end of the day). Unreadable text returns None.
    """
    try:
        # [F-766] "nan" and "inf" are numbers for float() and no date at all.
        return float(texto) if math.isfinite(float(texto)) else None
    except (TypeError, ValueError):
        pass
    try:
        dia = datetime.datetime.strptime(str(texto)[:10], "%Y-%m-%d")
    except ValueError:
        return None
    inicio = float(calendar.timegm(dia.timetuple()))
    return inicio + 86399.0 if fim_do_dia else inicio


def agente_passa(agente, etiquetas, filtros):
    """True when the agent meets the agent and label filters."""
    if filtros.get("agente") and filtros["agente"] not in (
            agente.get("uuid"), agente.get("hostname")):
        return False
    rotulos = etiquetas.get(agente.get("uuid")) or {}
    for campo in ("ambiente", "criticidade", "dono"):
        if filtros.get(campo) and str(rotulos.get(campo) or "") != filtros[campo]:
            return False
    return True


def instante_passa(instante, filtros):
    """True when the instant falls within desde/ate (without a filter, it passes)."""
    if instante is None:
        return filtros.get("desde") is None and filtros.get("ate") is None
    if filtros.get("desde") is not None and instante < filtros["desde"]:
        return False
    if filtros.get("ate") is not None and instante > filtros["ate"]:
        return False
    return True
