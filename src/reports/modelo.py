# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/reports/modelo.py
# DESCRIPTION: Modelo generico de relatorio e filtros comuns (F-464).
#
#              Um relatorio e uma lista de secoes; cada secao tem colunas e
#              linhas (listas de valores simples). As saidas leem so este
#              modelo, e nenhum relatorio monta HTML ou CSV por conta propria.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================
import calendar
import datetime
import time


class TextoDoServidor(str):
    """
    [AUD-217] Valor de celula escrito pelo servidor numa coluna de dado
    ("(sem etiqueta)" entre as etiquetas do usuario): o HTML o mostra no
    idioma do pedido; CSV e JSON o recebem como texto comum. Com molde
    ("%d de %d"), o HTML traduz o molde e repoe as partes.
    """

    def __new__(cls, texto, molde=None, partes=()):
        novo = str.__new__(cls, texto)
        novo.molde, novo.partes = molde, tuple(partes)
        return novo

    @classmethod
    def de_molde(cls, molde, *partes):
        """Texto montado do molde, que guarda molde e partes para o HTML."""
        return cls(molde % partes, molde, partes)


class Secao(object):
    """
    Uma tabela do relatorio: titulo, colunas, linhas e nota opcional.
    pilulas: nomes das colunas cujo valor e estado (vira pilula no HTML);
    numericas: nomes das colunas alinhadas a direita;
    traduzidas: colunas cujo texto e escrito pelo servidor (estado, motivo,
    o que fazer), que o HTML mostra no idioma do pedido. As demais colunas
    levam dado do host e ficam como vieram (AUD-217).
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
    """Resultado de um relatorio do catalogo."""

    def __init__(self, chave, titulo, filtros=None, gerado_em=None):
        self.chave = chave
        self.titulo = titulo
        self.filtros = dict(filtros or {})
        self.gerado_em = time.time() if gerado_em is None else gerado_em
        self.resumo = []
        self.secoes = []
        # [D-020] O que o relatorio NAO pode medir (fonte ausente, teto
        # atingido, filtro que nao se aplica): sai sempre visivel.
        self.transparencia = []
        # [AUD-217] Aviso montado de molde e partes: o HTML traduz o molde e as
        # partes de texto; CSV e JSON levam o texto pronto, como antes.
        self.partes_dos_avisos = {}
        # [UX-040] Para que o relatorio serve e as normas que ele apoia; o
        # catalogo preenche a partir da entrada (gerar_relatorio).
        self.para_que = None
        self.normas = ()
        self.times = ()

    def avisar(self, texto, *partes, **opcoes):
        """
        Linha do bloco de transparencia (D-020). Com partes, texto e o molde
        ("Sem captura completa legivel: %s."); opcoes["dado"] lista os indices
        das partes que sao dado do host (nome, caminho) e nunca se traduzem.
        """
        if partes:
            molde = texto
            texto = molde % partes
            self.partes_dos_avisos[texto] = (molde, partes, tuple(opcoes.get("dado", ())))
        if texto and texto not in self.transparencia:
            self.transparencia.append(texto)

    def acrescentar_resumo(self, rotulo, valor):
        """Linha do quadro de resumo no topo (rotulo, valor)."""
        self.resumo.append((rotulo, valor))

    def secao(self, titulo, colunas, linhas=None, nota=None, pilulas=(), numericas=(),
              traduzidas=()):
        """Acrescenta e devolve uma secao."""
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
    Filtros comuns a partir de um dict de parametros (consulta HTTP ou linha
    de comando). Valor vazio e ignorado; desde/ate viram numero (epoch) ou
    saem quando nao sao numero.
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
    Data do filtro como epoch UTC: aceita epoch ou AAAA-MM-DD (o dia inteiro
    em UTC; em "ate", ate o fim do dia). Texto ilegivel devolve None.
    """
    try:
        return float(texto)
    except (TypeError, ValueError):
        pass
    try:
        dia = datetime.datetime.strptime(str(texto)[:10], "%Y-%m-%d")
    except ValueError:
        return None
    inicio = float(calendar.timegm(dia.timetuple()))
    return inicio + 86399.0 if fim_do_dia else inicio


def agente_passa(agente, etiquetas, filtros):
    """True quando o agente atende aos filtros de agente e de etiqueta."""
    if filtros.get("agente") and filtros["agente"] not in (
            agente.get("uuid"), agente.get("hostname")):
        return False
    rotulos = etiquetas.get(agente.get("uuid")) or {}
    for campo in ("ambiente", "criticidade", "dono"):
        if filtros.get(campo) and str(rotulos.get(campo) or "") != filtros[campo]:
            return False
    return True


def instante_passa(instante, filtros):
    """True quando o instante cai dentro de desde/ate (sem filtro, passa)."""
    if instante is None:
        return filtros.get("desde") is None and filtros.get("ate") is None
    if filtros.get("desde") is not None and instante < filtros["desde"]:
        return False
    if filtros.get("ate") is not None and instante > filtros["ate"]:
        return False
    return True
