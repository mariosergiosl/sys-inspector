# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_i18n_ptbr.py
# DESCRIPTION: pt-BR catalog of the interface (Rodada I, F-062). The base text
#              stays US-ASCII and is the key; PORTUGUES gives the accented
#              form shown on the screen in pt-BR. Every text marked with t()
#              in src/ that carries a word known to need an accent must have
#              its pt-BR entry, so a screen never shows "nao" or "relatorio".
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import ast
import io
import os
import re
import unicodedata

from src.core import i18n

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Words of the base text that, on the pt-BR screen, always carry an accent.
SEM_ACENTO = {
    "acao", "acoes", "nao", "relatorio", "relatorios", "cenario", "cenarios", "retencao",
    "saude", "usuario", "usuarios", "pagina", "codigo", "descricao", "configuracao",
    "custodia", "calendario", "tecnico", "tecnica", "ultima", "ultimo", "proximo",
    "sugestoes", "metricas", "situacao", "execucao", "gravacao", "conteudo", "historico",
    "invalido", "possivel", "memoria", "critico", "critica", "conferencia", "periodo",
    "vulnerabilidades", "exportacao", "exportacoes", "evidencia", "evidencias",
}


def _sem_acento(texto):
    return "".join(c for c in unicodedata.normalize("NFKD", texto)
                   if not unicodedata.combining(c))


def textos_t_de_src():
    """Todo literal passado a t(...) em src/."""
    achados = set()
    for raiz, _dirs, arquivos in os.walk(os.path.join(RAIZ, "src")):
        for nome in arquivos:
            if not nome.endswith(".py"):
                continue
            fonte = io.open(os.path.join(raiz, nome), encoding="utf-8").read()
            for no in ast.walk(ast.parse(fonte)):
                if not (isinstance(no, ast.Call) and getattr(no.func, "id", "") == "t" and no.args):
                    continue
                valor = getattr(no.args[0], "value", getattr(no.args[0], "s", None))
                if isinstance(valor, str):
                    achados.add(valor)
    return achados


def test_t_em_portugues_devolve_o_texto_acentuado():
    assert i18n.t("Saude", "pt-BR") == "Sa\u00fade"
    assert i18n.t("Relatorio executivo", "pt-BR") == "Relat\u00f3rio executivo"
    assert i18n.t("Saude", "en") == "Health"
    assert i18n.t("frase fora do catalogo", "pt-BR") == "frase fora do catalogo"


def test_valor_acentuado_volta_exatamente_a_chave():
    """The accent is the only adjustment: without it, the text is the same as the key."""
    for chave, valor in i18n.PORTUGUES.items():
        assert valor != chave, chave
        assert _sem_acento(valor) == chave, chave
        assert all(ord(c) < 128 for c in chave), chave


def test_toda_entrada_pt_br_tem_ingles():
    assert sorted(k for k in i18n.PORTUGUES if k not in i18n.INGLES) == []


def test_fonte_do_catalogo_em_ascii():
    fonte = io.open(os.path.join(RAIZ, "src", "core", "i18n.py"), encoding="utf-8").read()
    assert all(ord(c) < 128 for c in fonte)


def test_todo_texto_marcado_em_src_tem_ingles():
    """The old test scanned three files; 54 texts of other screens came out in Portuguese in EN."""
    assert sorted(x for x in textos_t_de_src() if x not in i18n.INGLES) == []


def test_texto_marcado_com_palavra_acentuavel_tem_entrada_pt_br():
    faltando = sorted(
        x for x in textos_t_de_src()
        if SEM_ACENTO & set(w.lower() for w in re.findall(r"[A-Za-z]+", x))
        and x not in i18n.PORTUGUES)
    assert faltando == []
