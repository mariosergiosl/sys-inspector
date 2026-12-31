# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_textos_da_custodia_em_ingles.py
# DESCRIPTION: [F-852] Every state, problem and error of the custody check and of the timestamp has
#              an English text, including the ones that only show when something went wrong.
#
# WHY: on 2026-12-30 the English custody screen of a host whose key had been swapped said "a chave do
#      agente mudou sem evento de criacao". The screens are reviewed with healthy captures, so the
#      texts of a broken chain or of a refused timestamp never showed. They are read from the code
#      here: a new one without a translation fails.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import ast
import html
import os
import re

import pytest

from src.controllers import server_controller as srv
from src.core import custody, i18n, standards

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PORTUGUES = re.compile(r"\b(nao|sem|de|do|da|com|foi|chave|resposta|captura|falha|pedido|incompleto|truncado|invalido|"
                       r"ausente|esperado|anterior|cadeia|trocada|registro)\b")
SEM_ACENTO = re.compile(r"(?<![\w/.\-])(?:nao|versao|modulo|conteudo|serie|[a-z]{2,}(?:cao|coes|sao|soes))(?![\w/.=\-])"
                        r"|n\u00e3o esta |\besta na lista|(?:s\u00f3|isso:|cada registro|houver,) e [a-z]")
# Joined to another part before it is shown: the whole sentence is in the second test.
PEDACOS = ("token cobre o digest",)


@pytest.fixture(autouse=True)
def _volta_ao_portugues():
    yield
    i18n.definir(i18n.PT)


def _textos(arquivo):
    with open(os.path.join(RAIZ, "src", "core", arquivo), encoding="utf-8") as f:
        arvore = ast.parse(f.read())
    documentacao = set()
    for no in ast.walk(arvore):
        corpo = getattr(no, "body", None)
        if isinstance(corpo, list) and corpo and isinstance(corpo[0], ast.Expr):
            documentacao.add(id(corpo[0].value))
    for no in ast.walk(arvore):
        texto = getattr(no, "value", getattr(no, "s", None))
        if (isinstance(no, (ast.Constant, getattr(ast, "Str", ast.Constant))) and isinstance(texto, str)
                and id(no) not in documentacao and " " in texto.strip() and PORTUGUES.search(texto)
                and not texto.startswith(("[TSA]", "; ") + PEDACOS)):
            yield texto


@pytest.mark.parametrize("arquivo,minimo", [("custody.py", 15), ("carimbo_tempo.py", 15)])
def test_every_text_of_the_check_has_an_english_one(arquivo, minimo):
    textos = sorted(set(_textos(arquivo)))
    assert len(textos) >= minimo
    assert [x for x in textos if PORTUGUES.search(i18n.traduzir_frase(x, i18n.EN))] == []


@pytest.mark.parametrize("texto,ingles", [
    ("carimbo nao obtido: TSA recusou o pedido (PKIStatus 2)", "timestamp not obtained: the TSA refused the request (PKIStatus 2)"),
    ("carimbo nao obtido: resposta com tipo text/html", "timestamp not obtained: answer with type text/html"),
    ("token ilegivel: DER truncado", "unreadable token: truncated DER"),
    ("carimbo nao obtido: resposta nao e um TimeStampResp", "timestamp not obtained: the answer is not a TimeStampResp"),
    ("token cobre o digest abcd, genTime 2026-12-30T21:00:00Z; assinatura da TSA nao conferida (sem ca_cert)",
     "the token covers the digest abcd, genTime 2026-12-30T21:00:00Z; TSA signature not checked (no ca_cert)")])
def test_joined_sentences_of_the_timestamp(texto, ingles):
    assert i18n.traduzir_frase(texto, i18n.EN) == ingles
    assert i18n.sem_acento(i18n.traduzir_frase(texto, i18n.PT)) == texto


def test_no_text_of_the_catalogue_is_shown_without_accents():
    """[F-853] The swapped key had no accents in Portuguese; six texts had "esta" and "e" for the verb."""
    exemplo = "a chave do agente mudou sem evento de criacao"
    assert SEM_ACENTO.search(exemplo) and not SEM_ACENTO.search("em /srv/versao e versao=2")
    assert [x for x in i18n.INGLES if SEM_ACENTO.search(i18n.t(x, i18n.PT))] == []


def test_swapped_key_is_told_in_the_language_of_the_screen():
    registro = {"digest": "a" * 64, "previous_digest": "b" * 64, "agent_key_fingerprint": "nova"}
    check = custody.conferir_na_ingestao(registro, None, {"digest": "b" * 64, "agent_key_fingerprint": "velha"})
    assert check["chave"] == "trocada sem declaracao" and len(check["problemas"]) == 1
    pagina = "".join("<td>%s</td>" % x for x in [check["chave"]] + check["problemas"])
    ingles = i18n.traduzir_html(pagina, i18n.EN)
    assert "changed without a declaration" in ingles and "without a creation event" in ingles
    assert "sem declara\u00e7\u00e3o" in i18n.traduzir_html(pagina, i18n.PT)


def test_pending_timestamp_and_complete_collectors():
    registro = {"timestamp_authority": {"url": "https://tsa.example/tsr"}}
    _estado, pendente = standards._medir_carimbo({"custody_capture": {"record": registro, "check": {"carimbo": {"estado": "pendente"}}}})
    _estado, completo = standards._medir_coletores({"collector_outcome": [{"coletor": "x", "situacao": "concluido"}]})
    assert i18n.traduzir_frase(pendente, i18n.EN) == "timestamp requested from https://tsa.example/tsr, no answer yet"
    assert i18n.traduzir_frase(completo, i18n.EN) == "1 collector(s) completed, each one with its outcome recorded"


def test_title_of_the_scenarios_under_way():
    pagina = html.unescape(i18n.traduzir_html(srv.faixas_agrupadas(["<div>x</div>"] * 9), i18n.EN))
    assert "9 scenarios waiting or running: " in pagina
