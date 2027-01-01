# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_numero_em_texto_e_captura_incompleta.py
# DESCRIPTION: Numbers that arrive as text, and captures with a part missing: every screen opens.
#
# WHY: On 2026-12-31 the final audit found that a superscript two as the key of a process, or a
#      capture without its date, stopped the report of a host, and that the same digit in the
#      address of a screen answered error 500. str.isdigit() accepts what int() refuses.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import copy
import io
import json
import logging
import os
import re
import urllib.error
import urllib.parse
import urllib.request

import pytest

from src.core import entrada_do_agente as E
from src.core import forma_da_captura as FC
from src.core import i18n
from tests.test_i18n_en_sem_vazamento import UUID
from tests.test_texto_e_tipo_vindos_do_agente import DA_CAPTURA, _abrir, _guardar, captura, servidor  # noqa: F401

RAIZ = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
RUINS = (u"\u00b2", u"\u0661", "--5", "-5", "9" * 25, "9" * 4000, "1e3", "", " ", "5\n6", "abc")
DE_FORA = ["src/controllers/" + n for n in ("server_controller.py", "api_publica.py", "painel_acesso.py", "tela_exportacao.py",
                                            "tela_plano.py", "tela_configuracoes.py")]
DE_FORA += ["src/core/" + n for n in ("destinos.py", "taxii.py", "autenticacao.py", "config_painel.py", "entrada_do_agente.py",
                                      "forma_da_captura.py", "scap.py", "reconciliacao.py")]


def test_number_of_a_text_from_outside():
    assert [E.inteiro_do_texto(x) for x in ("7", " 7 ", "007", 7, "0", str(2 ** 63 - 1))] == [7, 7, 7, 7, 0, 2 ** 63 - 1]
    assert [x for x in RUINS + (None, str(2 ** 63), 1.5) if E.inteiro_do_texto(x) is not None] == []
    assert E.inteiro_do_texto("23", 23) == 23 and E.inteiro_do_texto("24", 23) is None
    assert [E.pid_da_chave(x) for x in ("7", "0", "007", " 7", str(2 ** 31), 7)] == [7, 0, None, None, None, None]


@pytest.mark.parametrize("arquivo", DE_FORA)
def test_no_new_isdigit_where_text_comes_from_outside(arquivo):
    """FAILS on 163de8f in eleven files: isdigit() followed by int()."""
    with io.open(os.path.join(RAIZ, arquivo), encoding="utf-8") as f:
        linhas = f.read().splitlines()
    assert [n for n, x in enumerate(linhas, 1) if re.search(r"\.is(digit|decimal|numeric)\(\)", x.split("#")[0])
            and '"""' not in x and "str.isdigit() also" not in x] == []


# ------------------------------------------------------------------------------
# [F-875, F-876] The report of a capture with a strange key, or with a part missing
# ------------------------------------------------------------------------------
@pytest.mark.parametrize("chave", RUINS + ("007", "1.0"))
def test_key_that_is_not_a_pid_leaves_and_is_said(chave):
    """FAILS on 163de8f: int() of a superscript two stopped the report and the detail of the host."""
    from src.collectors.process_tree import ProcessNode, ProcessTree
    dados = {"processes": {"7": {"cmd": "x", "ppid": 1}, chave: {"cmd": "y", "ppid": 1}}}
    arvore = E.reconstruir_arvore(copy.deepcopy(dados), ProcessTree, ProcessNode)
    assert list(arvore.nodes) == [7] and arvore.nodes[7].cmd == "x"
    FC.sanear_captura(dados)
    assert list(dados["processes"]) == ["7"] and dados[FC.CHAVE] == {"fields": ["processes.*"], "total": 1}


def _sem(dados, caminho):
    alvo = dados
    for parte in caminho[:-1]:
        alvo = alvo[parte]
    del alvo[caminho[-1]]
    return dados


def test_capture_with_strange_keys_opens_in_every_screen(servidor, caplog):  # noqa: F811
    """FAILS on 163de8f."""
    dados = captura("x")
    for chave in RUINS:
        dados["processes"][chave] = dict(dados["processes"]["100"])
    ctl = servidor.controller
    a, b = _guardar(ctl, captura("x"), 120), _guardar(ctl, dados)
    with caplog.at_level(logging.ERROR):
        ruins = dict((r, s) for r, s in ((r, _abrir(servidor, r, a, b)[0]) for r in DA_CAPTURA) if s != 200)
    assert ruins == {}, caplog.text[-2000:]


@pytest.mark.parametrize("como", ["missing", "number", "null", "list"])
def test_report_opens_without_each_part_of_the_capture(tmp_path, como):
    """FAILS on 163de8f without "generated": KeyError, and no report."""
    from src.collectors.process_tree import ProcessNode, ProcessTree
    from src.exporters.html_report import generate_report
    inteira = captura("x")
    inteira["processes"] = {"100": inteira["processes"]["100"]}
    arvore = E.reconstruir_arvore(copy.deepcopy(inteira), ProcessTree, ProcessNode)
    caminhos = [(c,) for c in inteira]
    if como == "missing":
        caminhos += [(c, d) for c, v in inteira.items() if isinstance(v, dict) and c != "processes" for d in v]
    falhas = []
    for caminho in caminhos:
        dados = copy.deepcopy(inteira)
        if como == "missing":
            _sem(dados, caminho)
        else:
            dados[caminho[0]] = {"number": 123, "null": None, "list": [[]]}[como]
        FC.sanear_captura(dados)
        if not generate_report(dados, arvore, str(tmp_path / "r.html"), "test"):
            falhas.append(caminho)
    assert falhas == []


# ------------------------------------------------------------------------------
# [F-877] The same digits in the address of a screen
# ------------------------------------------------------------------------------
ENDERECOS = ["/timeline?capture={v}", "/timeline?dia={d}&hora={v}", "/timeline?dia={d}&hora=1&trecho={v}", "/timeline?min={v}",
             "/timeline?min=60&limit={v}", "/timeline?min=60&pag={v}", "/calendario?dia={d}&hora={v}", "/calendario?ano={v}&mes={v}",
             "/agent/{u}?capture={v}", "/detalhe/{u}/{v}?capture={b}", "/detalhe/{u}/100?capture={v}", "/diff/{u}?a={v}&b={v}",
             "/exportacao?host={u}&capture={v}", "/pacotes/{u}?capture={v}", "/normas/{u}?capture={v}",
             "/executivo/{u}?capture={v}", "/correcao/{u}?rodada={v}", "/api/pub/v1/captures/{v}",
             "/api/pub/v1/captures?limit={v}", "/api/pub/v1/captures?since={v}", "/history/{u}?pag={v}", "/log?pag={v}",
             "/taxii2/api/collections/x/objects/?limit={v}", "/planos?ver={v}"]


@pytest.mark.parametrize("valor", RUINS)
def test_no_address_answers_an_internal_error(servidor, valor):  # noqa: F811
    """FAILS on 163de8f: error 500 for the superscript two and for a number the database refuses."""
    ctl = servidor.controller
    b = _guardar(ctl, captura("x"))
    quebradas = {}
    for molde in ENDERECOS:
        rota = molde.format(v=urllib.parse.quote(valor), u=UUID, b=b, d="2026-12-31")
        try:
            urllib.request.urlopen("http://127.0.0.1:%d%s" % (servidor.server_address[1], rota), timeout=30).read()
        except urllib.error.HTTPError as exc:
            if exc.code >= 500:
                quebradas[molde] = exc.code
        except Exception as exc:        # the connection closed without an answer
            quebradas[molde] = repr(exc)
    assert quebradas == {}


def test_code_of_the_second_factor_with_other_digits():
    """FAILS on 163de8f: compare_digest refuses a text outside ASCII, and the login answered error 500."""
    from src.core.autenticacao import codigo_totp, passo_do_codigo
    segredo = "JBSWY3DPEHPK3PXP"
    assert passo_do_codigo(segredo, u"\u0661" * 6, 0, agora=9000) is None
    assert passo_do_codigo(segredo, codigo_totp(segredo, 300), 0, agora=9000) == 300


def test_wait_asked_by_a_destination():
    from src.core import destinos
    d = destinos.DestinoHttp.__new__(destinos.DestinoHttp)
    d.motivo = lambda detalhe: ""
    for texto, espera in (("30", 30), (u"\u00b2", None), ("9" * 4000, None), (None, None), ("", None)):
        with pytest.raises(destinos.Adiado) as erro:
            d.interpretar_erro(503, "", texto)
        assert erro.value.espera == espera


# ------------------------------------------------------------------------------
# [F-878] Mode "captura", [F-879] cells of the packages
# ------------------------------------------------------------------------------
@pytest.mark.parametrize("idioma, frases", [
    ("en", ["arguments of 3 execution(s)", "4 execution(s) without the arguments", "5 request(s) of execution without an answer"]),
    ("pt-BR", ["argumentos de 3 execu", "4 execu", "5 pedido(s) de execu"])])
def test_executions_not_known_are_said_in_the_capture_mode(idioma, frases):
    """FAILS on 163de8f: this mode returned before the notes."""
    from src.exporters.html_report import render_eventos_entre_capturas
    antes = i18n.atual()
    try:
        i18n.definir(idioma)
        texto = render_eventos_entre_capturas({"modo": "captura", "argumentos_perdidos": 3, "execucoes_sem_argumentos": 4,
                                               "execucoes_sem_resposta": 5})
        vazio = render_eventos_entre_capturas({"modo": "captura"})
    finally:
        i18n.definir(antes)
    assert [f for f in frases if f not in texto] == [] and "execu" not in vazio


def test_cell_of_a_package_has_the_limit_of_text_and_the_columns_of_the_header():
    """FAILS on 163de8f."""
    dados = {"packages": {"fields": ["name", "version"], "items": [["a", "1", "sobra", 5], ["b" * (FC.MAX_TEXTO + 9), "2"]]}}
    FC.sanear_captura(dados)
    primeira, segunda = dados["packages"]["items"]
    assert primeira == ["a", "1"] and segunda[0].endswith("... (%d)" % (FC.MAX_TEXTO + 9)) and segunda[1] == "2"
    assert len(segunda[0]) < FC.MAX_TEXTO + 50
    assert dados[FC.CHAVE]["fields"] == ["packages.items[]", "packages.items[].name"]
    assert len(json.dumps(dados)) < FC.MAX_TEXTO + 1000
    sem_cabecalho = {"packages": {"items": [["a", "1"]]}}       # nothing says how many columns there are
    assert FC.sanear_captura(copy.deepcopy(sem_cabecalho)) == sem_cabecalho
