# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_idioma_e_relatorio_executivo.py
# DESCRIPTION: Interface language (F-062) and executive report (F-061).
#              The language is measured over HTTP on the handler itself (cookie,
#              ?lang=, configuration, Accept-Language) and the executive report
#              on the renderer itself, with findings that cover each block.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import ast
import http.client
import io
import logging
import os
import threading
from http.server import HTTPServer

import pytest

from src.core import i18n
from src.controllers import server_controller as srv

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
UUID = "7daf4613-bb13-46b2-b208-69b651fc1079"


# ------------------------------------------------------------------------------
# Language choice
# ------------------------------------------------------------------------------
@pytest.mark.parametrize("caminho, cab, config, esperado", [
    ("/", {}, None, "pt-BR"),
    ("/?lang=en", {"Cookie": "si_lang=pt-BR"}, None, "en"),
    ("/", {"Cookie": "outro=1; si_lang=en"}, {"general": {"language": "pt-BR"}}, "en"),
    ("/", {}, {"general": {"language": "en"}}, "en"),
    ("/", {"Accept-Language": "en-US,en;q=0.9"}, None, "en"),
    ("/", {"Accept-Language": "fr-FR"}, None, "pt-BR"),
    ("/?lang=xx", {"Cookie": "si_lang=lixo"}, {"general": {"language": "?"}}, "pt-BR"),
    ("/", {"Cookie": "si_lang"}, None, "pt-BR"),
])
def test_ordem_de_escolha_do_idioma(caminho, cab, config, esperado):
    assert i18n.idioma_do_pedido(caminho, cab, config) == esperado


def test_texto_sem_traducao_sai_em_portugues():
    assert i18n.t("frase que nao existe no catalogo", "en") == \
        "frase que nao existe no catalogo"
    assert i18n.t("Linha do tempo", "en") == "Timeline"
    assert i18n.t("Linha do tempo", "pt-BR") == "Linha do tempo"


def test_idioma_e_por_thread():
    vistos = {}

    def _em_outra():
        i18n.definir("en")
        vistos["outra"] = i18n.atual()

    i18n.definir("pt-BR")
    th = threading.Thread(target=_em_outra)
    th.start()
    th.join()
    assert vistos["outra"] == "en" and i18n.atual() == "pt-BR"


def _textos_t_do_codigo():
    """Every literal passed to t(...) in the screen and report code."""
    achados = set()
    for rel in ("src/controllers/server_controller.py", "src/exporters/html_report.py",
                "src/core/i18n.py"):
        arvore = ast.parse(io.open(os.path.join(RAIZ, rel), encoding="utf-8").read())
        for no in ast.walk(arvore):
            if not (isinstance(no, ast.Call) and getattr(no.func, "id", "") == "t"
                    and no.args):
                continue
            arg = no.args[0]
            valor = getattr(arg, "value", getattr(arg, "s", None))
            if isinstance(valor, str):
                achados.add(valor)
    return achados


def test_todo_texto_marcado_para_traduzir_tem_traducao():
    """Text passed to t() without a catalogue entry would come out in Portuguese in EN."""
    faltando = sorted(x for x in _textos_t_do_codigo() if x not in i18n.INGLES)
    assert faltando == []


def test_avisos_da_acao_tem_traducao():
    faltando = [texto for texto, _cor in srv.AVISOS_DA_ACAO.values()
                if texto not in i18n.INGLES]
    assert faltando == []


def test_catalogo_em_ascii():
    for pt, en in i18n.INGLES.items():
        assert all(ord(c) < 128 for c in pt + en), pt


# ------------------------------------------------------------------------------
# Server screens in the language of the request
# ------------------------------------------------------------------------------
class _Ctl(object):
    def __init__(self):
        self.auth_enabled = False
        self.auth_hash = self.auth_user = ""
        self.logger = logging.getLogger("teste")
        self.config = {"server": {}}
        self.db = None


@pytest.fixture
def servidor():
    httpd = HTTPServer(("127.0.0.1", 0), srv.ServerHTTPHandler)
    httpd.controller = _Ctl()
    t = threading.Thread(target=httpd.serve_forever)
    t.daemon = True
    t.start()
    try:
        yield httpd
    finally:
        httpd.shutdown()
        httpd.server_close()


def _get(httpd, caminho, cab=None):
    c = http.client.HTTPConnection("127.0.0.1", httpd.server_address[1], timeout=10)
    c.request("GET", caminho, headers=cab or {})
    r = c.getresponse()
    corpo = r.read().decode("utf-8", "replace")
    c.close()
    return r, corpo


def test_pagina_de_erro_e_menu_em_ingles_pelo_cookie(servidor):
    """FAILS on 9df0828: there was no language; everything came out in Portuguese."""
    r, corpo = _get(servidor, "/nao-existe", {"Cookie": "si_lang=en"})
    assert r.status == 404
    assert "Page not found." in corpo and "Error 404" in corpo
    # [F-253] (D-070) The menu item is the calendar; the timeline is one of its tabs.
    assert "Calendar" in corpo and "Calendario" not in corpo
    assert "data-lang='en' style='font-weight:bold" in corpo


def test_padrao_continua_em_portugues(servidor):
    _r, corpo = _get(servidor, "/nao-existe")
    assert "P\u00e1gina n\u00e3o encontrada." in corpo and "Calend\u00e1rio" in corpo


def test_menu_tem_o_seletor_pt_en():
    html = srv._barra_navegacao("/")
    assert "data-lang='pt-BR'" in html and "data-lang='en'" in html
    assert "si_lang=en;path=/" in html


# ------------------------------------------------------------------------------
# Relatorio executivo
# ------------------------------------------------------------------------------
def _inventario(findings, **extra):
    inv = {"os": {"hostname": "lab", "fqdn": "lab.test"},
           "generated": "2026-11-24 10:00:00", "findings": findings}
    inv.update(extra)
    return inv


def _achados():
    return [
        {"title": "Modulo escondido <b>x</b>", "severity": "Critical", "category": "rootkit",
         "target": "kmod:x", "recommendation": "Isolar o host", "rank": 99},
        {"title": "Memoria RWX (PID 100)", "severity": "High", "category": "memory",
         "target": "pid:100", "rank": 80, "evidence": {"pid": 100}},
        {"title": "Cron plantado", "severity": "Medium", "category": "persistence",
         "target": "/etc/cron.d/x", "recommendation": "Revisar o cron", "rank": 50},
        {"title": "Inventario", "severity": "Info", "category": "kernel", "target": "k"},
    ]


def _executivo(inv, arvore=None, idioma="pt-BR"):
    from src.exporters.html_report import gerar_relatorio_executivo
    from src.collectors.process_tree import ProcessTree
    i18n.definir(idioma)
    try:
        return gerar_relatorio_executivo(inv, arvore or ProcessTree(), "9.9.9",
                                         link_tecnico="/agent/%s?capture=5" % UUID)
    finally:
        i18n.definir("pt-BR")


def test_executivo_diz_a_situacao_e_o_que_fazer():
    html = _executivo(_inventario(_achados()))
    assert "A\u00e7\u00e3o imediata: h\u00e1 achado cr\u00edtico." in html
    assert "Isolar o host" in html and "Revisar o cron" in html
    assert "sem recomenda\u00e7\u00e3o registrada no achado" in html  # the High without a recommendation
    assert "O host pede aquisi\u00e7\u00e3o de mem\u00f3ria" in html  # High memory finding
    assert "Modulo escondido &lt;b&gt;x&lt;/b&gt;" in html and "<b>x</b>" not in html
    assert "Inventario" not in html.split("O que pede a\u00e7\u00e3o")[1]  # Info stays out
    assert "descarregar" in html.lower() or "O que a a\u00e7\u00e3o destr\u00f3i" in html
    assert "href='/agent/%s?capture=5'" % UUID in html


def test_executivo_sem_achado_acionavel():
    html = _executivo(_inventario([{"title": "x", "severity": "Low"}]))
    assert "Sem achado que pe\u00e7a a\u00e7\u00e3o nesta captura." in html
    assert "O que pede a\u00e7\u00e3o" not in html
    assert "aquisi\u00e7\u00e3o de mem\u00f3ria" not in html


def test_executivo_limita_a_lista_e_diz_quantos_faltam():
    muitos = [{"title": "A%d" % i, "severity": "High", "category": "x", "target": "t"}
              for i in range(13)]
    html = _executivo(_inventario(muitos))
    assert "e mais 3 achado(s) no relat\u00f3rio t\u00e9cnico." in html


@pytest.mark.parametrize("custodia, texto", [
    (None, "sem registro de cust\u00f3dia"),
    ({"record": {"digest": "d"}, "check": None}, "n\u00e3o conferida na grava\u00e7\u00e3o"),
    ({"record": {"digest": "d"}, "check": {"problemas": ["elo quebrado"]}}, "apontou problema"),
    ({"record": {"digest": "d"}, "check": {"conteudo": "ok"}}, "conferidos na grava\u00e7\u00e3o"),
])
def test_executivo_integridade_da_captura(custodia, texto):
    assert texto in _executivo(_inventario([], custody_capture=custodia))


@pytest.mark.parametrize("desfecho, texto", [
    (None, "Desfecho dos coletores n\u00e3o registrado"),
    ([{"coletor": "rootkit", "situacao": "concluido"}], "Todos os coletores conclu\u00edram."),
    ([{"coletor": "rootkit", "situacao": "falhou"}], "1 coletor(es) n\u00e3o conclu\u00edram"),
])
def test_executivo_o_que_nao_foi_medido(desfecho, texto):
    assert texto in _executivo(_inventario([], collector_outcome=desfecho))


def test_executivo_avisa_cenario_em_execucao():
    from src.collectors.process_tree import ProcessTree, ProcessNode
    t = ProcessTree()
    t.nodes[300] = ProcessNode(300, 1, "/bin/bash tools/chaos_maker.sh --all", 0)
    assert "cen\u00e1rio de teste em execu\u00e7\u00e3o" in _executivo(_inventario([]), t)


def test_executivo_em_ingles():
    html = _executivo(_inventario(_achados()), idioma="en")
    assert "Immediate action: there is a critical finding." in html
    assert "What calls for action" in html and "<html lang='en'>" in html
    assert "O que pede acao" not in html


class _DbExec(object):
    def get_history(self, ini, fim, agent_filter=None):
        return [{"id": 5, "agent_uuid": UUID, "timestamp": 0}] if agent_filter == UUID else []

    def get_snapshot_details(self, ident):
        return "cifrado"

    def get_fleet_status(self):
        return []

    def get_custody_of(self, ident):
        return {"digest": "d"}, {"conteudo": "ok"}

    def get_captured_at(self, ident):
        return None


def test_rota_do_executivo(servidor, monkeypatch):
    servidor.controller.db = _DbExec()
    servidor.controller.decrypt = lambda b: _inventario(_achados()) if b else None
    monkeypatch.setattr(srv.ServerHTTPHandler, "_rehydrate_tree",
                        lambda self, d: __import__(
                            "src.collectors.process_tree", fromlist=["x"]).ProcessTree())
    r, corpo = _get(servidor, "/executivo/%s?capture=5" % UUID)
    assert r.status == 200
    assert "A\u00e7\u00e3o imediata" in corpo and "conferidos na grava\u00e7\u00e3o" in corpo
    r, _c = _get(servidor, "/executivo/11111111-2222-3333-4444-555555555555")
    assert r.status == 404
    r, _c = _get(servidor, "/executivo/x%3Cy")
    assert r.status == 400
