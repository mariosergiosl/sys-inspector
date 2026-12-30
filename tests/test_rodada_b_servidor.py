# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_rodada_b_servidor.py
# DESCRIPTION: Round B (visual round), server side, measured over HTTP: the
#              real ServerHTTPHandler answers on 127.0.0.1 with a fake
#              controller, and the cases check the observable answer (status,
#              Location, what was queued), not the source text.
#
#              UX-008: actions only by POST, back to the page of origin with
#              a notice. F-027: scenario warning before the click counts.
#              F-313: one menu on the report page. F-359, F-364, F-365, and
#              the scenario duration (90 s, configurable).
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import http.client
import logging
import threading
from http.server import HTTPServer

import pytest

from src.controllers import server_controller as srv

UUID = "7daf4613-bb13-46b2-b208-69b651fc1079"


class _FilaFalsa(object):
    """Records what the panel queued."""

    def __init__(self):
        self.pedidos = []

    def enqueue(self, agent_uuid, command, params=None, requested_by=""):
        self.pedidos.append((agent_uuid, command, params, requested_by))
        return 1


class _ControladorFalso(object):
    def __init__(self, config=None):
        self.auth_enabled = False
        self.auth_hash = ""
        self.auth_user = ""
        self.logger = logging.getLogger("teste")
        self.commands = _FilaFalsa()
        self.config = config or {"server": {}}


@pytest.fixture
def servidor():
    """Real handler on an ephemeral loopback port, plain HTTP."""
    httpd = HTTPServer(("127.0.0.1", 0), srv.ServerHTTPHandler)
    httpd.controller = _ControladorFalso()
    t = threading.Thread(target=httpd.serve_forever)
    t.daemon = True
    t.start()
    try:
        yield httpd
    finally:
        httpd.shutdown()
        httpd.server_close()


def _pede(httpd, metodo, caminho, referer=None):
    porta = httpd.server_address[1]
    c = http.client.HTTPConnection("127.0.0.1", porta, timeout=10)
    cab = {"Host": "127.0.0.1:%d" % porta}
    if referer is not None:
        cab["Referer"] = referer.replace("{porta}", str(porta))
    c.request(metodo, caminho, body=b"" if metodo == "POST" else None, headers=cab)
    r = c.getresponse()
    corpo = r.read()
    c.close()
    return r.status, r.getheader("Location"), corpo


# ------------------------------------------------------------------------------
# UX-008: action only by POST, with a way back to the origin screen
# ------------------------------------------------------------------------------
def test_acao_por_get_e_recusada_e_nada_entra_na_fila(servidor):
    """FAILS on the previous version: the panel's own GET queued."""
    st, _loc, _c = _pede(servidor, "GET", "/cmd/collect/" + UUID,
                         referer="http://127.0.0.1:{porta}/")
    assert st == 405
    assert servidor.controller.commands.pedidos == []


def test_acao_por_post_enfileira_e_volta_para_a_tela_de_origem(servidor):
    st, loc, _c = _pede(servidor, "POST", "/cmd/collect/" + UUID,
                        referer="http://127.0.0.1:{porta}/agent/%s?capture=12" % UUID)
    assert st == 302
    assert loc == "/agent/%s?capture=12&aviso=enfileirado" % UUID
    assert servidor.controller.commands.pedidos[0][:2] == (UUID, "collect")


def test_post_de_outra_origem_continua_recusado(servidor):
    st, _loc, _c = _pede(servidor, "POST", "/cmd/collect/" + UUID,
                         referer="https://atacante.test/x")
    assert st == 403
    assert servidor.controller.commands.pedidos == []


def test_cenario_leva_a_duracao_configurada(servidor):
    servidor.controller.config = {"server": {"chaos_duration": 120,
                                             "chaos_duration_per_agent": {UUID: 45}}}
    _pede(servidor, "POST", "/cmd/chaos/" + UUID, referer="http://127.0.0.1:{porta}/")
    _ag, cmd, params, _q = servidor.controller.commands.pedidos[0]
    assert cmd == "chaos"
    assert params == {"duration": 45}


@pytest.mark.parametrize("config, uuid, esperado", [
    ({}, UUID, 90),
    ({"server": {"chaos_duration": 200}}, UUID, 200),
    ({"server": {"chaos_duration": 200, "chaos_duration_per_agent": {UUID: 60}}}, UUID, 60),
    ({"server": {"chaos_duration": "lixo"}}, UUID, 90),
    ({"server": {"chaos_duration": 5}}, UUID, 30),
    ({"server": {"chaos_duration": 99999}}, UUID, 3600),
])
def test_duracao_do_cenario_para(config, uuid, esperado):
    assert srv.duracao_do_cenario_para(config, uuid) == esperado


@pytest.mark.parametrize("referer, esperado", [
    ("http://srv:8443/history/abc?x=1", "/history/abc?x=1&aviso=enfileirado"),
    ("http://srv:8443/log?aviso=cancelado", "/log?aviso=enfileirado"),
    ("https://atacante.test/", "/?aviso=enfileirado"),
    ("http://srv:8443//atacante.test/", "/?aviso=enfileirado"),
    ("http://srv:8443/cmd/collect/x", "/?aviso=enfileirado"),
    ("", "/?aviso=enfileirado"),
])
def test_volta_da_acao_so_para_o_mesmo_host(referer, esperado):
    cab = {"Host": "srv:8443", "Referer": referer}
    assert srv.volta_da_acao(cab, "/", "enfileirado") == esperado


def test_aviso_desconhecido_nao_chega_a_tela():
    assert srv.aviso_da_acao("/?aviso=<script>") == ""
    assert "enfileirado" in srv.aviso_da_acao("/?aviso=enfileirado").lower()


def test_script_das_acoes_pede_confirmacao_do_cenario_antes_do_envio():
    """F-027: the disposable host and EDR notice comes before the click takes effect."""
    js = srv.JS_ACOES_POST
    assert "\n" not in js, 'literal line break inside a JS string'
    assert "'/cmd/chaos/'" in js and "EDR" in js and "confirm(" in js
    assert "f.method='POST'" in js


def test_script_das_acoes_no_navegador():
    """A cancelled click sends nothing; a confirmed one sends a POST form."""
    from tests.navegador_sem_tela import caminho_do_chrome, rodar_no_navegador
    if caminho_do_chrome() is None:
        pytest.skip("Chrome ausente")
    pagina = ("<html><body><a id='c' href='/cmd/chaos/%s'>x</a>"
              "<a id='r' href='/history/%s'>h</a>%s</body></html>"
              % (UUID, UUID, srv.JS_ACOES_POST))
    r = rodar_no_navegador(pagina, r"""
      var envios = [];
      HTMLFormElement.prototype.submit = function(){ envios.push(this.method + ' ' + this.getAttribute('action')); };
      window.confirm = function(){ return false; };
      document.getElementById('c').click();
      var depoisNao = envios.length;
      window.confirm = function(){ return true; };
      document.getElementById('c').click();
      siResultado({nao: depoisNao, envios: envios});
    """)
    assert r["nao"] == 0
    assert r["envios"] == ["post /cmd/chaos/%s" % UUID]


# ------------------------------------------------------------------------------
# F-313, F-359, F-364, F-365
# ------------------------------------------------------------------------------
def test_menu_unico_tem_as_telas_do_servidor():
    m = srv.menu_unico("")
    # [F-253] (D-070) The timeline is reached through the calendar, as one of its tabs.
    for destino in ("href='/'", "href='/calendario'", "href='/cenarios'", "href='/log'"):
        assert destino in m, destino


def test_tela_de_comandos_tem_nome_que_diz_o_que_e():
    assert "Registro de comandos" in srv._barra_navegacao("")


def test_caveira_sem_fundo_cheio():
    codigo = open(srv.__file__, encoding="utf-8").read()
    bloco = codigo.split(".btn-lab {{")[1].split("}}")[0]
    assert "background:transparent" in bloco


def test_faixa_do_cenario_explica_as_cores():
    from src.core import cenario as C
    est = {"estado": C.AGUARDANDO, "pedido_em": 1000.0, "inicio": None,
           "fim_previsto": None, "duracao": 90, "decorrido": None, "restante": None}
    html = C.render_faixa(est, UUID)
    assert "Cores da faixa" in html and "laranja" in html
    leg = C.legenda_das_cores()
    for _e, _nome, texto in C.SIGNIFICADO_DA_COR:
        assert C._rot(texto) in leg
