# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_telas_ajuda_erros_contraste_e_detalhe.py
# DESCRIPTION: Round B, remaining items of 2026-11-24, measured by behaviour:
#              - UX-011: server help bubbles open by click and keyboard;
#              - F-063: error pages inside the screen frame; text contrast of
#                at least 4.5:1 (WCAG 2.2 AA) over the screen background;
#              - F-005: Manager action icons with the filter bar geometry;
#              - F-064: on the reduced screen, the detail of a process without
#                signal comes from the server when the row opens.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import base64
import http.client
import io
import logging
import os
import re
import threading
from http.server import HTTPServer

import pytest

from src.controllers import server_controller as srv
from tests.navegador_sem_tela import caminho_do_chrome, rodar_no_navegador

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
UUID = "7daf4613-bb13-46b2-b208-69b651fc1079"
precisa_chrome = pytest.mark.skipif(caminho_do_chrome() is None,
                                    reason="Chrome ausente nesta maquina")


# ------------------------------------------------------------------------------
# UX-011: ajuda clicavel
# ------------------------------------------------------------------------------
from src.core.i18n import sem_acento  # noqa: E402


@precisa_chrome
def test_ajuda_abre_por_clique_teclado_e_fecha_com_esc():
    """FAILS on 9df0828: the bubble only opened with the mouse over it."""
    pagina = ("<html><head><style>" + srv._CSS_IDENTIDADE + "</style></head><body>"
              + srv._bolha_ajuda("Titulo", "<p>conteudo</p>")
              + srv._bolha_ajuda("Outra", "<p>2</p>") + srv.JS_AJUDA + "</body></html>")
    r = rodar_no_navegador(pagina, r"""
      var icones = document.querySelectorAll('.ajuda .icone');
      function abertas(){ return document.querySelectorAll('.ajuda.aberta').length; }
      function visivel(i){ return getComputedStyle(icones[i].nextSibling).display !== 'none'; }
      var r = {};
      r.inicio = abertas();
      icones[0].click(); r.clique = [abertas(), visivel(0)];
      icones[1].click(); r.outra = [abertas(), visivel(0), visivel(1)];
      document.dispatchEvent(new KeyboardEvent('keydown', {key: 'Escape'}));
      r.esc = abertas();
      icones[0].dispatchEvent(new KeyboardEvent('keydown', {key: 'Enter', bubbles: true}));
      r.enter = abertas();
      document.querySelector('.ajuda.aberta .fechar-ajuda').click();
      r.fechar = abertas();
      siResultado(r);
    """)
    assert r == {"inicio": 0, "clique": [1, True], "outra": [1, False, True],
                 "esc": 0, "enter": 1, "fechar": 0}


def test_ajuda_tem_papel_de_botao_e_foco():
    html = srv._bolha_ajuda("t", "x")
    assert "role='button'" in html and "tabindex='0'" in html
    assert ".ajuda:hover>.balao" not in srv._CSS_IDENTIDADE


# ------------------------------------------------------------------------------
# F-063: error pages inside the screens frame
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


@pytest.mark.parametrize("caminho, status, texto", [
    ("/rota-que-nao-existe", 404, "P\u00e1gina n\u00e3o encontrada"),
    ("/history/%3Cscript%3Ealert(1)%3C%2Fscript%3E", 400, "Identificador inv\u00e1lido"),
    ("/cmd/collect/" + UUID, 405, "s\u00f3 \u00e9 aceita pelos bot\u00f5es do painel"),
])
def test_erro_vem_na_moldura_das_telas(servidor, caminho, status, texto):
    """FAILS on 9df0828: a line of plain text, with no way back."""
    r, corpo = _get(servidor, caminho)
    assert r.status == status
    assert r.getheader("Content-Type").startswith("text/html")
    assert texto in corpo
    assert "class='navlink' href='/'" in corpo
    assert "<script>alert(1)" not in corpo


def test_405_continua_dizendo_o_metodo(servidor):
    r, _c = _get(servidor, "/cmd/collect/" + UUID)
    assert r.getheader("Allow") == "POST"


def test_401_em_html_com_o_desafio(servidor):
    servidor.controller.auth_enabled = True
    servidor.controller.auth_hash = "x"
    r, corpo = _get(servidor, "/")
    assert r.status == 401
    assert r.getheader("WWW-Authenticate").startswith("Basic")
    assert "exige usu\u00e1rio e senha" in corpo


def test_recusa_nao_ecoa_o_valor(servidor):
    r, corpo = _get(servidor, "/history/" + "A" * 40 + "%22%3E%3Cimg")
    assert r.status == 400
    assert "A" * 40 not in corpo and "\"><img" not in corpo


# ------------------------------------------------------------------------------
# F-063: contraste minimo
# ------------------------------------------------------------------------------
def _luminancia(cor):
    cor = cor.lstrip("#")
    if len(cor) == 3:
        cor = "".join(c * 2 for c in cor)
    canais = [int(cor[i:i + 2], 16) / 255.0 for i in (0, 2, 4)]
    lin = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in canais]
    return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]


def _contraste(a, b):
    la, lb = sorted([_luminancia(a), _luminancia(b)], reverse=True)
    return (la + 0.05) / (lb + 0.05)


# Exceptions, each with the reason: dark text on a colored background (severity badges, badges) and the grey of the
# separators and of the disabled icon, which are not informative text (WCAG 1.4.3 exempts inactive components and
# decoration).
EXCECOES = {"#000": "texto sobre fundo colorido", "#1e1e1e": "texto sobre fundo colorido",
            "#444": "separador decorativo e icone desabilitado",
            "#111": "texto sobre faixa colorida (calendario), fundo declarado em outra regra"}


def _fundo_da_regra(texto, pos):
    """
    Background against which the color is measured: the one of the CSS rule itself, the white of the print sheet, or
    the
    dark background of the screens.
    """
    ini = max(texto.rfind("{", 0, pos), texto.rfind("'", 0, pos), texto.rfind('"', 0, pos))
    fim = min([x for x in (texto.find("}", pos), texto.find("'", pos), texto.find('"', pos)) if x >= 0]
              + [len(texto)])
    regra = texto[ini:fim]
    m = re.search(r"background(?:-color)?\s*:\s*(#[0-9a-fA-F]{3,6})\b", regra)
    if m:
        return m.group(1).lower()
    if "@media print" in texto[max(0, pos - 600):pos]:
        return "#ffffff"
    return "#1e1e1e"


def test_texto_das_telas_tem_contraste_minimo():
    """
    FAILS on 9df0828: #555 gave 2.2:1 and #777 3.7:1 on the page background. Round I (F-063, UX-012): all of src/,
    each color
    measured against the background of its own rule (or the print white); FAILS on 7183e7f, whose calendar still had
    #555 and
    #777 as text on the dark background.
    """
    ruins = {}
    for pasta, _dirs, arquivos in os.walk(os.path.join(RAIZ, "src")):
        for nome in arquivos:
            if not nome.endswith(".py"):
                continue
            rel = os.path.relpath(os.path.join(pasta, nome), RAIZ)
            texto = io.open(os.path.join(RAIZ, rel), encoding="utf-8").read()
            for m in re.finditer(r"(?<![-\w])color\s*:\s*(#[0-9a-fA-F]{3,6})\b", texto):
                cor = m.group(1).lower()
                if cor in EXCECOES or ":disabled" in texto[max(0, m.start() - 40):m.start()]:
                    continue
                fundo = _fundo_da_regra(texto, m.start())
                if _contraste(cor, fundo) < 4.5:
                    ruins.setdefault(cor, set()).add(rel)
    assert ruins == {}


def _na_impressao(texto, pos):
    return "@media print" in texto[max(0, pos - 600):pos]


def test_variaveis_css_usadas_como_texto_tem_contraste_minimo():
    """
    AUD-198: color:var(--...) was left out of the check; --acc (#0078d4) gave 3.68:1 and --gry (#777) 3.72:1 on the
    screens
    background. Each variable is resolved by the screen definition or, inside @media print, by the print one, and
    measured
    against the rule background.
    """
    textos = {}
    for pasta, _dirs, arquivos in os.walk(os.path.join(RAIZ, "src")):
        for nome in arquivos:
            if nome.endswith(".py"):
                caminho = os.path.join(pasta, nome)
                textos[os.path.relpath(caminho, RAIZ)] = io.open(caminho, encoding="utf-8").read()
    tela, impressao = {}, {}
    for texto in textos.values():
        for m in re.finditer(r"(--[\w-]+)\s*:\s*(#[0-9a-fA-F]{3,6})\b", texto):
            (impressao if _na_impressao(texto, m.start()) else tela).setdefault(m.group(1), m.group(2).lower())
    assert tela.get("--acc") and tela.get("--gry")
    ruins, vistos = {}, 0
    for rel, texto in textos.items():
        for m in re.finditer(r"(?<![-\w])color\s*:\s*var\((--[\w-]+)\)", texto):
            vistos += 1
            imp = _na_impressao(texto, m.start())
            cor = (impressao if imp else {}).get(m.group(1)) or tela.get(m.group(1))
            if not cor or cor in EXCECOES:
                continue
            fundo = _fundo_da_regra(texto, m.start())
            if _contraste(cor, fundo) < 4.5:
                ruins.setdefault(m.group(1), set()).add(rel)
    assert vistos > 20 and ruins == {}


def test_fundo_da_regra_e_o_da_impressao():
    css = "a{color:#111;background:#4ec9b0}"
    assert _fundo_da_regra(css, css.index("color")) == "#4ec9b0"
    css = "@media print{body{color:#333}}"
    assert _fundo_da_regra(css, css.index("color")) == "#ffffff"
    assert _fundo_da_regra("p{color:#777}", 2) == "#1e1e1e"


def test_contador_zerado_tem_contraste_sobre_o_fundo_dele():
    html = srv.celula_de_severidade({})
    assert "background:#2a2a2a; color:#949494" in html
    assert _contraste("#949494", "#2a2a2a") >= 4.5


def test_calculo_do_contraste_confere_com_a_referencia():
    """White on black is 21:1; grey #767676 on white is 4.54:1 (W3C)."""
    assert round(_contraste("#ffffff", "#000000"), 1) == 21.0
    assert round(_contraste("#767676", "#ffffff"), 2) == 4.54


# ------------------------------------------------------------------------------
# F-005: icons of the Action column
# ------------------------------------------------------------------------------
def _regra(css, seletor):
    m = re.search(re.escape(seletor) + r"\s*\{\{?\s*([^}]*)\}", css)
    assert m, seletor
    return dict((k.strip(), v.strip()) for k, v in
                (d.split(":", 1) for d in m.group(1).split(";") if ":" in d))


def test_icones_da_action_na_geometria_da_barra_de_filtros():
    """FAILS on 9df0828: 19px, margin 0 5px, opacity 0.65 and scale 1.25."""
    from src.exporters.web_assets import CSS_BASE
    fonte = io.open(os.path.join(RAIZ, "src/controllers/server_controller.py"),
                    encoding="utf-8").read()
    filtro = _regra(CSS_BASE, ".filter-btn")
    filtro_hover = _regra(CSS_BASE, ".filter-btn:hover")
    acao = _regra(fonte, ".btn-ico")
    acao_hover = _regra(fonte, ".btn-ico:hover")
    for prop in ("font-size", "margin", "opacity"):
        assert acao[prop] == filtro[prop], prop
    assert acao_hover["transform"] == filtro_hover["transform"]


# ------------------------------------------------------------------------------
# F-064: detalhe sob demanda
# ------------------------------------------------------------------------------
def test_tela_reduzida_marca_o_detalhe_para_buscar():
    from tests.test_rodada_b_interface import _arvore
    from src.exporters.html_report import render_process_rows
    html = render_process_rows(_arvore(), {}, so_com_sinal=True)
    assert "class='det-sob-demanda' data-pid='101'" in html
    assert "class='det-sob-demanda' data-pid='100'" not in html  # has a badge


def test_detalhe_de_um_processo_igual_ao_da_arvore():
    from tests.test_rodada_b_interface import _arvore
    from src.exporters.html_report import detalhe_de_um_processo, _get_details_html
    t = _arvore()
    from src.core.i18n import traduzir_html
    assert detalhe_de_um_processo({}, t, 101) == traduzir_html(_get_details_html(t.nodes[101], {}, t))
    assert detalhe_de_um_processo({}, t, 999) is None


class _DbDetalhe(object):
    def get_history(self, ini, fim, agent_filter=None):
        return [{"id": 5}] if agent_filter == UUID else []

    def capture_times(self, agent_uuid, ids):
        return dict((i, 1.0) for i in ids if i == 5 and agent_uuid == UUID)

    def get_snapshot_details(self, ident):
        return "cifrado"


@pytest.fixture
def servidor_detalhe(monkeypatch):
    from tests.test_rodada_b_interface import _arvore
    httpd = HTTPServer(("127.0.0.1", 0), srv.ServerHTTPHandler)
    ctl = _Ctl()
    ctl.db = _DbDetalhe()
    ctl.decrypt = lambda bruto: {"storage": {"mounts": {}}} if bruto else None
    httpd.controller = ctl
    monkeypatch.setattr(srv.ServerHTTPHandler, "_rehydrate_tree",
                        lambda self, data: _arvore())
    t = threading.Thread(target=httpd.serve_forever)
    t.daemon = True
    t.start()
    try:
        yield httpd
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_servidor_entrega_o_detalhe_de_um_processo(servidor_detalhe):
    r, corpo = _get(servidor_detalhe, "/detalhe/%s/101?capture=5" % UUID)
    assert r.status == 200
    assert "ssh-agent" in corpo
    assert "no-store" in r.getheader("Cache-Control")


@pytest.mark.parametrize("caminho, status", [
    ("/detalhe/%s/101?capture=6" % UUID, 404),  # capture of another agent
    ("/detalhe/%s/999?capture=5" % UUID, 404),       # processo ausente
    ("/detalhe/%s/abc?capture=5" % UUID, 400),
    ("/detalhe/%s/101" % UUID, 400),
    ("/detalhe/x%%3Cy/101?capture=5", 400),
])
def test_detalhe_recusa_o_que_nao_e_desta_captura(servidor_detalhe, caminho, status):
    r, _c = _get(servidor_detalhe, caminho)
    assert r.status == status


@precisa_chrome
def test_abrir_a_linha_busca_o_detalhe_e_mostra_falha_como_texto():
    from src.exporters.html_report import generate_report
    from tests.test_rodada_b_interface import _arvore, _inventario
    import tempfile
    fd, arq = tempfile.mkstemp(suffix=".html")
    os.close(fd)
    try:
        assert generate_report(_inventario(), _arvore(), arq, "teste",
                               detalhe_so_com_sinal=True)
        with open(arq, encoding="utf-8") as f:
            html = f.read()
    finally:
        os.unlink(arq)
    pronto = "data:text/html;base64," + base64.b64encode(
        b"<div id='veio'>detalhe carregado</div>").decode("ascii")
    r = rodar_no_navegador(html, r"""
      window.SI_DETALHE_URL = '%s#{pid}';
      toggleDet(101);
      setTimeout(function () {
        var ok = !!document.querySelector('#d-101 #veio');
        window.SI_DETALHE_URL = 'file:///nao/existe/{pid}';
        toggleDet(200);
        setTimeout(function () {
          var caixa = document.querySelector('#d-200 .det-sob-demanda');
          siResultado({ok: ok, falha: caixa ? caixa.textContent : 'sem caixa'});
        }, 500);
      }, 500);
    """ % pronto)
    assert r["ok"] is True
    assert "Nao foi possivel carregar" in sem_acento(r["falha"])
