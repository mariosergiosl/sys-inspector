# -*- coding: us-ascii -*-
# SPDX-License-Identifier: AGPL-3.0-only
"""
Visual identity: favicon served without login, mascot on /login, geometric
mark in the panel header and inline in the exported HTML reports.
"""

import base64
import hashlib
import inspect
import io
import os
import subprocess
import sys

from src.core import marca, marca_ativos

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PNG = b"\x89PNG\r\n\x1a\n"


def test_ativos_batem_com_os_arquivos_de_branding():
    """The generated module must match docs/assets/branding/ byte for byte."""
    for nome, arquivo, _ in (("FAVICON_ICO", "favicon.ico", 0), ("FAVICON_32", "favicon-32.png", 0),
                             ("MARCA_64", "sys-inspector-mark-64.png", 0),
                             ("MASCOTE", "sys-inspector-mascot.png", 0)):
        dados = open(os.path.join(RAIZ, "docs", "assets", "branding", arquivo), "rb").read()
        mime, sha, _ = getattr(marca_ativos, nome)
        assert marca.conteudo(nome) == (mime, dados)
        assert sha == hashlib.sha256(dados).hexdigest()


def test_gerador_diz_que_o_modulo_esta_atual():
    saida = subprocess.run([sys.executable, os.path.join(RAIZ, "tools", "gera_marca.py"), "--check"],
                           stdout=subprocess.PIPE, cwd=RAIZ)
    assert saida.returncode == 0 and b"current" in saida.stdout


def test_simbolo_embutido_e_pequeno_e_autocontido():
    html = marca.simbolo()
    assert "src='data:image/png;base64," in html and "http" not in html
    dado = html.split("base64,")[1].split("'")[0]
    assert base64.b64decode(dado).startswith(PNG)
    assert len(dado) < 8000
    assert marca.link_icone_embutido().startswith("<link rel='icon' type='image/png' href='data:image/png")


# ------------------------------------------------------------------------------
# Favicon: rota publica no handler de verdade
# ------------------------------------------------------------------------------
def _handler_real(caminho, comando="GET"):
    from src.controllers import server_controller as srv

    class Servidor(object):
        controller = type("C", (), {"config": {}})()
        papel = "ambos"

    h = srv.ServerHTTPHandler.__new__(srv.ServerHTTPHandler)
    h.path, h.command, h.headers = caminho, comando, {}
    h.server, h.client_address = Servidor(), ("127.0.0.1", 0)
    h.request_version, h.requestline = "HTTP/1.1", "%s %s HTTP/1.1" % (comando, caminho)
    h.wfile = io.BytesIO()
    h.porteiro_chamado = False
    return srv, h


def test_favicon_responde_200_sem_login(monkeypatch):
    srv, h = _handler_real("/favicon.ico")
    monkeypatch.setattr(srv.painel_acesso, "porteiro",
                        lambda *a: setattr(h, "porteiro_chamado", True))
    h.do_GET()
    resposta = h.wfile.getvalue()
    cabecalho, corpo = resposta.split(b"\r\n\r\n", 1)
    assert cabecalho.split(b"\r\n")[0].endswith(b" 200 OK")
    assert b"Content-Type: image/x-icon" in cabecalho
    assert b"Cache-Control: public, max-age=86400" in cabecalho
    assert b"no-store" not in cabecalho and b"Pragma" not in cabecalho
    assert b"Content-Security-Policy" in cabecalho
    assert corpo == marca.conteudo("FAVICON_ICO")[1]
    assert h.porteiro_chamado is False


def test_favicon_png_e_paginas_seguintes_voltam_ao_cache_proibido(monkeypatch):
    srv, h = _handler_real("/favicon-32.png")
    h.do_GET()
    cabecalho = h.wfile.getvalue().split(b"\r\n\r\n", 1)[0]
    assert b"Content-Type: image/png" in cabecalho
    # Colisao: a proxima resposta do mesmo handler continua sem cache.
    h.wfile = io.BytesIO()
    h.send_response(200)
    h.end_headers()
    assert b"no-store" in h.wfile.getvalue()


def test_rota_qualquer_continua_exigindo_login(monkeypatch):
    srv, h = _handler_real("/")
    monkeypatch.setattr(srv.painel_acesso, "porteiro",
                        lambda *a: setattr(h, "porteiro_chamado", True))
    h.do_GET()
    assert h.porteiro_chamado is True


# ------------------------------------------------------------------------------
# /login, cabecalho do painel e relatorios
# ------------------------------------------------------------------------------
class _HandlerFalso(object):
    def __init__(self):
        self.path = "/login"
        self.wfile = io.BytesIO()

    def send_response(self, status):
        self.status = status

    def send_header(self, *a):
        pass

    def end_headers(self):
        pass


def test_login_mostra_mascote_e_favicon():
    from src.controllers import painel_acesso
    h = _HandlerFalso()
    painel_acesso.tela_login(h, type("C", (), {"oidc": None})())
    pagina = h.wfile.getvalue().decode("utf-8")
    assert h.status == 200
    assert "class='marca-mascote'" in pagina and "data:image/png;base64," in pagina
    assert "href='/favicon.ico'" in pagina
    assert pagina.index("marca-mascote") < pagina.index("<form")
    # Mesmo padrao do cabecalho da Manager: nome em azul, tela, versao e subtitulo.
    from src.version import __version__
    assert "color:#4da3ff" in pagina and " Login</b>" in pagina
    assert ">v%s</span></h1>" % __version__ in pagina
    assert "OBSERVABILITY SUITE - Enterprise Forensic Report" in pagina
    assert "painel do servidor" not in pagina
    # Perda de funcionalidade: o formulario continua inteiro.
    assert "name='usuario'" in pagina and "name='senha'" in pagina and "name='codigo'" in pagina


def test_cabecalho_do_painel_tem_simbolo_a_esquerda_do_titulo():
    from src.controllers import server_controller as srv
    html = srv._cabecalho_identidade("meta", nome_tela="Manager")
    assert html.index("marca-simbolo") < html.index("<h1>")
    assert "OBSERVABILITY SUITE" in html and "Manager" in html and "meta" in html
    fonte = inspect.getsource(srv)
    assert fonte.count("marca.LINK_ICONE_PAINEL") >= 3


def test_relatorio_do_catalogo_autocontido_com_simbolo():
    from src.reports import saidas
    from src.reports.modelo import Relatorio
    pagina = saidas.gerar(Relatorio("teste", "Teste"), "html", versao="x")[0].decode("utf-8")
    assert "marca-simbolo" in pagina and "rel='icon'" in pagina
    assert pagina.index("marca-simbolo") < pagina.index("<h1>")
    assert "src='/" not in pagina and "href='/favicon" not in pagina


def test_relatorio_tecnico_recebe_icone_e_simbolo_embutidos():
    from src.exporters import html_report, web_assets
    assert "{ICONE}" in web_assets.HTML_TEMPLATE and "{SIMBOLO}" in web_assets.HTML_TEMPLATE
    fonte = inspect.getsource(html_report.generate_report)
    assert "ICONE=marca.link_icone_embutido()" in fonte and "SIMBOLO=marca.simbolo()" in fonte
