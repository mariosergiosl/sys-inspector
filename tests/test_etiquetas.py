# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_etiquetas.py
# DESCRIPTION: Agrupamento dos agentes por etiquetas (rodada H, 2026-12-04):
#              validacao dos campos, gravacao e leitura no banco, filtro da tela
#              Hosts por ambiente, criticidade e dono, formulario de edicao e
#              gravacao pelo painel (so por POST da propria origem, perfil
#              COMANDAR).
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import http.client
import urllib.parse

from src.core import autenticacao
from src.core.database import DatabaseManager
from src.core.etiquetas import casa, filtro_do_pedido, validar
from tests.test_idioma_e_relatorio_executivo import servidor  # noqa: F401 (fixture)

A = "11111111-2222-3333-4444-555555555555"
B = "66666666-7777-8888-9999-000000000000"


def test_validar_descarta_o_que_esta_fora_do_formato():
    assert validar({"ambiente": "  homologacao  ", "criticidade": "ALTA", "dono": "time@infra"}) \
        == {"ambiente": "homologacao", "criticidade": "alta", "dono": "time@infra"}
    assert validar({"ambiente": "<script>", "criticidade": "grave", "dono": "x" * 80}) \
        == {"dono": "x" * 40}
    assert validar({}) == {} and validar(None) == {}


def test_filtro_e_comparacao():
    filtro = filtro_do_pedido({"ambiente": ["Producao"], "outro": ["x"], "criticidade": ["zzz"]})
    assert filtro == {"ambiente": "Producao"}
    assert casa({"ambiente": "producao", "dono": "a"}, filtro)
    assert not casa({"ambiente": "teste"}, filtro) and not casa(None, filtro)
    assert casa(None, {})


def test_rota_de_gravacao_exige_comandar():
    assert autenticacao.permissao_da_rota("/cmdetiquetas/%s" % A) == autenticacao.COMANDAR
    assert autenticacao.permissao_da_rota("/etiquetas/%s" % A) == autenticacao.COMANDAR


def _banco(tmp_path):
    db = DatabaseManager(str(tmp_path / "s.db"), estado_dir=str(tmp_path))
    conn = db._get_conn()
    conn.executemany("INSERT INTO agents (uuid, hostname, ip_address, status) "
                     "VALUES (?, ?, ?, 'ONLINE')",
                     [(A, "web01", "10.0.0.1"), (B, "db01", "10.0.0.2")])
    conn.commit()
    conn.close()
    return db


def test_gravar_e_ler_no_banco(tmp_path):
    db = _banco(tmp_path)
    assert db.get_agent_labels() == {}
    assert db.set_agent_labels(A, {"ambiente": "teste", "criticidade": "alta"}, quem="ana")
    assert db.get_agent_labels() == {A: {"ambiente": "teste", "criticidade": "alta"}}
    assert db.set_agent_labels(A, {})
    assert db.get_agent_labels() == {}


def _pedido(httpd, metodo, caminho, corpo=None):
    porta = httpd.server_address[1]
    c = http.client.HTTPConnection("127.0.0.1", porta, timeout=10)
    cab = {"Origin": "http://127.0.0.1:%d" % porta}
    if corpo is not None:
        cab["Content-Type"] = "application/x-www-form-urlencoded"
    c.request(metodo, caminho, body=corpo, headers=cab)
    r = c.getresponse()
    texto = r.read().decode("utf-8", "replace")
    c.close()
    return r, texto


def test_tela_hosts_filtra_e_formulario_grava(servidor, tmp_path):  # noqa: F811
    servidor.controller.db = _banco(tmp_path)
    servidor.controller.commands = None
    corpo = urllib.parse.urlencode({"ambiente": "producao", "criticidade": "critica",
                                    "dono": "infra"})
    r, _t = _pedido(servidor, "POST", "/cmdetiquetas/%s" % A, corpo)
    assert r.status == 302 and r.getheader("Location") == "/?aviso=etiquetas"
    assert servidor.controller.db.get_agent_labels()[A]["criticidade"] == "critica"

    r, html = _pedido(servidor, "GET", "/")
    assert r.status == 200 and "web01" in html and "db01" in html
    assert "class='filtro-etiquetas'" in html and "<option value='producao'>" in html
    assert "href='/?ambiente=producao'" in html and "href='/etiquetas/%s'" % A in html

    r, html = _pedido(servidor, "GET", "/?ambiente=producao")
    assert "web01" in html and "db01" not in html
    assert "<option value='producao' selected>" in html
    r, html = _pedido(servidor, "GET", "/?criticidade=baixa")
    assert "web01" not in html and "db01" not in html

    r, html = _pedido(servidor, "GET", "/etiquetas/%s" % A)
    assert r.status == 200 and "value='infra'" in html and "value='critica' selected" in html
    assert _pedido(servidor, "GET", "/etiquetas/x%3Cy")[0].status == 400


def test_gravacao_por_get_ou_de_outra_origem_e_recusada(servidor, tmp_path):  # noqa: F811
    servidor.controller.db = _banco(tmp_path)
    servidor.controller.commands = None
    assert _pedido(servidor, "GET", "/cmdetiquetas/%s" % A)[0].status == 405
    c = http.client.HTTPConnection("127.0.0.1", servidor.server_address[1], timeout=10)
    c.request("POST", "/cmdetiquetas/%s" % A, body="ambiente=x",
              headers={"Origin": "http://evil.example",
                       "Content-Type": "application/x-www-form-urlencoded"})
    assert c.getresponse().status == 403
    c.close()
    assert servidor.controller.db.get_agent_labels() == {}
