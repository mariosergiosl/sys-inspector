# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_servidor_acoes_e_autenticacao.py
# DESCRIPTION: Acoes do painel so da propria origem; token, comando e /tmp.
#
# WHY:         Conferido em 2026-11-20 a partir da revisao externa:
#              - /cmd, /cmdcancel, /cmdclear e /priority sao GET; com Basic Auth o
#                navegador manda a credencial em pedido disparado por outra
#                pagina, que podia enfileirar caos como root ou reinicio;
#              - o Location do /cmdcancel copiava o resto da URL;
#              - o token de ingestao era comparado com ==;
#              - o resultado de comando fechava pelo id, sem conferir o agente;
#              - o relatorio decifrado ia para /tmp com nome previsivel;
#              - network.bind_address era ignorado.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import io
import os

import pytest

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SERVIDOR = os.path.join(RAIZ, "src", "controllers", "server_controller.py")


@pytest.fixture(scope="module")
def codigo():
    return io.open(SERVIDOR, encoding="utf-8").read()


@pytest.fixture(scope="module")
def mod():
    from src.controllers import server_controller
    return server_controller


# ------------------------------------------------------------------------------
# ACOES SO DA PROPRIA ORIGEM
# ------------------------------------------------------------------------------
@pytest.mark.parametrize("cabecalhos, esperado", [
    ({"Sec-Fetch-Site": "same-origin"}, True),
    ({"Sec-Fetch-Site": "none"}, True),
    ({"Sec-Fetch-Site": "cross-site"}, False),
    ({"Sec-Fetch-Site": "same-site"}, False),
    ({"Host": "srv:8443", "Referer": "https://srv:8443/log"}, True),
    ({"Host": "srv:8443", "Referer": "https://outro/pagina"}, False),
    ({"Host": "srv:8443", "Origin": "https://srv:8443"}, True),
    ({"Host": "srv:8443", "Origin": "https://atacante.test"}, False),
    ({"Host": "srv:8443"}, False),
    ({}, False),
])
def test_pedido_da_propria_origem(mod, cabecalhos, esperado):
    assert mod.pedido_da_propria_origem(cabecalhos) is esperado


def test_a_guarda_vem_antes_das_quatro_acoes(codigo):
    """REPROVA o servidor anterior: nenhuma acao conferia a origem."""
    despacho = codigo[codigo.index("def do_GET(self):"):
                      codigo.index("def do_POST(self):")]
    guarda = despacho.index("pedido_da_propria_origem(self.headers)")
    # Revisto em 2026-11-24: a guarda usa a constante ACOES_DO_PAINEL, que
    # ganhou a acao de cadencia (F-217); as quatro continuam nela.
    assert "startswith(ACOES_DO_PAINEL)" in despacho[guarda - 300:guarda]
    from src.controllers.server_controller import ACOES_DO_PAINEL
    for rota in ("/cmd/", "/cmdcancel/", "/cmdclear/", "/priority/", "/cmdcadencia/"):
        assert rota in ACOES_DO_PAINEL, rota
    for ramo in ("elif self.path.startswith('/cmdcancel/'):",
                 "elif self.path.startswith('/cmdclear/'):",
                 "elif self.path.startswith('/priority/'):",
                 "elif self.path.startswith('/cmd/'):"):
        assert guarda < despacho.index(ramo), ramo


# ------------------------------------------------------------------------------
# LOCATION VALIDADO
# ------------------------------------------------------------------------------
def test_volta_do_cancelamento_so_com_identificador_valido(mod):
    uuid = "7daf4613-bb13-46b2-b208-69b651fc1079"
    assert mod.destino_do_log("/cmdcancel/3?agent=" + uuid) == \
        "/log?agent=" + uuid
    assert mod.destino_do_log("/cmdcancel/3") == "/log"
    assert mod.destino_do_log("/cmdcancel/3?agent=x%0d%0aSet-Cookie:a=b") \
        == "/log"
    assert mod.destino_do_log("/cmdcancel/3?agent=//atacante.test") == "/log"


def test_o_cancelamento_nao_copia_mais_a_url(codigo):
    """REPROVA o codigo anterior: split("agent=")[1] direto no Location."""
    inicio = codigo.index("elif self.path.startswith('/cmdcancel/'):")
    bloco = codigo[inicio:codigo.index("elif self.path.startswith", inicio + 10)]
    assert 'self.path.split("agent=")[1]' not in bloco
    assert "volta = destino_do_log(self.path)" in bloco


# ------------------------------------------------------------------------------
# TOKEN, /TMP E ENDERECO DE ESCUTA
# ------------------------------------------------------------------------------
def test_token_comparado_em_tempo_constante(codigo):
    bloco = codigo[codigo.index("def _authorized"):
                   codigo.index("def do_POST")]
    assert "hmac.compare_digest(" in bloco
    assert "return header == ('Bearer ' + expected)" not in bloco


def test_relatorio_decifrado_nao_vai_para_tmp_com_nome_previsivel(codigo):
    assert '"/tmp/sys_server_%s.html"' not in codigo
    assert "tempfile.mkstemp(" in codigo


def test_endereco_de_escuta_vem_da_configuracao(codigo):
    assert "ThreadingHTTPServer(('0.0.0.0', port)" not in codigo
    assert "get('bind_address')" in codigo
    assert "ThreadingHTTPServer((endereco, port)" in codigo


# ------------------------------------------------------------------------------
# RESULTADO DE COMANDO SO DO DONO
# ------------------------------------------------------------------------------
def _comando(tmp_path):
    from src.core.commands import CommandQueue
    fila = CommandQueue(str(tmp_path / "c.db"))
    cid = fila.enqueue("agente-a", "restart", requested_by="teste")
    fila.take_for("agente-a")
    return fila, cid


def _status(tmp_path, cid):
    import sqlite3
    conn = sqlite3.connect(str(tmp_path / "c.db"))
    try:
        return conn.execute("SELECT status, result FROM agent_commands "
                            "WHERE id = ?", (cid,)).fetchone()
    finally:
        conn.close()


def test_outro_agente_nao_fecha_o_comando(tmp_path):
    """REPROVA o UPDATE so pelo id."""
    fila, cid = _comando(tmp_path)
    fila.report(cid, True, "forjado", agent_uuid="agente-b")
    status, resultado = _status(tmp_path, cid)
    assert status == "SENT"
    assert resultado != "forjado"


def test_o_dono_fecha_o_comando(tmp_path):
    fila, cid = _comando(tmp_path)
    fila.report(cid, True, "ok", agent_uuid="agente-a")
    assert _status(tmp_path, cid) == ("DONE", "ok")


def test_o_servidor_passa_o_agente_ao_fechar(codigo):
    bloco = codigo[codigo.index("if self.path == PATH_COMMAND_RESULT:"):]
    bloco = bloco[:bloco.index("return")]
    assert "agent_uuid=agent_uuid" in bloco
