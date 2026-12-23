# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_recusa_antes_do_corpo.py
# DESCRIPTION: [F-503] A request refused before its body was read gets the answer.
#
#              The server answered 401 and closed with the body still to read; the system
#              reset the connection and the client saw "connection reset by peer".
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================
import http.client
import socket
import sys
import time

from src.controllers import server_controller as srv
from src.core.outbox import PATH_INGEST

from tests.test_agentes_permitidos import PERMITIDO, _Controlador, _relata, servidor  # noqa: F401


def _recusado(httpd, corpo):
    c = http.client.HTTPConnection("127.0.0.1", httpd.server_address[1], timeout=20)
    try:
        c.request("POST", PATH_INGEST, body=corpo, headers={"Authorization": "Bearer errado"})
        return c.getresponse().status
    finally:
        c.close()


def test_credencial_errada_com_corpo_grande_recebe_401_sempre(servidor):  # noqa: F811
    """FAILS on 7229e2d with BrokenPipeError or ConnectionResetError."""
    servidor.controller = _Controlador([PERMITIDO])
    corpo = b"x" * (4 * 1024 * 1024)
    assert [_recusado(servidor, corpo) for _ in range(100)] == [401] * 100


def test_quem_nao_manda_o_corpo_nao_segura_o_servidor(servidor, monkeypatch):  # noqa: F811
    monkeypatch.setattr(srv, "TEMPO_DE_DESCARTE", 0.5)
    servidor.controller = _Controlador([PERMITIDO])
    s = socket.create_connection(("127.0.0.1", servidor.server_address[1]), timeout=10)
    try:
        inicio = time.time()
        s.sendall(("POST %s HTTP/1.1\r\nHost: x\r\nContent-Length: 1000000\r\n\r\n" % PATH_INGEST).encode("ascii"))
        dados = b""
        while True:
            pedaco = s.recv(65536)
            if not pedaco:
                break
            dados += pedaco
        assert b" 401 " in dados.split(b"\r\n")[0] and time.time() - inicio < 5
    finally:
        s.close()


def test_pedido_malformado_fecha_sem_erro(servidor, monkeypatch):  # noqa: F811
    """[AUD-277] FAILS on 1734296: AttributeError in finish(), and the files of the connection left open."""
    erros = []
    monkeypatch.setattr(servidor, "handle_error", lambda *a: erros.append(sys.exc_info()[1]))
    for pedido in (b"GARBAGE\r\n\r\n", b"GET / HTTP/9.9\r\n\r\n", b"GET / X Y Z\r\n\r\n"):
        s = socket.create_connection(("127.0.0.1", servidor.server_address[1]), timeout=10)
        s.sendall(pedido)
        while s.recv(65536):
            pass
        s.close()
    assert erros == []
    servidor.controller = _Controlador([])
    assert _relata(servidor, PERMITIDO)[0] == 200


def test_pedido_aceito_nao_espera_o_descarte(servidor, monkeypatch):  # noqa: F811
    monkeypatch.setattr(srv, "TEMPO_DE_DESCARTE", 5.0)
    servidor.controller = _Controlador([])
    inicio = time.time()
    assert _relata(servidor, PERMITIDO)[0] == 200
    assert time.time() - inicio < 2
