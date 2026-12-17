# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_agentes_permitidos.py
# DESCRIPTION: server.allowed_agents (F-396). Until 2026-11-24 the key was in
#              conf/config.yaml ("Empty = Allow All") and no code read it.
#              Measured over HTTP on the real handler: an agent outside the
#              list gets 403 on the agent API and nothing is recorded; an empty
#              list keeps accepting every agent.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import http.client
import json
import logging
import threading
from http.server import HTTPServer

import pytest

from src.controllers import server_controller as srv
from src.core.outbox import PATH_COMMAND_RESULT

PERMITIDO = "7daf4613-bb13-46b2-b208-69b651fc1079"
OUTRO = "11111111-2222-3333-4444-555555555555"


class _Comandos(object):
    def __init__(self):
        self.relatos = []

    def report(self, cmd_id, ok, result, agent_uuid=None):
        self.relatos.append((cmd_id, agent_uuid))
        return True


class _Controlador(object):
    def __init__(self, lista):
        self.auth_enabled = False
        self.auth_hash = self.auth_user = ""
        self.ingest_token = "segredo"
        self.logger = logging.getLogger("teste")
        self.commands = _Comandos()
        self.config = {"server": {"allowed_agents": lista}}


@pytest.fixture
def servidor():
    httpd = HTTPServer(("127.0.0.1", 0), srv.ServerHTTPHandler)
    t = threading.Thread(target=httpd.serve_forever)
    t.daemon = True
    t.start()
    try:
        yield httpd
    finally:
        httpd.shutdown()
        httpd.server_close()


def _relata(httpd, uuid):
    corpo = json.dumps({"agent_uuid": uuid, "id": 1, "ok": True,
                        "result": "x"}).encode("utf-8")
    c = http.client.HTTPConnection("127.0.0.1", httpd.server_address[1], timeout=10)
    c.request("POST", PATH_COMMAND_RESULT, body=corpo,
              headers={"Authorization": "Bearer segredo",
                       "Content-Type": "application/json",
                       "Content-Length": str(len(corpo))})
    r = c.getresponse()
    dados = r.read()
    c.close()
    return r.status, json.loads(dados.decode("utf-8") or "{}")


def test_agente_fora_da_lista_recebe_403_e_nada_e_gravado(servidor):
    """FAILS on 2c8a9ee: the list was ignored and the request stored."""
    servidor.controller = _Controlador([PERMITIDO])
    st, corpo = _relata(servidor, OUTRO)
    assert st == 403 and corpo["status"] == "agent_not_allowed"
    assert servidor.controller.commands.relatos == []


def test_agente_da_lista_segue_normal(servidor):
    servidor.controller = _Controlador([PERMITIDO.upper()])
    st, corpo = _relata(servidor, PERMITIDO)
    assert st == 200 and corpo["status"] == "recorded"
    assert servidor.controller.commands.relatos == [(1, PERMITIDO)]


def test_lista_vazia_aceita_todos(servidor):
    servidor.controller = _Controlador([])
    st, _c = _relata(servidor, OUTRO)
    assert st == 200


@pytest.mark.parametrize("config, uuid, esperado", [
    ({}, OUTRO, True),
    ({"server": {}}, OUTRO, True),
    ({"server": {"allowed_agents": None}}, OUTRO, True),
    # Revised on 2026-11-24 (AUD-078): text is read as the list; before, it counted as "accept all" without a warning.
    ({"server": {"allowed_agents": "texto"}}, OUTRO, False),
    ({"server": {"allowed_agents": [PERMITIDO]}}, PERMITIDO, True),
    ({"server": {"allowed_agents": [PERMITIDO]}}, " %s " % PERMITIDO.upper(), True),
    ({"server": {"allowed_agents": [PERMITIDO]}}, OUTRO, False),
    ({"server": {"allowed_agents": [PERMITIDO]}}, "", False),
])
def test_agente_permitido(config, uuid, esperado):
    assert srv.agente_permitido(config, uuid) is esperado


def test_token_errado_continua_401_antes_da_lista(servidor):
    """A lista nao troca a ordem: credencial primeiro."""
    servidor.controller = _Controlador([PERMITIDO])
    servidor.controller.ingest_token = "outro"
    st, _c = _relata(servidor, OUTRO)
    assert st == 401
