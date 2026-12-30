# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_manager_desenhada.py
# DESCRIPTION: The Manager screen rendered by the HTTP handler itself, in both
#              languages, with a fake database.
#
# WHY:         2026-11-24. Measured on the .161 host: after the translation
#              of the agent count, the Manager answered 200 with an empty body
#              in Portuguese and in English (TypeError: "%" applied only to the
#              last literal after a "+"). The whole suite was green, because no
#              test rendered the screen: the existing ones read the source.
#              This case renders it.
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


class _Db(object):
    def get_fleet_status(self):
        return [
            {"uuid": UUID, "hostname": "lab<b>", "ip_address": "192.168.56.161",
             "fqdn": "lab.test", "status": "ONLINE", "last_seen": "2026-11-24 10:00:00",
             "cycle_seconds": 35, "host_uptime": 3600, "agent_uptime": 60,
             "findings": {"High": 2, "Low": 0}, "capture_every": 600, "idle_mode": 1,
             "hostnames": [], "ip_addresses": []},
            {"uuid": "11111111-2222-3333-4444-555555555555", "hostname": "antigo",
             "status": "OFFLINE", "last_seen": None, "findings": {}},
        ]


class _Comandos(object):
    def list_for(self, *a, **k):
        return []

    def pending_count(self, *a, **k):
        return 0

    def pendentes_por_agente(self):
        return {}

    def ultimos(self, command=None):
        return {}


class _Ctl(object):
    def __init__(self):
        self.auth_enabled = False
        self.auth_hash = self.auth_user = ""
        self.logger = logging.getLogger("teste")
        self.config = {"server": {}}
        self.db = _Db()
        self.commands = _Comandos()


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


def _get(httpd, cab=None):
    c = http.client.HTTPConnection("127.0.0.1", httpd.server_address[1], timeout=10)
    c.request("GET", "/", headers=cab or {})
    r = c.getresponse()
    corpo = r.read().decode("utf-8", "replace")
    c.close()
    return r.status, corpo


def test_manager_desenhada_em_portugues(servidor):
    """FAILS on the version with the '%' after the '+': empty body."""
    st, corpo = _get(servidor)
    assert st == 200 and corpo.strip().endswith("</html>")
    assert "2 agente(s)" in corpo
    assert ">Status do agente<span" in corpo
    assert "href='/cadencia/%s'" % UUID in corpo and "captura a cada 10m" in corpo
    assert "lab&lt;b&gt;" in corpo and "lab<b>" not in corpo
    assert "function alternarAjuda" in corpo


def test_manager_desenhada_em_ingles(servidor):
    st, corpo = _get(servidor, {"Cookie": "si_lang=en"})
    assert st == 200 and corpo.strip().endswith("</html>")
    assert "2 agent(s)" in corpo
    assert ">Agent status<span" in corpo and ">Next / cadence<span" in corpo
    assert "captures every 10m" in corpo
    # [F-253] (D-070) The menu item is the calendar (the timeline is one of its tabs).
    assert "Calendar" in corpo
