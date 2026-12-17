# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_cadencia_pela_tela.py
# DESCRIPTION: Capture cadence managed from the Manager screen (F-217, F-225).
#              Decision of 2026-11-24: the server queues the change, the agent
#              validates it again, writes capture_every and idle_mode into its
#              own config.yaml and reloads. Measured on the pieces themselves: the
#              config.yaml of the repository edited in a temporary copy, the
#              DaemonController itself handling the command, the HTTP
#              handler itself serving the form and queueing, the database itself.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import difflib
import http.client
import io
import logging
import os
import stat
import threading
import urllib.parse
from http.server import HTTPServer

import pytest
import yaml

from src.utils.cadencia import (validar_cadencia, editar_texto, gravar_cadencia,
                                CADENCIA_MAXIMA)

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
UUID = "7daf4613-bb13-46b2-b208-69b651fc1079"
UUID2 = "11111111-2222-3333-4444-555555555555"


# ------------------------------------------------------------------------------
# Validation, the same on the server and on the agent
# ------------------------------------------------------------------------------
@pytest.mark.parametrize("params, esperado", [
    ({"capture_every": "600"}, {"capture_every": 600, "idle_mode": None}),
    ({"capture_every": 0, "idle_mode": "1"}, {"capture_every": 0, "idle_mode": True}),
    ({"capture_every": 60, "idle_mode": False}, {"capture_every": 60, "idle_mode": False}),
    ({"capture_every": CADENCIA_MAXIMA, "idle_mode": ""},
     {"capture_every": CADENCIA_MAXIMA, "idle_mode": None}),
])
def test_cadencia_valida(params, esperado):
    assert validar_cadencia(params) == esperado


@pytest.mark.parametrize("params", [
    {}, {"capture_every": "abc"}, {"capture_every": 59}, {"capture_every": -1},
    {"capture_every": CADENCIA_MAXIMA + 1}, {"capture_every": True},
    {"capture_every": 600, "idle_mode": "talvez"}, "600",
])
def test_cadencia_invalida(params):
    with pytest.raises(ValueError):
        validar_cadencia(params)


# ------------------------------------------------------------------------------
# Editing config.yaml: only the two keys change
# ------------------------------------------------------------------------------
def _config_do_repositorio():
    with io.open(os.path.join(RAIZ, "conf", "config.yaml"), encoding="utf-8",
                 newline="") as f:
        return f.read()


def test_edicao_muda_so_as_duas_linhas_do_bloco_daemon():
    original = _config_do_repositorio()
    novo = editar_texto(original, 900, True)
    mudadas = [l for l in difflib.ndiff(original.splitlines(), novo.splitlines())
               if l[:1] in "+-"]
    assert len(mudadas) == 4, mudadas
    dados = yaml.safe_load(novo)
    assert dados["daemon"]["capture_every"] == 900
    assert dados["daemon"]["idle_mode"] is True
    antes = yaml.safe_load(original)
    for bloco in antes:
        if bloco != "daemon":
            assert dados[bloco] == antes[bloco], bloco


def test_edicao_mantem_comentario_da_linha_e_insere_chave_ausente():
    texto = ("general:\n  mode: agent\ndaemon:\n  interval: 15 # pausa\n"
             "  capture_every: 3600   # cadencia\nserver:\n  capture_every: 7\n")
    novo = editar_texto(texto, 120, False)
    assert "  capture_every: 120   # cadencia\n" in novo
    assert "  idle_mode: false\n" in novo
    assert "server:\n  capture_every: 7\n" in novo   # outro bloco intacto
    assert yaml.safe_load(novo)["daemon"] == {"interval": 15, "capture_every": 120,
                                              "idle_mode": False}


def test_edicao_preserva_crlf():
    texto = "daemon:\r\n  capture_every: 3600\r\n"
    assert editar_texto(texto, 60, True) == ("daemon:\r\n  idle_mode: true\r\n"
                                             "  capture_every: 60\r\n")


def test_sem_bloco_daemon_e_recusado():
    with pytest.raises(ValueError):
        editar_texto("server:\n  x: 1\n", 600)


def test_gravacao_atomica_mantem_o_modo_do_arquivo(tmp_path):
    arq = tmp_path / "config.yaml"
    arq.write_text(_config_do_repositorio(), encoding="utf-8")
    os.chmod(str(arq), 0o640)
    gravar_cadencia(str(arq), 300, True)
    assert stat.S_IMODE(os.stat(str(arq)).st_mode) == 0o640
    dados = yaml.safe_load(arq.read_text(encoding="utf-8"))
    assert dados["daemon"]["capture_every"] == 300
    assert [p.name for p in tmp_path.iterdir()] == ["config.yaml"]


def test_conferencia_que_falha_nao_grava_nada(tmp_path):
    arq = tmp_path / "config.yaml"
    arq.write_text("daemon:\n  capture_every: 3600\n", encoding="utf-8")
    with pytest.raises(ValueError):
        gravar_cadencia(str(arq), 300, carregar=lambda t: {"daemon": {"capture_every": 1}})
    assert arq.read_text(encoding="utf-8") == "daemon:\n  capture_every: 3600\n"
    assert [p.name for p in tmp_path.iterdir()] == ["config.yaml"]


# ------------------------------------------------------------------------------
# The agent applies and stores
# ------------------------------------------------------------------------------
class _Outbox(object):
    def __init__(self):
        self.relatos = []

    def report_command(self, ident, ok, resultado):
        self.relatos.append((ident, ok, resultado))


class _Ledger(object):
    def __init__(self):
        self.feitos = {}

    def already_done(self, ident):
        return self.feitos.get(ident)

    def remember(self, ident, nome, resultado):
        self.feitos[ident] = resultado


def _agente(tmp_path, config_path):
    D = pytest.importorskip("src.controllers.daemon_controller",
                            reason="daemon_controller importa bcc")
    d = object.__new__(D.DaemonController)
    d.logger = logging.getLogger("teste")
    d.config_path = config_path
    d.capture_every = 3600
    d.idle_mode = False
    d.outbox = _Outbox()
    d.ledger = _Ledger()
    d.reload_config_if_changed = lambda: None
    return d


def test_agente_aplica_grava_e_relata(tmp_path):
    arq = tmp_path / "config.yaml"
    arq.write_text(_config_do_repositorio(), encoding="utf-8")
    d = _agente(tmp_path, str(arq))
    d._handle_commands(None, [{"id": 7, "command": "cadence",
                               "params": {"capture_every": 600, "idle_mode": True}}])
    assert (d.capture_every, d.idle_mode) == (600, True)
    dados = yaml.safe_load(arq.read_text(encoding="utf-8"))
    assert (dados["daemon"]["capture_every"], dados["daemon"]["idle_mode"]) == (600, True)
    ident, ok, texto = d.outbox.relatos[0]
    assert ident == 7 and ok is True and "600" in texto


def test_agente_recusa_valor_fora_da_faixa_sem_gravar(tmp_path):
    arq = tmp_path / "config.yaml"
    original = _config_do_repositorio()
    arq.write_text(original, encoding="utf-8")
    d = _agente(tmp_path, str(arq))
    d._handle_commands(None, [{"id": 8, "command": "cadence",
                               "params": {"capture_every": 5}}])
    assert d.capture_every == 3600
    assert arq.read_text(encoding="utf-8") == original
    assert d.outbox.relatos[0][1] is False


def test_agente_sem_arquivo_de_configuracao_falha_e_nao_aplica(tmp_path):
    d = _agente(tmp_path, None)
    d._handle_commands(None, [{"id": 9, "command": "cadence",
                               "params": {"capture_every": 600}}])
    assert d.capture_every == 3600
    assert d.outbox.relatos[0][1] is False


# ------------------------------------------------------------------------------
# Server queue, database and screen
# ------------------------------------------------------------------------------
def test_fila_aceita_o_comando_de_cadencia(tmp_path):
    from src.core.commands import CommandQueue
    fila = CommandQueue(str(tmp_path / "cmd.db"))
    assert fila.enqueue(UUID, "cadence", params={"capture_every": 600})


def test_banco_guarda_cadencia_zero_e_modo(tmp_path):
    from src.core.database import DatabaseManager
    db = DatabaseManager(db_path=str(tmp_path / "s.db"), max_snapshots=0)
    conn = db._get_conn()
    conn.execute("INSERT INTO agents (uuid, hostname, status) VALUES (?, ?, ?)",
                 (UUID, "lab", "ONLINE"))
    conn.commit()
    conn.close()
    db.update_agent_status(UUID, "ONLINE", capture_every=0, idle_mode=True)
    item = [a for a in db.get_fleet_status() if a["uuid"] == UUID][0]
    assert item["capture_every"] == 0 and item["idle_mode"] == 1


@pytest.mark.parametrize("cada, ocioso, texto", [
    (None, None, "n\u00e3o informada"),
    (600, False, "a cada ciclo"),
    (0, True, "s\u00f3 por pedido"),
    (600, True, "captura a cada 10m"),
])
def test_texto_da_cadencia(cada, ocioso, texto):
    from src.controllers.server_controller import texto_da_cadencia
    assert texto in texto_da_cadencia(cada, ocioso)


class _Comandos(object):
    def __init__(self):
        self.pedidos = []

    def enqueue(self, agent_uuid, command, params=None, requested_by=""):
        self.pedidos.append((agent_uuid, command, params))
        return 1


class _Db(object):
    def get_fleet_status(self):
        return [{"uuid": UUID, "hostname": "lab<b>", "capture_every": 900,
                 "idle_mode": 1}]

    def get_agents(self):
        return [{"uuid": UUID}, {"uuid": UUID2}, {"uuid": "<invalido>"}]


class _Ctl(object):
    def __init__(self):
        self.auth_enabled = False
        self.auth_hash = self.auth_user = ""
        self.logger = logging.getLogger("teste")
        self.commands = _Comandos()
        self.db = _Db()
        self.config = {"server": {}}


@pytest.fixture
def servidor():
    from src.controllers import server_controller as srv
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


def _pede(httpd, metodo, caminho, campos=None, origem="http://127.0.0.1:{porta}/"):
    porta = httpd.server_address[1]
    corpo = urllib.parse.urlencode(campos or {}).encode("utf-8")
    cab = {"Host": "127.0.0.1:%d" % porta,
           "Content-Type": "application/x-www-form-urlencoded",
           "Content-Length": str(len(corpo))}
    if origem:
        cab["Referer"] = origem.replace("{porta}", str(porta))
    c = http.client.HTTPConnection("127.0.0.1", porta, timeout=10)
    c.request(metodo, caminho, body=corpo if metodo == "POST" else None, headers=cab)
    r = c.getresponse()
    dados = r.read().decode("utf-8", "replace")
    c.close()
    return r.status, r.getheader("Location"), dados


def test_janela_mostra_o_valor_em_vigor_e_o_formulario(servidor):
    st, _l, html = _pede(servidor, "GET", "/cadencia/" + UUID)
    assert st == 200
    assert "captura a cada 15m" in html
    assert "action='/cmdcadencia/%s'" % UUID in html
    assert "value='900'" in html
    assert "lab&lt;b&gt;" in html and "lab<b>" not in html


def test_formulario_enfileira_para_o_agente(servidor):
    st, loc, _h = _pede(servidor, "POST", "/cmdcadencia/" + UUID,
                        {"capture_every": "600", "idle_mode": "1"})
    assert st == 302 and loc == "/?aviso=cadencia"
    assert servidor.controller.commands.pedidos == [
        (UUID, "cadence", {"capture_every": 600, "idle_mode": True})]


def test_formulario_para_todos_os_agentes(servidor):
    _pede(servidor, "POST", "/cmdcadencia/" + UUID,
          {"capture_every": "0", "idle_mode": "", "todos": "1"})
    alvos = [p[0] for p in servidor.controller.commands.pedidos]
    assert alvos == [UUID, UUID2]


def test_valor_invalido_nao_enfileira(servidor):
    st, loc, _h = _pede(servidor, "POST", "/cmdcadencia/" + UUID,
                        {"capture_every": "10"})
    assert loc == "/?aviso=cadencia_invalida"
    assert servidor.controller.commands.pedidos == []


def test_acao_de_cadencia_por_get_e_405(servidor):
    st, _l, _h = _pede(servidor, "GET", "/cmdcadencia/" + UUID)
    assert st == 405


def test_acao_de_cadencia_de_outra_origem_e_403(servidor):
    st, _l, _h = _pede(servidor, "POST", "/cmdcadencia/" + UUID,
                       {"capture_every": "600"}, origem="https://atacante.test/")
    assert st == 403
    assert servidor.controller.commands.pedidos == []
