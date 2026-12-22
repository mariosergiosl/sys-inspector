# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_entrega_separada_da_captura.py
# DESCRIPTION: A slow server does not delay the captures, and a backlog leaves at once.
#
# WHY: In the night of 2026-12-11, a server that accepted the connection and did not answer doubled the capture cycle
#      of the agent (37 to 75 seconds) and captures waited up to 2 hours: delivery and capture shared one loop, and
#      after each failure only one batch of 10 left per cycle.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import logging
import threading
import time

import pytest

pytest.importorskip("pwd")
pytest.importorskip("bcc")

from src.controllers import daemon_controller as mod  # noqa: E402
from src.core import heartbeat as hb  # noqa: E402
from tests.test_captura_nao_entregue import (  # noqa: E402
    _agente, _caixa, _capturar, _Servidor)


class _Caixa(object):
    """Outbox in memory; 'lenta' is how long each delivery takes."""

    enabled = True

    def __init__(self, lenta=0.0, comandos=()):
        self.lenta, self.comandos, self._next_attempt = lenta, list(comandos), 0.0
        self.heartbeat = self.ajustes_recebidos = None
        self.conversas = 0

    def deliver_once(self):
        self.conversas += 1
        time.sleep(self.lenta)
        return 0

    def check_in(self):
        c, self.comandos = self.comandos, []
        return c


def _controlador(caixa, intervalo=0.05):
    d = mod.DaemonController.__new__(mod.DaemonController)
    d.run_once, d.agent_uuid, d.config = False, "a", {}
    d.shutdown_event = threading.Event()
    d.interval, d.capture_duration = intervalo, 0
    d.logger = logging.getLogger("teste")
    d.idle_mode, d.capture_every, d._ultima_captura = False, 0, None
    d.outbox, d.capturas, d.executados = caixa, [], []
    d.collect_and_store = lambda engine, ciclo: d.capturas.append(ciclo)
    d.reload_config_if_changed = lambda: None
    d._handle_commands = lambda engine, cmds: d.executados.extend(
        (c, threading.current_thread().name) for c in cmds)
    return d


@pytest.fixture
def rodar(monkeypatch):
    """Runs the loop of the agent for some seconds and stops it."""
    monkeypatch.setattr(mod, "SysInspectorEngine", lambda cfg: object())
    monkeypatch.setattr(mod, "ESPERA_DA_ENTREGA_NA_PARADA", 0.1, raising=False)

    def _rodar(d, segundos):
        laco = threading.Thread(target=d.run, name="laco", daemon=True)
        laco.start()
        time.sleep(segundos)
        d.shutdown_event.set()
        laco.join(5)
        assert not laco.is_alive()
    return _rodar


def test_servidor_lento_nao_atrasa_a_captura(rodar):
    """FAILS on 2.0.3: one capture in the whole period."""
    d = _controlador(_Caixa(lenta=20))
    rodar(d, 2)
    assert len(d.capturas) >= 10


def test_comando_roda_no_laco_uma_vez_e_sem_captura_a_mais(rodar):
    d = _controlador(_Caixa(comandos=["c1"]), intervalo=30)
    rodar(d, 2.5)
    assert d.executados == [("c1", "laco")]
    assert d.capturas == [1]


def test_nova_tentativa_nao_espera_o_ciclo(rodar):
    """The wait after a failure ends in the middle of a long pause: it tries then."""
    caixa = _Caixa()
    caixa._next_attempt = time.time() + 1
    d = _controlador(caixa, intervalo=30)
    rodar(d, 2.5)
    assert caixa.conversas >= 2


def test_acumulado_de_100_capturas_sai_numa_conversa(tmp_path, monkeypatch):
    """FAILS on 2.0.3: ten per cycle."""
    db, servidor = _agente(tmp_path), _Servidor(tmp_path)
    _capturar(db, 100)
    d = _controlador(_caixa(db, servidor, monkeypatch))
    d._thread_da_entrega = None
    d._comandos_recebidos, d._acorda = [], threading.Event()
    d._conversar_com_o_servidor(d.outbox)
    assert len(servidor.recebidos) == 100
    assert db.resumo_da_fila()["pendentes"] == 0


def test_mudanca_medida_durante_o_envio_nao_se_perde(tmp_path):
    """The main loop measures while the previous heartbeat travels."""
    alvo = tmp_path / "alvo"
    alvo.write_text("a")
    d = _controlador(_Caixa())
    d.config = {"daemon": {}}
    d.heartbeat_ligado, d.tripwires = True, hb.Tripwires([str(alvo)])
    d.gatilhos_vitais, d.estado = hb.GatilhosDosVitais(), hb.EstadoDoAgente(str(tmp_path))
    d._boot_avaliado, d._mudancas_nao_entregues, d.db = False, [], None
    d._preparar_heartbeat()
    alvo.unlink()
    d._medir_heartbeat()
    d.outbox.heartbeat = None  # the first one was delivered
    d._depois_do_checkin()
    d._montar_heartbeat(d.outbox)
    assert [m["mudanca"] for m in d.outbox.heartbeat["alarmes"]] == ["sumiu"]
    assert "alarmes_base" not in d.outbox.heartbeat
    d.outbox.heartbeat = None
    d._depois_do_checkin()
    d._montar_heartbeat(d.outbox)
    assert d.outbox.heartbeat is None  # nothing new: nothing to repeat


def test_uma_conversa_por_vez(tmp_path, monkeypatch):
    """A command delivering its capture waits for the delivery thread, instead of sending the same ones."""
    db, servidor = _agente(tmp_path), _Servidor(tmp_path)
    _capturar(db, 5)
    caixa = _caixa(db, servidor, monkeypatch)
    original = caixa._post
    caixa._post = lambda caminho, corpo: (time.sleep(0.05), original(caminho, corpo))[1]
    duas = [threading.Thread(target=caixa.deliver_once) for _ in range(2)]
    [f.start() for f in duas]
    [f.join(10) for f in duas]
    assert len(servidor.recebidos) == 5


@pytest.mark.parametrize("saude,texto,classe", [
    (None, "nao informado", "saude-fraco"),
    ({"fila_pendente": 0}, "nao informado", "saude-fraco"),
    ({"fila_pendente": 0, "atraso_da_entrega": 0, "capturas_perdidas": 0}, "em dia", "saude-estado ok"),
    ({"fila_pendente": 40, "atraso_da_entrega": 7200, "capturas_perdidas": 0}, "na fila: 40", "saude-estado mudo"),
    ({"fila_pendente": 0, "atraso_da_entrega": 0, "capturas_perdidas": 3}, "perdidas antes da entrega: 3",
     "saude-estado mudo")])
def test_a_tela_saude_mostra_a_entrega(monkeypatch, saude, texto, classe):
    from src.controllers import server_controller
    monkeypatch.setattr(server_controller, "t", lambda s: s)
    saida = server_controller.entrega_do_agente({"saude": saude} if saude else None)
    assert texto in saida[0] and saida[2] == classe
