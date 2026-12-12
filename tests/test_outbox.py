# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_outbox.py
# DESCRIPTION: Tests the transport from the agent to the server.
#
# The rule that holds everything up: a capture is only marked as sent when the server confirms. A lost acknowledgment
# causes a resend (and the server deduplicates by the digest); the opposite would lose evidence, which is the only
# unacceptable error here.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import tempfile


from src.core.database import DatabaseManager
from src.core.outbox import Outbox


def _db():
    d = tempfile.mkdtemp()
    return DatabaseManager(db_path=os.path.join(d, "outbox.db"))


def _config(**kw):
    daemon = {"server_ip": "10.0.0.1", "server_port": 8080,
              "auth_token": "segredo", "use_tls": False}
    daemon.update(kw)
    return {"daemon": daemon}


class _FakeServer(object):
    """Simulated server, to exercise the transport without a network."""

    def __init__(self, slots=10, granted=True, status="received", fail=False):
        self.slots = slots
        self.granted = granted
        self.status = status
        self.fail = fail
        self.ingested = []
        self.slot_requests = []

    def post(self, path, payload):
        if self.fail:
            raise IOError("connection refused")
        if path.endswith("/queue/request"):
            self.slot_requests.append(payload)
            return {"granted": self.granted, "slots": self.slots,
                    "retry_after": 30}
        self.ingested.append(payload)
        return {"status": self.status}


def _outbox(db, server, **cfg):
    box = Outbox(db, _config(**cfg))
    box._post = server.post
    return box


def _queue(db, count=3):
    for i in range(count):
        db.insert_snapshot({"n": i}, agent_uuid=db.agent_id,
                           metrics={"score": i},
                           custody={"digest": "d%d" % i},
                           findings_summary={"Critical": i})


# ------------------------------------------------------------------------------
# Ativacao
# ------------------------------------------------------------------------------
def test_disabled_without_configuration():
    """Without a configured destination the agent stays purely local."""
    assert Outbox(_db(), {"daemon": {}}).enabled is False


def test_placeholder_token_does_not_enable_delivery():
    """
    The example value of the configuration file must not be confused with an actual configuration, otherwise the agent
    would
    try to send to a fictitious destination.
    """
    box = Outbox(_db(), _config(auth_token="CHANGE_ME"))
    assert box.enabled is False


def test_enabled_with_destination_and_token():
    """With destination and token, delivery is active."""
    assert Outbox(_db(), _config()).enabled is True


def test_disabled_outbox_delivers_nothing():
    """Desativado, nem sequer consulta a fila local."""
    db = _db()
    _queue(db)
    assert Outbox(db, {"daemon": {}}).deliver_once() == 0


# ------------------------------------------------------------------------------
# Entrega
# ------------------------------------------------------------------------------
def test_pending_captures_are_delivered_and_marked():
    """The captures are delivered and leave the local queue."""
    db = _db()
    _queue(db, 3)
    server = _FakeServer()
    assert _outbox(db, server).deliver_once() == 3
    assert len(server.ingested) == 3
    assert db.get_pending_snapshots() == []


def test_delivery_carries_what_the_fleet_view_needs():
    """
    The upload carries metrics, custody and findings summary: without them the server cannot build the triage without
    decrypting.
    """
    db = _db()
    _queue(db, 1)
    server = _FakeServer()
    _outbox(db, server).deliver_once()
    sent = server.ingested[0]
    for field in ("agent_uuid", "bundle", "metrics", "custody", "findings_summary"):
        assert field in sent, field
    assert sent["custody"]["digest"] == "d0"


def test_nothing_to_send_is_not_an_error():
    """An empty queue simply generates no traffic."""
    server = _FakeServer()
    assert _outbox(_db(), server).deliver_once() == 0
    assert server.ingested == []


# ------------------------------------------------------------------------------
# Flow control by the server
# ------------------------------------------------------------------------------
def test_agent_asks_the_server_before_sending():
    """
    Whoever controls the queue is the server: the agent asks for a slot before dumping the backlog, which keeps all
    the hosts
    together from drowning it after an outage.
    """
    db = _db()
    _queue(db, 5)
    server = _FakeServer()
    _outbox(db, server).deliver_once()
    assert server.slot_requests
    assert server.slot_requests[0]["pending"] == 5


def test_server_can_limit_how_much_is_accepted():
    """Granting 2 slots, only 2 captures are sent."""
    db = _db()
    _queue(db, 5)
    server = _FakeServer(slots=2)
    assert _outbox(db, server).deliver_once() == 2
    assert len(db.get_pending_snapshots()) == 3


def test_server_can_ask_the_agent_to_wait():
    """A denied slot sends nothing and is not treated as a failure."""
    db = _db()
    _queue(db, 3)
    server = _FakeServer(granted=False)
    box = _outbox(db, server)
    assert box.deliver_once() == 0
    assert server.ingested == []
    assert box._failures == 0


# ------------------------------------------------------------------------------
# Failure and retry
# ------------------------------------------------------------------------------
def test_captures_survive_a_server_outage():
    """
    A server that is down does not lose a capture: it stays pending and will be resent. It is the central point of
    store-and-forward.
    """
    db = _db()
    _queue(db, 3)
    box = _outbox(db, _FakeServer(fail=True))
    assert box.deliver_once() == 0
    assert len(db.get_pending_snapshots()) == 3


def test_backoff_grows_after_repeated_failures():
    """Consecutive failures space out the attempts instead of repeating at the same cadence."""
    db = _db()
    _queue(db, 1)
    box = _outbox(db, _FakeServer(fail=True))
    box.deliver_once()
    primeiro = box._next_attempt
    box._next_attempt = 0  # releases to try again
    box.deliver_once()
    assert box._failures == 2
    assert box._next_attempt > primeiro


def test_backoff_blocks_immediate_retry():
    """During backoff the agent does not insist."""
    db = _db()
    _queue(db, 1)
    server = _FakeServer(fail=True)
    box = _outbox(db, server)
    box.deliver_once()
    box._post = _FakeServer().post  # the server would be back, but it is still waiting
    assert box.deliver_once() == 0


def test_rejected_capture_stays_in_the_queue():
    """If the server refuses, the capture stays pending for analysis."""
    db = _db()
    _queue(db, 2)
    assert _outbox(db, _FakeServer(status="rejected")).deliver_once() == 0
    assert len(db.get_pending_snapshots()) == 2


def test_duplicate_is_treated_as_delivered():
    """
    If the server already has the capture, insisting forever would be worse than accepting the acknowledgment: the
    evidence
    has already reached its destination.
    """
    db = _db()
    _queue(db, 2)
    assert _outbox(db, _FakeServer(status="duplicate")).deliver_once() == 2
    assert db.get_pending_snapshots() == []


# ------------------------------------------------------------------------------
# ENCRYPTED TRANSPORT BY DEFAULT (2026-08-20)
# ------------------------------------------------------------------------------
# The previous default derived the transport from the PORT NUMBER (`use_tls = server_port == 443`). A server on 8080,
# which is the common case in a lab and on an internal network, made the agent talk in clear text without warning. What
# travels on that connection is the whole capture plus the `Authorization: Bearer <token>` header.
#
# These tests fix the inversion: encrypting is the default, on any port, and giving it up must be REQUESTED and is
# logged.
# ------------------------------------------------------------------------------
def _cfg_agente(**extra):
    daemon = {"server_ip": "10.1.1.1", "auth_token": "segredo"}
    daemon.update(extra)
    return {"daemon": daemon}


def test_o_agente_so_fala_https_em_qualquer_porta():
    """
    The port is an operational choice; encrypting is not (D-033).

    The previous default derived the transport from the PORT NUMBER (`use_tls = server_port == 443`). A server on
    8080, which
    is the common case in a lab and on an internal network, made the agent talk in clear text without warning anyone,
    taking
    along the capture and the `Authorization: Bearer <token>` header.
    """
    for porta in (8080, 9000, 443, 12345):
        ob = Outbox(_db(), _cfg_agente(server_port=porta))
        assert ob._base_url().startswith("https://"), porta


def test_nao_existe_chave_para_pedir_texto_claro():
    """
    The option was not inverted, it was removed. As long as a key able to turn encryption off exists, the wrong
    configuration exists, the copy and paste of an old example, and the "only on this network, only for today" that
    becomes
    permanent.
    """
    ob = Outbox(_db(), _cfg_agente(server_port=8080, use_tls=False))
    assert ob._base_url().startswith("https://"), (
        'use_tls had an effect again: clear text came back')
    assert not hasattr(ob, "use_tls")


def test_desligar_a_verificacao_continua_possivel_e_fica_registrado(caplog):
    """
    Verifying the certificate is something else, and it is still a choice: it depends on infrastructure (a CA that
    signs the
    certificate) that not every environment has.

    Turning it off protects against passive eavesdropping and NOT against an active interceptor, and that difference
    changes
    how much the report of that agent is worth; that is why it goes to the log, and does not stay only in the
    configuration
    file.
    """
    import logging
    with caplog.at_level(logging.WARNING):
        ob = Outbox(_db(), _cfg_agente(server_port=8443, verify_tls=False))
    assert ob._base_url().startswith("https://")   # a cifra permanece
    texto = " ".join(r.getMessage() for r in caplog.records)
    assert "interceptador" in texto


def test_agente_sem_servidor_nao_reclama_de_transporte(caplog):
    """
    Without a configured destination there is no transport, and a warning there would be noise in the one-off use case
    (--once), which is exactly the one that sends nothing.
    """
    import logging
    with caplog.at_level(logging.WARNING):
        ob = Outbox(_db(), {"daemon": {}})
    assert ob.enabled is False
    assert not [r for r in caplog.records if "OUTBOX" in r.getMessage()]


def test_o_config_do_produto_nao_oferece_transporte_em_claro():
    """
    The FACTORY default matters more than the capability: whoever installs and touches nothing must end up encrypted,
    without
    depending on reading documentation.
    """
    import io as _io
    texto = _io.open("conf/config.yaml", encoding="utf-8").read()
    assert "tls_enabled" not in texto, (
        'a transport key exists again in the factory config')
    assert "http://" not in texto
