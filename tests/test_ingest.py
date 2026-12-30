# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_ingest.py
# DESCRIPTION: Tests the server ingestion queue.
#
# SINGLE MECHANISM: a capture coming from the network and one produced on the machine itself follow the same path, enter
# the queue and are drained by the same processor. Server and live share the queueing, priority and deduplication rule.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import tempfile

import pytest

from src.core.database import DatabaseManager
from src.core.ingest import (IngestQueue, process_batch, PRIORITY_DEFAULT)


@pytest.fixture
def env():
    d = tempfile.mkdtemp()
    path = os.path.join(d, "server.db")
    return IngestQueue(path), DatabaseManager(db_path=path)


def _payload(digest="d1", critical=0):
    return {"bundle": {"cipher": "x"},
            "metrics": {"score": 10, "cpu": 1, "mem": 2, "pids": 3},
            "custody": {"digest": digest, "previous_digest": "0" * 64},
            "findings_summary": {"Critical": critical}}


# ------------------------------------------------------------------------------
# Entrada
# ------------------------------------------------------------------------------
def test_capture_is_accepted(env):
    """A delivered capture enters the queue."""
    queue, _ = env
    assert queue.enqueue("agent-a", _payload()) == "received"
    assert queue.stats()["pending"] == 1


def test_resent_capture_is_not_duplicated(env):
    """
    A resend after a lost acknowledgment must not become two pieces of evidence. The identity is the custody digest.
    """
    queue, _ = env
    assert queue.enqueue("agent-a", _payload("mesmo")) == "received"
    assert queue.enqueue("agent-a", _payload("mesmo")) == "duplicate"
    assert queue.stats()["pending"] == 1


def test_captures_without_digest_still_enter(env):
    """A capture without custody (old agent) is accepted instead of refused."""
    queue, _ = env
    assert queue.enqueue("a", {"bundle": {}}) == "received"


def test_local_and_remote_share_the_queue(env):
    """
    The mechanism is the same for local collection and for the remote agent: both origins coexist in the same queue.
    """
    queue, _ = env
    queue.enqueue("local", _payload("d-local"), origin="local")
    queue.enqueue("remoto", _payload("d-remoto"), origin="remote")
    origens = {i["origin"] for i in queue.next_batch()}
    assert origens == {"local", "remote"}


# ------------------------------------------------------------------------------
# Prioridade
# ------------------------------------------------------------------------------
def test_default_priority(env):
    """Without configuration, every agent enters with the default priority."""
    queue, _ = env
    assert queue.get_priority("novo") == PRIORITY_DEFAULT


def test_priority_changes_the_order(env):
    """
    Practical case: the host under investigation jumps the queue without collection from the other hosts having to
    stop.
    """
    queue, _ = env
    queue.enqueue("comum", _payload("d1"))
    queue.set_priority("urgente", 1)
    queue.enqueue("urgente", _payload("d2"))
    assert queue.next_batch()[0]["agent_uuid"] == "urgente"


def test_priority_change_reorders_what_is_already_waiting(env):
    """
    Changing the priority must apply to what is ALREADY in the queue; otherwise promoting an agent would only affect
    the next
    captures.
    """
    queue, _ = env
    queue.enqueue("comum", _payload("d1"))
    queue.enqueue("alvo", _payload("d2"))
    queue.set_priority("alvo", 1)
    assert queue.next_batch()[0]["agent_uuid"] == "alvo"


# ------------------------------------------------------------------------------
# Slot grant
# ------------------------------------------------------------------------------
def test_server_grants_slots(env):
    """The server answers how many captures it accepts."""
    queue, _ = env
    answer = queue.grant_slots("a", pending=5)
    assert answer["granted"] is True
    assert answer["slots"] >= 1


def test_slots_never_exceed_what_the_agent_has(env):
    """There is no point granting more slots than the agent has to send."""
    queue, _ = env
    assert queue.grant_slots("a", pending=2)["slots"] <= 2


def test_vagas_acompanham_a_folga_da_fila(env):
    """
    [F-073] With 30 hosts waiting and the queue almost empty, a host with 8 captures
    kept from a server stop delivers them; until 2026-12-22 it got 1 slot per cycle.
    """
    queue, _ = env
    for i in range(30):
        queue.enqueue("host-%d" % i, _payload("d%d" % i))
    assert queue.grant_slots("returning", pending=8)["slots"] >= 5
    for i in range(30, queue.max_slots * 20 - 1):
        queue.enqueue("host-%d" % (i % 30), _payload("d%d" % i))
    # Queue almost full: one at a time, and nobody stays stuck.
    assert queue.grant_slots("returning", pending=8)["slots"] == 1


def test_server_asks_to_wait_when_overloaded(env):
    """
    With the queue very full the server asks to wait, instead of accepting without limit and piling up until it falls.
    """
    queue, _ = env
    for i in range(queue.max_slots * 20 + 1):
        queue.enqueue("a", _payload("d%d" % i))
    answer = queue.grant_slots("a", pending=1)
    assert answer["granted"] is False
    # [F-682] Only the host that filled it waits. With one capture of each host, everybody does.
    assert queue.grant_slots("b", pending=1)["granted"] is True
    for i in range(queue.max_slots * 20):
        queue.enqueue("cheio-%d" % i, _payload("c%d" % i))
    # A full queue drains in seconds, and the agents do not come back all together.
    esperas = {queue.grant_slots("host-%d" % n, pending=1)["retry_after"] for n in range(60)}
    assert min(esperas) >= 15 and max(esperas) <= 30 and len(esperas) > 8


# ------------------------------------------------------------------------------
# Processamento
# ------------------------------------------------------------------------------
def test_queue_is_drained_into_storage(env):
    """The capture leaves the queue and becomes stored evidence."""
    queue, db = env
    queue.enqueue("agent-a", _payload(critical=2))
    assert process_batch(queue, db) == 1
    assert queue.stats()["pending"] == 0
    assert queue.stats()["done"] == 1


def test_processed_capture_feeds_the_fleet_view(env):
    """After processing, the capture feeds the triage of the hosts with the counts that came from the agent."""
    queue, db = env
    queue.enqueue("agent-a", _payload(critical=3))
    process_batch(queue, db)
    fleet = {i["uuid"]: i for i in db.get_fleet_status()}
    assert fleet["agent-a"]["findings"]["Critical"] == 3
    assert fleet["agent-a"]["alert_score"] == 10


def test_custody_survives_the_transport(env):
    """The digest reaches the server, allowing the agent chain to be verified."""
    queue, db = env
    queue.enqueue("agent-a", _payload("digest-do-agente"))
    process_batch(queue, db)
    assert db.get_last_digest("agent-a") == "digest-do-agente"


def test_empty_queue_processes_nothing(env):
    """An empty queue generates neither work nor error."""
    queue, db = env
    assert process_batch(queue, db) == 0


def test_stats_report_pending_per_agent(env):
    """The queue panel needs to know who is waiting and how much."""
    queue, _ = env
    queue.enqueue("a", _payload("d1"))
    queue.enqueue("a", _payload("d2"))
    queue.enqueue("b", _payload("d3"))
    por_agente = queue.stats()["by_agent"]
    assert por_agente["a"]["pending"] == 2
    assert por_agente["b"]["pending"] == 1
