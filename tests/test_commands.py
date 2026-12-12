# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_commands.py
# DESCRIPTION: Command queue from the analyst to the agent.
#
# TRAFFIC DIRECTION: the server never opens a connection to the agent. The agent asks and writes. The inspected host
# exposes no port or listening service, which avoids adding attack surface precisely on the machine under investigation
# and works behind NAT or a restrictive firewall.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import time
import tempfile

import pytest

from src.core.commands import (CommandQueue, CMD_COLLECT, CMD_CHAOS_COLLECT,
                               CMD_RESTART, ST_PENDING, ST_SENT, ST_DONE,
                               ST_FAILED)


@pytest.fixture
def fila():
    d = tempfile.mkdtemp()
    return CommandQueue(os.path.join(d, "cmd.db"))


def test_queued_command_waits_for_the_agent(fila):
    """The request stays waiting; nothing is run remotely by the server."""
    fila.enqueue("a1", CMD_COLLECT, requested_by="dashboard")
    assert fila.pending_count("a1") == 1


def test_agent_receives_only_its_own_commands(fila):
    """An agent never receives an order meant for another."""
    fila.enqueue("a1", CMD_COLLECT)
    fila.enqueue("a2", CMD_RESTART)
    recebidos = fila.take_for("a1")
    assert len(recebidos) == 1
    assert recebidos[0]["command"] == CMD_COLLECT


def test_command_is_delivered_once(fila):
    """
    Delivered once: if the agent asks again, it does not repeat the action. A duplicated collection would be waste; a
    duplicated restart, damage.
    """
    fila.enqueue("a1", CMD_COLLECT)
    assert len(fila.take_for("a1")) == 1
    assert fila.take_for("a1") == []


def test_only_known_commands_are_accepted(fila):
    """Closed list: the server does not have the agent run arbitrary text, even if the interface is compromised."""
    for proibido in ("rm -rf /", "shell", "exec", ""):
        with pytest.raises(ValueError):
            fila.enqueue("a1", proibido)


def test_all_supported_actions_are_accepted(fila):
    """As tres acoes previstas funcionam."""
    for acao in (CMD_COLLECT, CMD_CHAOS_COLLECT, CMD_RESTART):
        assert fila.enqueue("a1", acao)


def test_expired_command_is_not_delivered():
    """A forgotten request must not run long afterwards, when the reason that generated it has passed."""
    d = tempfile.mkdtemp()
    curta = CommandQueue(os.path.join(d, "c.db"), ttl=0)
    curta.enqueue("a1", CMD_COLLECT)
    time.sleep(0.01)
    assert curta.take_for("a1") == []
    assert curta.list_for("a1")[0]["status"] == ST_FAILED


def test_outcome_is_recorded(fila):
    """The outcome closes the trail: who requested, when it arrived, what happened."""
    ident = fila.enqueue("a1", CMD_COLLECT, requested_by="mario")
    fila.take_for("a1")
    fila.report(ident, True, "capture collected")
    registro = fila.list_for("a1")[0]
    assert registro["status"] == ST_DONE
    assert registro["result"] == "capture collected"
    assert registro["requested_by"] == "mario"
    assert registro["delivered_at"] and registro["finished_at"]


def test_failure_is_recorded_too(fila):
    """Failure is recorded too, with the reason."""
    ident = fila.enqueue("a1", CMD_CHAOS_COLLECT)
    fila.take_for("a1")
    fila.report(ident, False, "chaos_maker.sh not installed")
    assert fila.list_for("a1")[0]["status"] == ST_FAILED


def test_state_moves_pending_to_sent(fila):
    """The state follows the delivery, so the panel shows what is pending."""
    fila.enqueue("a1", CMD_COLLECT)
    assert fila.list_for("a1")[0]["status"] == ST_PENDING
    fila.take_for("a1")
    assert fila.list_for("a1")[0]["status"] == ST_SENT


def test_pending_count_ignores_delivered(fila):
    """The panel counter reflects what is still waiting for the agent to ask."""
    fila.enqueue("a1", CMD_COLLECT)
    fila.enqueue("a1", CMD_RESTART)
    assert fila.pending_count("a1") == 2
    fila.take_for("a1")
    assert fila.pending_count("a1") == 0
