# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_command_log.py
# DESCRIPTION: Auditable trail of the requests made to the agents.
#
# Observed on a deployed agent: three scenario requests were stuck in SENT without any outcome, because the agent was
# restarted after picking them up. From the interface there was no way to know whether the command had run, which is
# unacceptable in a tool that must answer "was this action run, when and by whom?".
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import io
import os
import time

import pytest

from src.core.commands import (CommandQueue, CMD_CHAOS_COLLECT, CMD_COLLECT,
                               ST_FAILED, ST_SENT)

FONTE_SERVIDOR = os.path.join("src", "controllers", "server_controller.py")


@pytest.fixture
def fila(tmp_path):
    return CommandQueue(str(tmp_path / "cmd.db"))


@pytest.fixture(scope="module")
def codigo_servidor():
    return io.open(FONTE_SERVIDOR, encoding="utf-8").read()


# ------------------------------------------------------------------------------
# A COMMAND THAT NEVER CAME BACK
# ------------------------------------------------------------------------------
def test_delivered_command_without_outcome_is_closed_as_failed(fila):
    """
    A request delivered and never reported must not stay "running" forever: that state matches nothing and hides the
    failure.
    """
    cid = fila.enqueue("agente-a", CMD_CHAOS_COLLECT)
    fila.take_for("agente-a")

    # Simulates the delivery having happened well before the tolerated limit.
    with fila._conn() as conn:
        conn.execute("UPDATE agent_commands SET delivered_at = ? WHERE id = ?",
                     (time.time() - 4000, cid))

    assert fila.expire_stuck(limite=1800) == 1

    registro = fila.list_for("agente-a")[0]
    assert registro["status"] == ST_FAILED
    assert registro["result"]
    assert registro["finished_at"]


def test_recent_delivery_is_left_alone(fila):
    """
    A legitimate capture takes time. Closing a just-delivered command would mark as failed exactly the work in
    progress.
    """
    fila.enqueue("agente-a", CMD_COLLECT)
    fila.take_for("agente-a")

    assert fila.expire_stuck(limite=1800) == 0
    assert fila.list_for("agente-a")[0]["status"] == ST_SENT


def test_reported_command_is_not_touched(fila):
    """Whoever already reported an outcome must not be rewritten by the sweep."""
    cid = fila.enqueue("agente-a", CMD_COLLECT)
    fila.take_for("agente-a")
    fila.report(cid, True, "captura 42 concluida")

    fila.expire_stuck(limite=0)

    registro = fila.list_for("agente-a")[0]
    assert registro["status"] == "DONE"
    assert registro["result"] == "captura 42 concluida"


# ------------------------------------------------------------------------------
# THE HISTORY MUST BE READABLE
# ------------------------------------------------------------------------------
def test_history_spans_every_agent(fila):
    """
    Without a filter, the log shows every host: the analyst wants to see what was requested in the environment, not
    open one
    host at a time.
    """
    fila.enqueue("agente-a", CMD_COLLECT, requested_by="1.2.3.4")
    fila.enqueue("agente-b", CMD_CHAOS_COLLECT, requested_by="1.2.3.4")

    agentes = set(r["agent_uuid"] for r in fila.list_for())
    assert agentes == {"agente-a", "agente-b"}


def test_history_keeps_the_four_timestamps(fila):
    """
    Request, delivery and end are distinct moments. Keeping all three is what allows telling "the agent took long to
    ask"
    from "the execution took long".
    """
    cid = fila.enqueue("agente-a", CMD_COLLECT, requested_by="analista")
    fila.take_for("agente-a")
    fila.report(cid, True, "ok")

    r = fila.list_for("agente-a")[0]
    assert r["created_at"] <= r["delivered_at"] <= r["finished_at"]
    assert r["requested_by"] == "analista"


def test_requester_is_recorded(fila):
    """A remote action without an identified author is not auditable."""
    fila.enqueue("agente-a", CMD_COLLECT, requested_by="192.168.56.1")
    assert fila.list_for()[0]["requested_by"] == "192.168.56.1"


# ------------------------------------------------------------------------------
# A TELA
# ------------------------------------------------------------------------------
def test_server_exposes_the_log_page(codigo_servidor):
    """The trail only helps if it can be queried without opening the database by hand."""
    assert "'/log'" in codigo_servidor
    assert "_serve_command_log" in codigo_servidor


def test_log_page_closes_stuck_commands_before_showing(codigo_servidor):
    """
    Opening the log is the natural moment to reconcile: showing an old SENT as if it were still running would
    reproduce
    exactly the original confusion.
    """
    assert "expire_stuck()" in codigo_servidor


def test_fleet_links_to_the_log(codigo_servidor):
    """
    A record nobody finds does not do the job of a record.

    The link is no longer written by hand on each screen and now comes from the single navigation bar (`_NAVEGACAO`),
    which
    is now what must contain the route.
    """
    assert '"/log"' in codigo_servidor
    assert "_barra_navegacao" in codigo_servidor
