# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_command_idempotency.py
# DESCRIPTION: Reliable command delivery, without losing and without repeating.
#
# Delivery has two possible forms and each alone is bad. "At most once" loses the request when the agent dies right
# after
# receiving it. "At least once" never loses, but a lost confirmation makes the same command run twice, which for an
# action
# that CHANGES the inspected host is unacceptable.
#
# The solution does not pick one of the two: the server redelivers until it knows the outcome, and the agent records
# what
# it already ran, so that a redelivery is reconfirmed and never repeated.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import time

import pytest

from src.core.commands import (CommandQueue, RETRY_AFTER, CMD_CHAOS_COLLECT,
                               CMD_COLLECT)
from src.core.executed import ExecutionLedger


@pytest.fixture
def fila(tmp_path):
    return CommandQueue(str(tmp_path / "cmd.db"))


@pytest.fixture
def registro(tmp_path):
    return ExecutionLedger(str(tmp_path / "agent.db"))


def _envelhecer_entrega(fila, cid, segundos):
    with fila._conn() as conn:
        conn.execute("UPDATE agent_commands SET delivered_at = ? WHERE id = ?",
                     (time.time() - segundos, cid))


# ------------------------------------------------------------------------------
# THE SERVER DOES NOT GIVE UP
# ------------------------------------------------------------------------------
def test_command_without_outcome_is_delivered_again(fila):
    """
    That was the hole: the agent received, died and the request vanished without anyone knowing whether it had run.
    """
    cid = fila.enqueue("agente-a", CMD_COLLECT)
    assert len(fila.take_for("agente-a")) == 1

    _envelhecer_entrega(fila, cid, RETRY_AFTER + 60)
    assert [c["id"] for c in fila.take_for("agente-a")] == [cid]


def test_a_command_in_progress_is_not_delivered_again(fila):
    """
    The test scenario runs for 300s. Redelivering during execution would create exactly the duplication we want to
    avoid.
    """
    cid = fila.enqueue("agente-a", CMD_CHAOS_COLLECT)
    fila.take_for("agente-a")

    _envelhecer_entrega(fila, cid, 60)
    assert fila.take_for("agente-a") == []


def test_retry_window_covers_the_longest_action():
    """
    If the window were shorter than the longest action, the server would redeliver every test scenario before it
    finished.
    """
    assert RETRY_AFTER > 300


def test_a_reported_command_is_never_delivered_again(fila):
    """Knowing the outcome closes the matter."""
    cid = fila.enqueue("agente-a", CMD_COLLECT)
    fila.take_for("agente-a")
    fila.report(cid, True, "ok")

    _envelhecer_entrega(fila, cid, RETRY_AFTER + 60)
    assert fila.take_for("agente-a") == []


# ------------------------------------------------------------------------------
# THE AGENT DOES NOT REPEAT
# ------------------------------------------------------------------------------
def test_unknown_command_is_allowed_to_run(registro):
    assert registro.already_done(1) is None


def test_an_executed_command_is_recognized(registro):
    registro.remember(1, CMD_CHAOS_COLLECT, "cenario plantado")
    assert registro.already_done(1) == "cenario plantado"


def test_the_original_outcome_is_replayed(registro):
    """
    Reconfirming with the actual result of the first run is more honest than answering something generic about a run
    that
    was not repeated.
    """
    registro.remember(7, CMD_COLLECT, "captura de 20s concluida")
    assert registro.already_done(7) == "captura de 20s concluida"


def test_the_ledger_survives_an_agent_restart(tmp_path):
    """
    The memory must be on disk: kept only in RAM, it would die with the agent, and it is precisely the agent's death
    that
    motivates the redelivery.
    """
    caminho = str(tmp_path / "agent.db")
    ExecutionLedger(caminho).remember(3, CMD_COLLECT, "feito")

    assert ExecutionLedger(caminho).already_done(3) == "feito"


def test_old_entries_do_not_accumulate_forever(tmp_path):
    """Once the redelivery window has passed, keeping the record only makes the table grow."""
    registro = ExecutionLedger(str(tmp_path / "a.db"), retencao=0)
    registro.remember(1, CMD_COLLECT, "antigo")
    registro.remember(2, CMD_COLLECT, "novo")

    assert registro.already_done(1) is None


def test_an_unreadable_ledger_lets_the_command_run(tmp_path, monkeypatch):
    """
    If the record itself is inaccessible, running is the less bad choice: losing a request is worse than the remote
    possibility of repeating it.
    """
    registro = ExecutionLedger(str(tmp_path / "a.db"))

    def _explode():
        raise IOError("banco indisponivel")
    monkeypatch.setattr(registro, "_conn", _explode)

    assert registro.already_done(1) is None


# ------------------------------------------------------------------------------
# THE LINK BETWEEN THE TWO
# ------------------------------------------------------------------------------
def test_agent_checks_the_ledger_before_executing():
    import io
    import os
    fonte = io.open(os.path.join("src", "controllers", "daemon_controller.py"),
                    encoding="utf-8").read()
    bloco = fonte.split("def _handle_commands")[1].split("def _concluir")[0]
    assert "already_done" in bloco
    assert "continue" in bloco


def test_agent_records_before_reporting():
    """
    Recording after reporting would leave open exactly the window this mechanism exists to close: lost confirmation,
    redelivery, double execution.
    """
    import io
    import os
    fonte = io.open(os.path.join("src", "controllers", "daemon_controller.py"),
                    encoding="utf-8").read()
    bloco = fonte.split("def _concluir")[1].split("def _run_chaos")[0]
    assert bloco.index("remember") < bloco.index("report_command")


# ------------------------------------------------------------------------------
# A RESTART THAT ACTUALLY RESTARTS
# ------------------------------------------------------------------------------
def test_restart_reexecutes_instead_of_just_stopping():
    """
    Observed on a deployed agent: the lab agent "died". It did not die, it obeyed a restart request and exited, on the
    premise that a supervisor would bring it back. Outside systemd, and the whole lab runs that way, the host simply
    went
    without collection until it showed as offline minutes later.

    Replacing the process's own image covers both cases and leaves no path in which the request ends with the host
    uncovered.
    """
    import io
    import os
    fonte = io.open(os.path.join("src", "controllers", "daemon_controller.py"),
                    encoding="utf-8").read()
    assert "_reiniciar_processo" in fonte
    assert "os.execv" in fonte


def test_a_failed_restart_is_reported_as_loss_of_collection():
    """
    If not even the re-execution works, the operator needs to know that host stopped being collected, and not find out
    later through the silence.
    """
    import io
    import os
    fonte = io.open(os.path.join("src", "controllers", "daemon_controller.py"),
                    encoding="utf-8").read()
    bloco = fonte.split("def _reiniciar_processo")[1].split("def _run_chaos")[0]
    assert "critical" in bloco
    assert "no longer being collected" in bloco


def test_the_agent_purge_does_not_violate_the_schema(tmp_path):
    """
    The same mistake made in the ingestion queue, repeated in the agent: writing NULL into a NOT NULL column. It
    failed every
    cycle silently, so the local database was NEVER released, which is exactly the problem the function exists to
    solve.
    """
    import io
    import os
    fonte = io.open(os.path.join("src", "core", "database.py"),
                    encoding="utf-8").read()
    bloco = fonte.split("def purge_confirmed")[1].split("def digests_present")[0]
    assert "json_blob = NULL" not in bloco
    # Since 2026-11-20 the marker is the TOMBSTONE constant, the same as retention's.
    assert "TOMBSTONE" in bloco
    from src.core.database import TOMBSTONE
    assert "_purged" in TOMBSTONE
