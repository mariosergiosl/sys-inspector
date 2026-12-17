# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_command_recovery.py
# DESCRIPTION: RECOVERY controls of the command queue: cancel a request and clear an agent's queue.
#
# WHY: In the clogged queue incident the operator was stuck: there was no way to see, cancel or clear from the
#      interface,
# and the only way out was to touch the database from outside. The goal of these controls is for the operator to
# DIAGNOSE and RECOVER from the screen itself.
#
# The rule that separates safe from dangerous: cancel acts only on what is WAITING. A request already delivered is with
# the agent, and the server has no way to undo it; saying it was cancelled would be the screen lying about what will
# happen on the host.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import tempfile

import pytest

from src.core.commands import (CommandQueue, CMD_COLLECT, CMD_CHAOS_COLLECT,
                               CMD_RESTART, ST_CANCELLED, ST_SENT)


@pytest.fixture
def fila():
    d = tempfile.mkdtemp()
    return CommandQueue(os.path.join(d, "cmd.db"))


def _status(fila, ident):
    return {r["id"]: r["status"] for r in fila.list_for()}.get(ident)


# ------------------------------------------------------------------------------
# Cancel a request
# ------------------------------------------------------------------------------
def test_pending_command_can_be_cancelled(fila):
    """What is still waiting can be cancelled, and leaves the count."""
    ident = fila.enqueue("a1", CMD_CHAOS_COLLECT)
    assert fila.cancel(ident, requested_by="mario") is True
    assert fila.pending_count("a1") == 0
    assert _status(fila, ident) == ST_CANCELLED


def test_cancelled_command_is_never_delivered(fila):
    """Cancelled does not reach the agent."""
    ident = fila.enqueue("a1", CMD_CHAOS_COLLECT)
    fila.cancel(ident)
    assert fila.take_for("a1") == []


def test_delivered_command_is_not_cancelled(fila):
    """
    A request already delivered cannot be cancelled: the agent holds the order and the server has no way to undo it.
    """
    ident = fila.enqueue("a1", CMD_RESTART)
    fila.take_for("a1")
    assert fila.cancel(ident) is False
    assert _status(fila, ident) == ST_SENT


def test_cancel_is_idempotent(fila):
    """Cancelling twice has no new effect (repeated click, reload)."""
    ident = fila.enqueue("a1", CMD_COLLECT)
    assert fila.cancel(ident) is True
    assert fila.cancel(ident) is False


def test_cancel_keeps_the_trail(fila):
    """
    Cancelling MARKS, it does not delete: the row stays in the list with who cancelled. Removing it would hide that
    the
    request existed.
    """
    ident = fila.enqueue("a1", CMD_COLLECT, requested_by="dashboard")
    fila.cancel(ident, requested_by="mario")
    registro = [r for r in fila.list_for("a1") if r["id"] == ident][0]
    assert registro["status"] == ST_CANCELLED
    assert "mario" in (registro["result"] or "")
    assert registro["requested_by"] == "dashboard"
    assert registro["finished_at"]


# ------------------------------------------------------------------------------
# Clear the agent queue
# ------------------------------------------------------------------------------
def test_clearing_removes_only_what_is_waiting(fila):
    """
    Clearing cancels the waiting ones and does NOT touch what was already delivered, which is the idempotency
    requirement of
    the recovery control.
    """
    entregue = fila.enqueue("a1", CMD_CHAOS_COLLECT)
    fila.take_for("a1")
    fila.enqueue("a1", CMD_COLLECT)
    fila.enqueue("a1", CMD_RESTART)

    assert fila.clear_pending("a1", requested_by="mario") == 2
    assert fila.pending_count("a1") == 0
    assert _status(fila, entregue) == ST_SENT


def test_clearing_one_agent_does_not_touch_the_fleet(fila):
    """Clearing the queue of one host does not touch the others'."""
    fila.enqueue("a1", CMD_COLLECT)
    fila.enqueue("a2", CMD_COLLECT)
    fila.clear_pending("a1")
    assert fila.pending_count("a2") == 1


def test_clearing_an_empty_queue_is_harmless(fila):
    """Clearing an empty queue returns zero, without an error."""
    assert fila.clear_pending("a1") == 0


def test_slot_is_free_after_clearing(fila):
    """
    After clearing, the same command can be queued again: that is how the operator recovers from a clogged queue
    without
    waiting for the TTL.
    """
    fila.enqueue("a1", CMD_CHAOS_COLLECT)
    fila.clear_pending("a1")
    assert fila.enqueue("a1", CMD_CHAOS_COLLECT)
