# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_command_enqueue_guard.py
# DESCRIPTION: Guards the ENTRY of the command queue against duplicates and bursts.
#
# WHY: While troubleshooting a downed server, about 30 scenario requests were queued for the same agent. When it came
# back, it ran all 30 in sequence, each one replanting the scenario over the previous one, and the operator had no way
# to
# interrupt from the interface. The queue accepted everything: it only checked that the command was in the expected
# list.
#
# Refusing at the entry is better than deduplicating silently. The operator clicked expecting an action; they need to
# know
# it was not queued, and why.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import tempfile

import pytest

from src.core.commands import (CommandQueue, CMD_COLLECT, CMD_CHAOS_COLLECT,
                               CMD_RESTART, DuplicateCommand,
                               QueueLimitReached, CommandRefused)


@pytest.fixture
def fila():
    d = tempfile.mkdtemp()
    return CommandQueue(os.path.join(d, "cmd.db"))


# ------------------------------------------------------------------------------
# Duplicata
# ------------------------------------------------------------------------------
def test_same_command_twice_is_refused(fila):
    """The second equal request, still waiting, is refused."""
    fila.enqueue("a1", CMD_CHAOS_COLLECT)
    with pytest.raises(DuplicateCommand):
        fila.enqueue("a1", CMD_CHAOS_COLLECT)
    assert fila.pending_count("a1") == 1


def test_refusal_points_to_the_command_already_in_flight(fila):
    """The refusal carries the id of the existing request, so the screen can point to it."""
    primeiro = fila.enqueue("a1", CMD_COLLECT)
    with pytest.raises(CommandRefused) as erro:
        fila.enqueue("a1", CMD_COLLECT)
    assert erro.value.existing_id == primeiro


def test_delivered_but_unfinished_command_still_blocks(fila):
    """
    Delivered is not finished. While the agent does not return the outcome, a second equal request is still a mistake:
    what frees the turn of a lost request is expire_stuck, never another request piled on top.
    """
    fila.enqueue("a1", CMD_CHAOS_COLLECT)
    fila.take_for("a1")
    with pytest.raises(DuplicateCommand):
        fila.enqueue("a1", CMD_CHAOS_COLLECT)


def test_finished_command_frees_the_slot(fila):
    """Once the previous one finished, the same command can be requested again."""
    ident = fila.enqueue("a1", CMD_COLLECT)
    fila.take_for("a1")
    fila.report(ident, True, "captura entregue")
    assert fila.enqueue("a1", CMD_COLLECT)


def test_other_agents_are_not_affected(fila):
    """The block is per agent: the other hosts do not stop because of one host."""
    fila.enqueue("a1", CMD_CHAOS_COLLECT)
    assert fila.enqueue("a2", CMD_CHAOS_COLLECT)


def test_different_commands_coexist(fila):
    """Different types coexist: dedup is per type, not per agent."""
    fila.enqueue("a1", CMD_COLLECT)
    assert fila.enqueue("a1", CMD_CHAOS_COLLECT)
    assert fila.enqueue("a1", CMD_RESTART)
    assert fila.pending_count("a1") == 3


# ------------------------------------------------------------------------------
# Rajada
# ------------------------------------------------------------------------------
def test_burst_of_mixed_commands_hits_the_ceiling():
    """
    The per-agent cap stops the burst even with different types, a case dedup alone would let through. It is the
    defense
    that was missing in the incident.
    """
    d = tempfile.mkdtemp()
    curta = CommandQueue(os.path.join(d, "c.db"), max_pending=2)
    curta.enqueue("a1", CMD_COLLECT)
    curta.enqueue("a1", CMD_CHAOS_COLLECT)
    with pytest.raises(QueueLimitReached):
        curta.enqueue("a1", CMD_RESTART)
    assert curta.pending_count("a1") == 2


def test_ceiling_counts_only_what_is_waiting():
    """
    The cap counts what is WAITING. A request already delivered left the waiting queue and must not use up the quota,
    otherwise a slow agent would stay blocked.
    """
    d = tempfile.mkdtemp()
    curta = CommandQueue(os.path.join(d, "c.db"), max_pending=1)
    curta.enqueue("a1", CMD_COLLECT)
    curta.take_for("a1")
    assert curta.enqueue("a1", CMD_CHAOS_COLLECT)
