# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_command_delivery.py
# DESCRIPTION: The command picked up from the server must reach whoever runs it.
#
# Observed on a deployed agent: EVERY request made from the panel showed as "delivered" and never ran. The agent talks
# to the server twice in the same cycle (capture delivery and check-in), and both calls used the same field: the second
# erased what the first had picked up. Since the server delivers each command only once, the request vanished without a
# trace.
#
# These are the most important tests of this file: the defect was invisible to the operator, who only saw a stuck state.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import pytest

from src.core.outbox import Outbox


class BancoFalso(object):
    agent_id = "agente-teste"

    def get_pending_snapshots(self, limit=10):
        return []


@pytest.fixture
def outbox():
    caixa = Outbox(BancoFalso(), {"daemon": {"server_ip": "10.0.0.1",
                                             "auth_token": "t",
                                             "server_port": 8080,
                                             "use_tls": False}})
    caixa.respostas = []
    return caixa


def _responder(caixa, sequencia):
    """Replaces the transport: each POST returns the next expected answer."""
    def _post(path, payload):
        return sequencia.pop(0) if sequencia else {}
    caixa._post = _post


# ------------------------------------------------------------------------------
# THE COMMAND MUST NOT VANISH
# ------------------------------------------------------------------------------
def test_command_survives_a_second_call_in_the_same_cycle(outbox):
    """
    Capture delivery and check-in happen in the same cycle. If the second answer (empty, because the server already
    delivered) overwrites the first, the request is lost while the panel shows it as delivered.
    """
    _responder(outbox, [{"slots": 5, "commands": [{"id": 1, "command": "collect"}]},
                        {"slots": 5, "commands": []}])

    outbox.request_slot(0)  # what capture delivery does
    recolhidos = outbox.check_in()

    assert [c["id"] for c in recolhidos] == [1]


def test_success_bookkeeping_does_not_discard_commands(outbox):
    """
    Recording that the connection succeeded handles backoff, not the order queue. Clearing commands there discarded
    exactly
    what the check-in had fetched.
    """
    _responder(outbox, [{"slots": 5, "commands": [{"id": 7, "command": "chaos"}]}])

    assert [c["id"] for c in outbox.check_in()] == [7]


def test_commands_from_both_calls_are_kept(outbox):
    """Neither of the two conversations of the cycle may lose its part."""
    _responder(outbox, [{"commands": [{"id": 1, "command": "collect"}]},
                        {"commands": [{"id": 2, "command": "chaos"}]}])

    outbox.request_slot(0)
    assert [c["id"] for c in outbox.check_in()] == [1, 2]


# ------------------------------------------------------------------------------
# ...E NEM PODE RODAR DUAS VEZES
# ------------------------------------------------------------------------------
def test_command_is_handed_over_only_once(outbox):
    """
    The server does not repeat a command already delivered. If the agent kept it in the list, it would run the same
    request
    every cycle: a chaos_maker restarting itself forever.
    """
    _responder(outbox, [{"commands": [{"id": 1, "command": "collect"}]}, {}])

    assert len(outbox.check_in()) == 1
    assert outbox.check_in() == []


def test_nothing_pending_returns_empty(outbox):
    """A cycle without any request must not invent work."""
    _responder(outbox, [{"slots": 5}])
    assert outbox.check_in() == []


def test_failed_checkin_keeps_earlier_commands(outbox):
    """
    If the check-in fails after delivery has already picked up a command, the request must survive: the server will
    not
    send it again.
    """
    _responder(outbox, [{"commands": [{"id": 9, "command": "collect"}]}])

    outbox.request_slot(0)

    def _explode(path, payload):
        raise IOError("rede indisponivel")
    outbox._post = _explode

    assert [c["id"] for c in outbox.check_in()] == [9]


def test_disabled_outbox_asks_for_nothing(outbox):
    """Without a configured destination there is nobody to talk to."""
    outbox.token = ""
    assert outbox.check_in() == []
