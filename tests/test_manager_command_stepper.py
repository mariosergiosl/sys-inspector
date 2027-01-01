# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_manager_command_stepper.py
# DESCRIPTION: Tests the command stepper on the Manager screen (_selo_comando).
#
# A triggered command (chaos) was confused with the automatic capture cadence, giving the impression that nothing had
# been
# collected. The stepper shows the current step of the command, separate from the Next column (cadence). These tests
# fix:
# the active step by status, the label per command, the outcome, the time stamp and the full detail in the tooltip. No
# state
# the server does not observe is claimed (D-020).
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import time


def _selo():
    from src.controllers.server_controller import _selo_comando
    from src.core.i18n import sem_acento
    # [AUD-215] In pt-BR the labels come out accented from the catalogue; the comparison is accent-free.
    return lambda cmd: sem_acento(_selo_comando(cmd))


def _cmd(status, command="chaos", result="", **kw):
    base = {"status": status, "command": command, "result": result,
            "created_at": time.time() - 120,
            "delivered_at": time.time() - 60,
            "finished_at": time.time() - 5}
    base.update(kw)
    return base


def test_empty_history_renders_nothing():
    """Without a command, no stepper (does not clutter the row)."""
    assert _selo()(None) == ""
    assert _selo()({}) == ""


def test_pending_highlights_enqueued_stage():
    """PENDING: a etapa 'enfileirado' esta ativa; as demais, futuras."""
    html = _selo()(_cmd("PENDING"))
    assert "enfileirado" in html
    assert "chaos" in html
    # the step in progress must not appear as already done (no check on it)
    assert "no agente" in html


def test_sent_chaos_labels_scene_and_capture():
    """SENT of chaos labels the 'on the agent' stop as scenario + capture."""
    html = _selo()(_cmd("SENT"))
    assert "cenario + captura" in html
    # 'queued' has already passed, so it gets the check
    assert "&#10003; enfileirado" in html


def test_sent_collect_labels_capturing():
    """SENT do collect rotula a parada como capturando."""
    html = _selo()(_cmd("SENT", command="collect"))
    assert "capturando" in html


def test_done_shows_concluido_in_green():
    """DONE: 'concluded' outcome, with the two previous steps marked."""
    html = _selo()(_cmd("DONE", result="captura de 20s entregue"))
    assert "concluido" in html
    assert "&#10003; enfileirado" in html


def test_failed_shows_falhou():
    """FAILED: desfecho 'falhou'."""
    html = _selo()(_cmd("FAILED", result="chaos_maker.sh not installed"))
    assert "falhou" in html


def test_result_is_in_tooltip_and_summarized():
    """The full result goes in the title (see details); the visible line truncates."""
    longo = "x" * 200
    html = _selo()(_cmd("DONE", result=longo))
    # the tooltip carries the whole result (the "see details")
    assert "title=" in html
    assert longo in html
    # the visible line (the summary div) keeps 70 characters and says that it was cut
    assert (">" + "x" * 70 + "...</div>") in html


def test_in_progress_has_live_countdown_hook():
    """Steps in progress carry the live timer hook (data-since)."""
    html = _selo()(_cmd("SENT"))
    assert "cmd-live" in html
    assert "data-since=" in html


def test_finished_shows_absolute_time_not_countdown():
    """At the outcome the time is absolute (at HH:MM:SS), not a timer."""
    html = _selo()(_cmd("DONE", result="ok"))
    assert "as " in html
    # the outcome must not have the live timer hook
    assert "cmd-live" not in html


def test_unknown_command_still_renders_generic_stage():
    """A command without a specific label still shows a generic 'on the agent'."""
    html = _selo()(_cmd("SENT", command="algonovo"))
    assert "no agente" in html
    assert "algonovo" in html
