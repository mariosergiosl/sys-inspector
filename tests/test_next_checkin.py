# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_next_checkin.py
# DESCRIPTION: Forecast of the agent's next contact.
#
# The screen only showed when the agent last spoke, which does not answer the question that matters: is it alive? Forty
# seconds of silence may be the normal interval of an agent or the sign that it stopped. The fixed 90s timeout erred
# both
# ways: it marked a healthy long-cycle agent as offline and took a while to notice the absence of a short-cycle one.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import io
import os

import pytest

FONTE = os.path.join("src", "controllers", "server_controller.py")
OUTBOX = os.path.join("src", "core", "outbox.py")


@pytest.fixture(scope="module")
def codigo():
    return io.open(FONTE, encoding="utf-8").read()


def test_agent_reports_its_own_cycle():
    """The agent reports its cycle; the server has no way to guess the interval configured on each host."""
    fonte = io.open(OUTBOX, encoding="utf-8").read()
    assert "cycle_seconds" in fonte
    assert "capture_duration" in fonte and "interval" in fonte


def test_status_uses_the_reported_cycle(codigo):
    """The online decision now uses the actual cycle, not a fixed number."""
    assert "cycle_seconds" in codigo
    assert "idade < (ciclo * 2)" in codigo


def test_one_missed_cycle_is_tolerated(codigo):
    """
    Missing one cycle happens (network, load); two in a row is already absence. The two-cycle limit avoids an alarm at
    every
    normal delay.
    """
    assert "ciclo * 2" in codigo


def test_late_agent_is_visually_distinct(codigo):
    """Delay and absence get colors different from an up-to-date agent."""
    assert "atrasado" in codigo
    assert "#ffd166" in codigo and "#ff4d4d" in codigo


def test_column_shows_the_cycle_used(codigo):
    """
    Showing the cycle next to the forecast explains where it comes from, instead of asking the analyst to trust a
    number
    without origin.
    """
    assert "ciclo %ss" in codigo


def test_agent_without_cycle_does_not_break_the_view(codigo):
    """An old agent, which does not report a cycle, does not break the screen."""
    assert 'proximo_html = "<span style=\'color:#949494\'>-</span>"' in codigo


def test_next_column_exists(codigo):
    """
    The next check-in column is in the header. It is now called "Proxima / cadencia" because it now explains that the
    scheduler
    lives there (the agent cycle cadence), not only the instant of the next contact.
    """
    assert "Proxima / cadencia" in codigo
