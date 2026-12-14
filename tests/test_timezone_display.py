# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_timezone_display.py
# DESCRIPTION: Time zone coherence on the manager screen.
#
# Observed on deployed hosts: the manager showed "last seen" three hours ahead of the report of the same agent. The
# value
# comes from SQLite CURRENT_TIMESTAMP, which is UTC, while the report uses the host local time. In a forensic tool,
# mixing
# time zones without marking may invert the order of the events of a timeline.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import io
import os

import pytest

from src.controllers.server_controller import _human_age

FONTE = os.path.join("src", "controllers", "server_controller.py")


@pytest.fixture(scope="module")
def codigo():
    return io.open(FONTE, encoding="utf-8").read()


def test_comparison_uses_utc(codigo):
    """
    The stored time is UTC, so the comparison must be in UTC. Using local time shifted the calculation by the time
    zone
    offset, and a healthy agent could appear as offline (or the opposite).
    """
    assert "utcnow()" in codigo
    assert "datetime.datetime.now() - last_ts" not in codigo


def test_last_seen_column_shows_full_local_and_utc(codigo):
    """
    The column now carries the COMPLETE date and time, local and UTC, in the same format as the other screens. The
    short time
    alone ("22:01:23") did not say the day and did not match the log of another system, which is almost always in UTC
    (requested on 2026-08-07). The conversion to local time stays explicit.
    """
    bloco = codigo.split("def _serve_dashboard")[1]
    # [F-413] Since 2026-11-25 the conversion is the exact computation from the recorded UTC text (epoch_do_last_seen),
    # without
    # reading the clock; the previous now() - utcnow() left the stamp one second before the recorded one. The behavior
    # is
    # measured in test_achados_da_rodada_7.py, which renders the screen.
    assert "epoch_do_last_seen(seen)" in bloco
    assert "utcnow()" not in bloco.split("def ", 1)[0]
    assert "_fmt_datahora(" in bloco


def test_both_formats_live_in_the_last_seen_column(codigo):
    """
    The column brings both formats together, now through the single helper `_fmt_datahora`: the local time, which the
    analyst compares with their own clock, and the absolute UTC stamp, which a report requires. The relative age stays
    next
    to it.
    """
    bloco = codigo.split("def _serve_dashboard")[1]
    assert "_fmt_datahora(local_epoch)" in bloco
    assert "_human_age(idade)" in bloco


def test_fqdn_is_shown_in_the_fleet(codigo):
    """
    The FQDN identifies the host in the domain. It is still shown on the hosts screen; the decision of when to repeat
    it is
    handled in the report block (D-020), not here.
    """
    assert "fqdn_html" in codigo
    assert "fqdn" in codigo


def test_relative_age_is_shown(codigo):
    """Besides the absolute time, the relative age answers right away "did this agent just report or did it vanish?"."""
    assert "_human_age" in codigo


def test_human_age_reads_naturally():
    """The age is presented in the largest unit that makes sense."""
    from src.core.i18n import atual, definir
    anterior = atual()
    definir("en")
    try:
        assert _human_age(12) == "12s ago"
        assert _human_age(75) == "1m ago"
        assert _human_age(3700) == "1h ago"
        assert _human_age(90000) == "1d ago"
    finally:
        definir(anterior)


def test_human_age_handles_zero():
    """A report that just arrived does not break the format (AUD-239: no longer compares with itself)."""
    from src.core.i18n import atual, definir
    anterior = atual()
    try:
        definir("en")
        assert _human_age(0) == "0s ago"
        definir("pt-BR")
        assert _human_age(0) == "h\u00e1 0s"
    finally:
        definir(anterior)
