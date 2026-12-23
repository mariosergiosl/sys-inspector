# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_server_dashboard.py
# DESCRIPTION: Ensures the manager screen signals risk and allows going back.
#
# Observed in the distributed lab test: with critical findings happening on both agents, the manager listed only
# hostname,
# address and status. The analyst would only discover the compromise by entering host by host, which is exactly what the
# hosts screen should avoid. And, once inside the report, there was no way back.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import io
import os

import pytest

FONTE = os.path.join("src", "controllers", "server_controller.py")


@pytest.fixture(scope="module")
def codigo():
    return io.open(FONTE, encoding="utf-8").read()


def test_dashboard_uses_the_fleet_risk_state(codigo):
    """
    The screen uses the risk state of the hosts, not the simple agent list: both carry hostname and status, but only
    the
    first carries the findings.
    """
    assert "db.get_fleet_status()" in codigo
    assert "agents = db.get_agents()" not in codigo


def test_fleet_is_ordered_by_risk(codigo):
    """The most compromised host appears first, answering where to start."""
    assert "reverse=True" in codigo
    assert "_risk" in codigo


def test_every_severity_is_shown(codigo):
    """
    The four actionable severities stay VISIBLE, even at zero (D-020). What changed on 2026-08-20 (F-224) was the
    form:
    instead of four wide columns for four one-digit numbers, a single cell with the four side by side. The old premise
    of the
    test ("each severity has a COLUMN") was about the design, and it is the design that changed; the actual
    requirement, that
    no severity vanishes, is kept below.
    """
    for level in ("Critical", "High", "Medium", "Low"):
        assert level in codigo, level
    assert "class='sev-bloco'" in codigo, (
        'the single severity block vanished from the source')
    assert "sev-cel" in codigo, 'the severity cells vanished'
    # Zero is still drawn, only greyed out: a counter that vanishes leaves the operator not knowing whether it is zero
    # or the
    # screen stopped reporting.
    assert 'background:#2a2a2a; color:#949494' in codigo


def test_row_is_marked_by_the_worst_severity(codigo):
    """The row highlights the worst severity, so the eye finds it without reading numbers."""
    assert "risk_border" in codigo


def test_report_offers_a_way_back_to_the_fleet(codigo):
    """An agent's report must have a way back to the hosts screen; without it the analyst is stuck on the page."""
    inicio = codigo.index("back = (")
    bloco = codigo[inicio:inicio + 1200]
    # [F-232, 2026-08-20] The button is now called "Manager", not "Fleet": it goes back to the Manager screen, and the
    # name of
    # the DESTINATION is what the operator looks for. The test still requires the way back, which is the requirement;
    # only the
    # label changed.
    assert "Manager</a>" in bloco
    # Points to the root, regardless of how the quotes appear in the source.
    assert "href=" in bloco and "/" in bloco


def test_back_bar_does_not_float_over_the_title(codigo):
    """
    The return bar takes space in the document flow. With position:fixed it floated over the header and covered the
    tool
    name.
    """
    inicio = codigo.index("back = (")
    trecho = codigo[inicio:inicio + 700]
    assert "position:fixed" not in trecho


def test_back_link_is_injected_once_on_a_safe_anchor(codigo):
    """
    The link goes in only once and at an anchor that exists only in the markup. Anchoring on "<body>" caught the
    occurrence
    inside the report JavaScript and broke the whole script (see test_html_injection_anchor.py).
    """
    assert codigo.count("= barras_do_relatorio(") == 1
    assert "pagina.replace(topo, menu + topo, 1)" in codigo
    assert "sticky-wrapper" in codigo
    assert "replace('<body>'" not in codigo
