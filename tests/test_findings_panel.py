# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_findings_panel.py
# DESCRIPTION: Tests the Findings tab of the report: ordering by severity, display of the source and of the ATT&CK
# technique, attached evidence, escaping and the single severity scale shared with the process tree.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

from html import unescape

from src.exporters.html_report import (render_findings_panel, _severity_label,
                                       SEVERITY_COLORS)
from src.core.findings import (Finding, SEV_INFO, SEV_LOW, SEV_MEDIUM,
                               SEV_HIGH, SEV_CRITICAL, SRC_PERSISTENCE)


def _finding(**kw):
    """Creates a serialized Finding, as it travels in the capture payload."""
    base = dict(title="t", severity=SEV_HIGH, source=SRC_PERSISTENCE)
    base.update(kw)
    return Finding(**base).to_dict()


# ------------------------------------------------------------------------------
# Single severity scale
# ------------------------------------------------------------------------------
def test_severity_uses_the_shared_scale():
    """
    The tree uses the same labels as the Finding, not a parallel scale.

    The values changed because the criterion changed: it is no longer the range where the number falls, but the signal
    each
    bit declares (src/core/risk.py).
    """
    assert _severity_label(8 + 2) == SEV_CRITICAL   # apagado + /dev/shm
    assert _severity_label(8) == SEV_HIGH           # binario apagado
    assert _severity_label(1) == SEV_MEDIUM  # untrusted library
    assert _severity_label(4) == SEV_LOW  # network tool
    assert _severity_label(0) is None


def test_every_severity_has_a_color():
    """Every severity of the scale has a defined color (visual consistency)."""
    for sev in (SEV_INFO, SEV_LOW, SEV_MEDIUM, SEV_HIGH, SEV_CRITICAL):
        assert sev in SEVERITY_COLORS


# ------------------------------------------------------------------------------
# Panel
# ------------------------------------------------------------------------------
def test_empty_findings_render_a_message_not_a_crash():
    """A capture without findings does not break the report."""
    html = render_findings_panel([])
    assert "fnd-empty" in html


def test_most_severe_finding_comes_first():
    """The list is ranked: the analyst sees the worst first."""
    items = [
        _finding(title="baixo", severity=SEV_LOW),
        _finding(title="critico", severity=SEV_CRITICAL),
        _finding(title="medio", severity=SEV_MEDIUM),
    ]
    html = render_findings_panel(items)
    assert html.index("critico") < html.index("medio") < html.index("baixo")


def test_source_is_visible_in_the_panel():
    """Requirement: it must be clear WHAT collected the information."""
    html = render_findings_panel([_finding(source="persistence")])
    assert "fnd-src" in html
    assert "persistence" in html


def test_attack_technique_is_shown():
    """The MITRE ATT&CK technique appears in the finding."""
    html = render_findings_panel([_finding(technique="T1543.002")])
    assert "T1543.002" in html


def test_evidence_and_recommendation_are_rendered():
    """The raw evidence and the recommended action go with the finding."""
    html = render_findings_panel([_finding(
        evidence={"reference": "/tmp/implant.sh"},
        recommendation="Inspect the referenced binary.")])
    assert "/tmp/implant.sh" in html
    assert "Inspect the referenced binary." in html


def test_summary_counts_by_severity():
    """The summary shows the count per severity."""
    items = [_finding(severity=SEV_CRITICAL, target="a"),
             _finding(severity=SEV_CRITICAL, target="b"),
             _finding(severity=SEV_LOW, target="c")]
    html = render_findings_panel(items)
    assert "fnd-summary" in html
    assert SEV_CRITICAL in html


def test_findings_panel_escapes_host_controlled_data():
    """Paths and evidence come from the analyzed host: they must not inject markup."""
    html = render_findings_panel([_finding(
        title='evil"><img src=x onerror=alert(1)>',
        target="/tmp/<script>",
        evidence={"content": "<script>alert(1)</script>"})])
    assert "<img" not in html
    assert "<script>" not in html
    assert "&lt;script&gt;" in html


def test_long_evidence_is_truncated():
    """Huge evidence is truncated so as not to inflate the report."""
    painel = render_findings_panel([_finding(evidence={"content": "A" * 5000})])
    assert "[truncated]" in unescape(painel)


def test_item_carries_severity_for_filtering():
    """Each finding exposes the severity for the interface filter."""
    html = render_findings_panel([_finding(severity=SEV_HIGH)])
    assert 'data-sev="High"' in unescape(html)
