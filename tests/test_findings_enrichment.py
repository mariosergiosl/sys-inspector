# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_findings_enrichment.py
# DESCRIPTION: Tests the enrichment of the Findings tab (Step 3 of the contract, D-022): confidence badge, custody line,
# tooltip explaining each evidence field, severity legend WITH action, and the rename of "Mostrar todos" to "Ver todos
# os
# niveis".
#
# They are contract answers that now exist and must appear in the report without inventing what is not there (None
# confidence does not become a badge).
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

from src.core.findings import (
    Finding, SEV_CRITICAL, SEV_HIGH, SRC_PERSISTENCE,
    CONF_PROBABLE, CONF_HEURISTIC, CUSTODY_METADATA, CUSTODY_NONE)
from src.exporters.html_report import render_findings_panel


def _dict(**kw):
    base = dict(title="t", severity=SEV_HIGH, source=SRC_PERSISTENCE)
    base.update(kw)
    return Finding(**base).to_dict()


# ------------------------------------------------------------------------------
# Confianca
# ------------------------------------------------------------------------------
def test_confidence_badge_appears_when_declared():
    """Declared confidence becomes a badge with the PT label."""
    html = render_findings_panel([_dict(confidence=CONF_PROBABLE)])
    assert "prov\xe1vel" in html
    assert "fnd-conf" in html


def test_confidence_absent_when_not_declared():
    """Without confidence, no badge (does not invent certainty)."""
    html = render_findings_panel([_dict(confidence=None)])
    assert "fnd-conf" not in html


def test_heuristic_confidence_is_labelled():
    """Heuristic appears named, so it is not read as fact."""
    html = render_findings_panel([_dict(confidence=CONF_HEURISTIC)])
    assert "heur\xedstico" in html


# ------------------------------------------------------------------------------
# Custodia
# ------------------------------------------------------------------------------
def test_custody_line_shows_level():
    """Custody says what was preserved of the artifact."""
    html = render_findings_panel(
        [_dict(custody={"level": CUSTODY_METADATA})])
    assert "Custodia" in html
    assert "s\xf3 metadado" in html


def test_custody_none_warns_nothing_preserved():
    """Empty custody warns that nothing of the artifact was kept."""
    html = render_findings_panel([_dict(custody={"level": CUSTODY_NONE})])
    assert "nada" in html


# ------------------------------------------------------------------------------
# Evidence tooltip (what each field is for)
# ------------------------------------------------------------------------------
def test_known_evidence_keys_get_a_tooltip():
    """reference/meta/provenance get an explanation in the title."""
    html = render_findings_panel([_dict(
        evidence={"reference": "/dev/shm/x", "meta": {"uid": 0},
                  "provenance": {"packaged": False}})])
    assert "o que de fato roda" in html.lower()
    assert "metadados do arquivo" in html.lower()
    assert "plantado" in html.lower()


def test_unknown_evidence_key_has_no_fake_help():
    """An unknown key does not get an invented tooltip."""
    html = render_findings_panel([_dict(evidence={"xyz": "algo"})])
    # the key shows, but without a help cursor (no pretended meaning)
    assert "xyz" in html
    assert "cursor:help' title=" not in html.split("xyz")[0][-120:]


# ------------------------------------------------------------------------------
# Severity legend with action and filter rename
# ------------------------------------------------------------------------------
def test_help_explains_severity_with_action():
    """The help says what each severity means AND what to do."""
    html = render_findings_panel([_dict(severity=SEV_CRITICAL)])
    assert "conter agora" in html
    assert "investigar hoje" in html


def test_show_all_filter_was_renamed():
    """'Mostrar todos' became 'Ver todos os niveis', clearer."""
    html = render_findings_panel([_dict()])
    assert "Ver todos os niveis" in html
    assert "Mostrar todos" not in html
