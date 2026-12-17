# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_tab_coupling.py
# DESCRIPTION: Tests the coupling between the report tabs (Step 3, D-022): the technique in the finding leads to the
# ATT&CK tab, and the technique in the ATT&CK tab leads back to the findings that cite it; the guided "how to read"
# strip;
# the ATT&CK tab label with the technique count.
#
# Review pointed out that the "?" alone was not enough: the tabs were loose.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

from src.core.findings import Finding, SEV_CRITICAL, SRC_PERSISTENCE
from src.exporters.html_report import render_findings_panel, render_attack_panel
from src.exporters.web_assets import HTML_TEMPLATE, JS_BLOCK


def _f(technique="T1053.003"):
    return Finding(title="t", severity=SEV_CRITICAL, source=SRC_PERSISTENCE,
                   technique=technique,
                   evidence={"reference": "/dev/shm/x"}).to_dict()


# ------------------------------------------------------------------------------
# Finding -> ATT&CK tab
# ------------------------------------------------------------------------------
def test_technique_badge_is_clickable_to_attack_tab():
    """The technique badge pivots to the ATT&CK tab, without opening/closing the finding."""
    html = render_findings_panel([_f()])
    assert "data-tid='T1053.003'" in html and "pivotToAttack(this.dataset.tid)" in html
    assert "stopPropagation" in html


def test_finding_item_carries_its_technique():
    """The finding item keeps the technique, so the reverse filter finds it."""
    html = render_findings_panel([_f("T1543.002")])
    assert 'data-technique="T1543.002"' in html


# ------------------------------------------------------------------------------
# Aba ATT&CK -> achados
# ------------------------------------------------------------------------------
def test_attack_item_has_anchor_id():
    """Each technique has an anchor, so the finding pivot scrolls to it."""
    html = render_attack_panel([_f("T1574.006")])
    assert 'id="atk-T1574.006"' in html


def test_attack_item_links_back_to_findings():
    """A tecnica citada oferece voltar aos achados que a citam."""
    html = render_attack_panel([_f("T1053.003")])
    assert "filterFindingsByTechnique(this.dataset.tid)" in html
    assert "Ver achados" in html


# ------------------------------------------------------------------------------
# Guided strip and tab label
# ------------------------------------------------------------------------------
def test_read_guide_strip_is_present():
    """A faixa 'como ler' (1 Achados -> 2 Processes -> 3 ATT&CK) existe."""
    assert "read-guide" in HTML_TEMPLATE
    assert "Como ler" in HTML_TEMPLATE


def test_attack_tab_has_a_count_badge_placeholder():
    """The ATT&CK tab gets a label with the technique count."""
    assert "{ATTACK_BADGE}" in HTML_TEMPLATE


def test_pivot_helpers_exist_in_js():
    """The two pivot functions between tabs are in the report JS."""
    assert "function pivotToAttack" in JS_BLOCK
    assert "function filterFindingsByTechnique" in JS_BLOCK


# ------------------------------------------------------------------------------
# The whole template still formats (catches a new placeholder without a value)
# ------------------------------------------------------------------------------
def test_template_formats_with_all_placeholders():
    """
    Adding {ATTACK_BADGE} would break any caller that did not provide it. This test formats the template with the
    complete
    set of fields the two callers use, ensuring the template references nothing beyond that.
    """
    campos = dict(
        LANG="pt-BR", VERSION="x", HOSTNAME="h", TIMESTAMP="t", CSS_BLOCK="", JS_BLOCK="",
        LEGEND_HTML="", FILTER_BAR_HTML="", BADGE_LEGEND_HTML="",
        OS_CONTENT="", DISK_CONTENT="", NET_CONTENT="",
        FINDINGS_CONTENT="", FINDINGS_BADGE="", ATTACK_CONTENT="",
        ATTACK_BADGE="<span>3</span>", TABLE_ROWS="", ICONE="", SIMBOLO="")
    saida = HTML_TEMPLATE.format(**campos)
    assert "read-guide" in saida
    assert "<span>3</span>" in saida
