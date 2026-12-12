# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_report_structure.py
# DESCRIPTION: Guards the report structure against regression. Introducing the tabs must not remove or change the
#              process
# tree, its controls, filters and columns, which are the main interface.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

from src.exporters.web_assets import HTML_TEMPLATE, CSS_BASE, JS_BLOCK


# ------------------------------------------------------------------------------
# Preservation of the process tree
# ------------------------------------------------------------------------------
def test_process_table_and_controls_are_preserved():
    """
    The table, the controls and the column header stay in the template. It checks the class name, not the whole
    attribute, so
    as not to break when an auxiliary class (e.g. panel-hidden) is added to the element.
    """
    for marker in ('class="table-container', 'class="controls',
                   '<thead>', "{TABLE_ROWS}", 'id="search"'):
        assert marker in HTML_TEMPLATE, marker


def test_all_process_columns_are_preserved():
    """No tree column was lost."""
    for column in ("Command Tree", "PID", "Duration", "User", "Nice", "CPU%",
                   "RSS", "Disk &Delta;", "Disk &Sigma;", "Net TX", "Net RX",
                   "Alerts"):
        assert column in HTML_TEMPLATE, column


def test_toolbar_actions_are_preserved():
    """Sorting, filters and clearing are still available."""
    for action in ("setFilter(", "sortView(", "filterTable()", "window.print()"):
        assert action in HTML_TEMPLATE or action in JS_BLOCK, action


def test_inventory_cards_are_preserved():
    """The inventory blocks (OS, disk, network) stay in the report."""
    for slot in ("{OS_CONTENT}", "{DISK_CONTENT}", "{NET_CONTENT}"):
        assert slot in HTML_TEMPLATE, slot


# ------------------------------------------------------------------------------
# Abas
# ------------------------------------------------------------------------------
def test_tabs_exist_for_findings_and_processes():
    """The two tabs are declared and switch through showTab."""
    assert 'class="tabbar"' in HTML_TEMPLATE
    assert "showTab('findings'" in HTML_TEMPLATE
    assert "showTab('processes'" in HTML_TEMPLATE


def test_process_elements_are_grouped_in_one_panel():
    """
    Controls, header and table belong to the same panel, so they switch together and the tree never appears halfway.
    """
    # [2026-08-20] There were THREE elements (controls, header, table); now there are TWO, because the header stopped
    # being a
    # sibling of the table and became its <thead>. The actual requirement of the test still holds and even became
    # stronger: the
    # header can no longer appear without the body, or misaligned with it, because it is the same element.
    assert HTML_TEMPLATE.count('data-panel="processes"') == 2


def test_table_header_is_inside_the_table():
    """
    [2026-08-20] Premise REPLACED. This test protected the inline `display:flex` of a header made of divs, stacked on
    top of
    the table. That design had a structural defect: two geometries for the same columns. Each attempt to align the two
    opened
    a new mismatch (the colgroup against the divs, `min-width:100%` stretching only the body, `table-layout:fixed`
    shrinking
    only the table), and the mess was seen on screen three times.

    The header became a <thead> INSIDE the table. There is nothing left to align, and the test now protects that: a
    single
    source of geometry.

    Measured in the browser after the change: the horizontal coordinates of the <th> and the <td> were identical,
    column by
    column.
    """
    idx_col = HTML_TEMPLATE.index("<colgroup>")
    idx_head = HTML_TEMPLATE.index("<thead>")
    idx_body = HTML_TEMPLATE.index("{TABLE_ROWS}")
    assert idx_col < idx_head < idx_body, (
        'the <thead> left the table, between the colgroup and the body')
    assert "tbl-hdr" not in HTML_TEMPLATE, (
        'the div header came back; it misaligns with the body by construction')
    assert HTML_TEMPLATE.count('data-col="--w-') == 12, (
        "as 12 colunas do cabecalho precisam estar ligadas as variaveis de "
        "largura, que sao a fonte unica compartilhada com o colgroup")


def test_panels_toggle_by_class_not_inline_style():
    """A troca de aba usa a classe panel-hidden, preservando os estilos inline."""
    assert ".panel-hidden" in CSS_BASE
    assert "classList.add('panel-hidden')" in JS_BLOCK
    assert "classList.remove('panel-hidden')" in JS_BLOCK
    # No panel may be born with inline display:none.
    for marker in ('data-panel="processes"', 'data-panel="findings"'):
        pos = 0
        while True:
            pos = HTML_TEMPLATE.find(marker, pos)
            if pos == -1:
                break
            fim = HTML_TEMPLATE.find(">", pos)
            assert "display:none" not in HTML_TEMPLATE[pos:fim], marker
            pos = fim


def test_findings_panel_slot_exists():
    """The findings panel has its own space in the template."""
    assert 'data-panel="findings"' in HTML_TEMPLATE
    assert "{FINDINGS_CONTENT}" in HTML_TEMPLATE


def test_tab_switching_logic_toggles_by_panel():
    """The tab switch works through data-panel, without removing anything from the DOM."""
    assert "function showTab(" in JS_BLOCK
    assert "data-panel" in JS_BLOCK


def test_findings_helpers_exist():
    """Expanding evidence and filtering by severity are implemented."""
    assert "function toggleFinding(" in JS_BLOCK
    assert "function filterFindings(" in JS_BLOCK


def test_tab_and_findings_styles_are_defined():
    """The classes used by the panel have a style, so they do not render raw."""
    for cls in (".tabbar", ".tab-active", ".fnd-item", ".fnd-sev", ".fnd-src",
                ".fnd-ev-v"):
        assert cls in CSS_BASE, cls


def test_template_placeholders_are_consistent():
    """
    Every template placeholder must be provided by whoever renders it; a new placeholder without a value breaks
    generation
    with KeyError.
    """
    import re
    found = set(re.findall(r"\{([A-Z_]+)\}", HTML_TEMPLATE))
    expected = {"VERSION", "HOSTNAME", "TIMESTAMP", "CSS_BLOCK", "JS_BLOCK",
                "LEGEND_HTML", "FILTER_BAR_HTML", "BADGE_LEGEND_HTML",
                "OS_CONTENT", "DISK_CONTENT", "NET_CONTENT",
                "FINDINGS_CONTENT", "FINDINGS_BADGE", "ATTACK_CONTENT",
                "ATTACK_BADGE", "TABLE_ROWS", "LANG", "ICONE", "SIMBOLO"}
    assert found == expected, found ^ expected
