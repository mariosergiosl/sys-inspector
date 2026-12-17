# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_html_escaping.py
# DESCRIPTION: Ensures that data controlled by the analyzed host (command line, paths, user) does not escape the report
# HTML.
#
# A regression found in use: a cmdline containing quotes closed the title="..." attribute of the ZOMBIE badge and the
# rest
# of the text leaked into the ALERTS column. The same vector would allow injecting markup into the report read by the
# analyst.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

from src.exporters.html_report import _esc, _render_badges
from src.collectors.process_tree import ProcessTree, ProcessNode


# ------------------------------------------------------------------------------
# Escape helper
# ------------------------------------------------------------------------------
def test_escapes_quotes_and_markup():
    """Quotes and markup signs are neutralized."""
    assert '"' not in _esc('sed "s/x//"')
    assert "&quot;" in _esc('sed "s/x//"')
    assert "<" not in _esc("<script>alert(1)</script>")
    assert "&lt;script&gt;" in _esc("<script>alert(1)</script>")


def test_escapes_ampersand_from_shell_redirect():
    """Shell redirection (2>&1) does not become a broken HTML entity."""
    out = _esc("cmd 2>&1")
    assert "&amp;" in out
    assert ">" not in out


def test_none_becomes_empty_string():
    """A missing value does not print the word 'None' in the report."""
    assert _esc(None) == ""


# ------------------------------------------------------------------------------
# Regression of the leak in the badge
# ------------------------------------------------------------------------------
def _tree_with_zombie(parent_cmd):
    """Builds a tree with a zombie whose parent has the given cmdline."""
    tree = ProcessTree()
    parent = ProcessNode(100, 1, parent_cmd, 0)
    child = ProcessNode(101, 100, "child", 0)
    child.context_tags = ["ZOMBIE"]
    tree.nodes[100] = parent
    tree.nodes[101] = child
    return tree


def test_zombie_tooltip_does_not_break_out_of_attribute():
    """
    A parent cmdline with quotes must not close the title attribute, otherwise the text leaks into the ALERTS column
    (bug
    observed in a capture).
    """
    tree = _tree_with_zombie('bash -c sed "s/\\x1b//g" 2>&1')
    html = _render_badges(tree.nodes[101], tree)

    # The title attribute must contain exactly one opening and one closing.
    title_start = html.count('title="')
    assert title_start >= 1
    # No raw quote from the data may remain inside the rendered attribute.
    assert 'sed "s/' not in html
    assert "&quot;" in html


def test_zombie_tooltip_neutralizes_injected_markup():
    """
    Markup in the parent cmdline must not become HTML in the report.

    The evidence text STAYS visible (a report must show the actual command line); what it must not do is form an
    executable
    tag. That is why the check is about the dangerous characters, not about the text vanishing.
    """
    tree = _tree_with_zombie('evil"><img src=x onerror=alert(1)>')
    html = _render_badges(tree.nodes[101], tree)

    # Nenhuma tag real formada a partir do dado.
    assert "<img" not in html
    # The dangerous characters became entities.
    assert "&lt;img" in html
    assert "&quot;&gt;" in html
    # The evidence remains readable for the analyst.
    assert "onerror=alert(1)" in html


def test_badge_structure_is_preserved():
    """The badge is still emitted normally (no layout regression)."""
    tree = _tree_with_zombie("/usr/bin/normal-parent")
    html = _render_badges(tree.nodes[101], tree)
    assert 'class="tag t-zombie"' in html
    assert 'data-filter="ZOMBIE"' in html
    assert "🧟" in html
