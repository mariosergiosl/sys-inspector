# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_tree_reset.py
# DESCRIPTION: The tree reset button must not reload the page.
#
# Observed on deployed hosts: clicking "reset" on the process tree threw the analyst back to the Findings tab. The cause
# was
# a location.reload(), which reprocesses a report of more than 10MB and goes back to the initial state of the document,
# including the default tab. Whoever asks to reset the tree wants to stay on it.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import io
import os
import re

import pytest

FONTE = os.path.join("src", "exporters", "web_assets.py")


@pytest.fixture(scope="module")
def codigo():
    return io.open(FONTE, encoding="utf-8").read()


def test_reset_button_does_not_reload_the_page(codigo):
    """No tree control may reload the document: that discards the active tab, the scroll and the expansion state."""
    acoes = re.findall(r'onclick="([^"]+)"', codigo)
    assert not [a for a in acoes if "location.reload" in a]


def test_reset_button_calls_the_in_place_reset(codigo):
    assert 'onclick="resetTree()"' in codigo
    assert "function resetTree()" in codigo


def test_reset_clears_filter_and_collapses(codigo):
    """Resetting means going back to the initial state: no filter, only the roots visible and no detail open."""
    bloco = codigo.split("function resetTree()")[1].split("function sortView")[0]
    assert "currentFilter" in bloco
    assert "expandedPids.clear()" in bloco
    assert "detailsOpenPids.clear()" in bloco
    assert 'classList.add("hidden")' in bloco


def test_reset_restores_the_original_order(codigo):
    """
    Sorting by CPU destroys the parent-child hierarchy in the DOM. Without keeping the original order, only reloading
    would
    bring it back, which is what is to be avoided.
    """
    assert "originalOrder" in codigo
    bloco = codigo.split("function sortView")[1][:900]
    assert "state.originalOrder === null" in bloco


def test_reset_clears_active_highlights(codigo):
    """
    If the filter or sort highlight survives the reset, the screen starts indicating a state the data no longer
    reflects.
    """
    bloco = codigo.split("function resetTree()")[1].split("function sortView")[0]
    assert 'remove("active")' in bloco
    assert 'remove("sort-active")' in bloco
