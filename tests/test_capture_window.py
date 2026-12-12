# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_capture_window.py
# DESCRIPTION: Each capture describes its own window, not the sum of what already happened.
#
# Observed on a deployed agent: an agent running for hours produced captures in which NO process disappeared and the
# count
# only grew (614 -> 615 -> ...). The engine is reused across cycles so as not to recompile the probes, but the tree it
# carries was never emptied, and each cycle only ADDED to what was already there.
#
# The damage is forensic above all: the report claimed a process existed when it had ended hours before, and the
# comparison between captures never reported a disappearance, hiding exactly the artifact that deletes itself after
# acting.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import io
import os

from src.collectors.process_tree import ProcessTree


def _arvore_com(pids):
    arvore = ProcessTree()
    for pid in pids:
        arvore.add_or_update(pid, 1, "proc-%d" % pid, 0, 120)
    return arvore


def test_reset_empties_the_tree():
    arvore = _arvore_com([10, 11, 12])
    assert len(arvore.nodes) == 3

    arvore.reset()
    assert arvore.nodes == {}


def test_a_process_that_ended_does_not_survive_into_the_next_capture():
    """
    The case that motivated the fix: without clearing, the dead process reappeared in every following capture as if it
    were
    still alive.
    """
    arvore = _arvore_com([10, 11])
    arvore.reset()
    arvore.add_or_update(10, 1, "proc-10", 0, 120)

    assert set(arvore.nodes) == {10}


def test_reset_clears_the_incremental_counters():
    """
    Counters that compare with the previous reading must not cross the capture boundary: the delta would be computed
    against a window that no longer exists.
    """
    arvore = _arvore_com([10])
    arvore.prev_udp_out = 500
    arvore.first_scan = False

    arvore.reset()
    assert arvore.prev_udp_out == 0
    assert arvore.first_scan is True


def test_boot_time_survives_the_reset():
    """
    The boot time describes the HOST, not the capture. Recomputing it every cycle would only add imprecision to the
    absolute times of the report.
    """
    arvore = _arvore_com([10])
    antes = arvore.boot_time

    arvore.reset()
    assert arvore.boot_time == antes


def test_daemon_resets_before_every_capture():
    """
    A cleanup method nobody calls fixes nothing. This test exists because the original defect was exactly the missing
    call.
    """
    fonte = io.open(os.path.join("src", "controllers", "daemon_controller.py"),
                    encoding="utf-8").read()
    bloco = fonte.split("def collect_and_store")[1][:2000]
    assert "engine.tree.reset()" in bloco
    assert bloco.index("engine.tree.reset()") < bloco.index("engine.start()")
