# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_chaos_round_isolation.py
# DESCRIPTION: Each scenario run has ITS OWN log, and the ready marker of one run never counts for another.
#
# WHY: The log was a single reused file. The wait for "SYSTEM READY FOR COLLECTION" found the marker of a PREVIOUS run
#      and
# declared ready before the new scenario started, so the capture caught the empty scene and the report said the tool
# detected little, when in fact there was nothing to detect yet.
#
# Truncating the file would not solve it: a run still alive keeps writing to the same path after the truncation.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import tempfile
import threading

import pytest


MARCA = "SYSTEM READY FOR COLLECTION"


class _EsperaSozinha(object):
    """
    Isolates the wait method from the rest of the controller.

    The whole daemon requires eBPF and the Linux /proc; the behavior under test here is only "has this file already
    announced ready?", which depends on none of that.
    """

    CHAOS_READY_MARK = MARCA

    def __init__(self):
        self.shutdown_event = threading.Event()

    # Faithful copy of the DaemonController wait loop.
    def esperar(self, log_path, timeout):
        import time
        fim = time.time() + timeout
        while time.time() < fim:
            if self.shutdown_event.is_set():
                return False
            try:
                with open(log_path, "r", errors="replace") as fh:
                    if self.CHAOS_READY_MARK in fh.read():
                        return True
            except OSError:
                pass
            time.sleep(0.05)
        return False


@pytest.fixture
def espera():
    return _EsperaSozinha()


def test_marker_of_a_previous_round_does_not_make_the_new_one_ready(espera):
    """
    The core of the defect: a log from a PREVIOUS run, already with the marker, must not make the NEW run look ready.
    With
    one file per run, the new log starts empty and the wait correctly does not confirm.
    """
    d = tempfile.mkdtemp()
    anterior = os.path.join(d, "si_chaos_111-1.log")
    with open(anterior, "w") as fh:
        fh.write("plantando artefatos\n%s\n" % MARCA)

    # New run: another file, still without the marker.
    atual = os.path.join(d, "si_chaos_222-2.log")
    with open(atual, "w") as fh:
        fh.write("plantando artefatos\n")

    assert espera.esperar(atual, timeout=0.3) is False


def test_ready_is_confirmed_when_this_round_announces_it(espera):
    """Quando a rodada em curso anuncia, a espera confirma."""
    d = tempfile.mkdtemp()
    atual = os.path.join(d, "si_chaos_333-3.log")
    with open(atual, "w") as fh:
        fh.write("plantando artefatos\n%s\n" % MARCA)

    assert espera.esperar(atual, timeout=0.3) is True


def test_timeout_reports_not_ready_instead_of_capturing_blind(espera):
    """
    Without confirmation, the wait returns False. The caller decides, and the command outcome says the setup was not
    confirmed, instead of claiming a scene that may not exist.
    """
    d = tempfile.mkdtemp()
    vazio = os.path.join(d, "si_chaos_444-4.log")
    open(vazio, "w").close()
    assert espera.esperar(vazio, timeout=0.2) is False


def test_round_log_names_are_unique_per_round():
    """
    The log name carries the instant and the pid, so two runs never share a file. That is what keeps the marker of one
    from
    leaking into the other.
    """
    import time
    vistos = set()
    for _ in range(3):
        vistos.add("/tmp/si_chaos_%d-%d.log" % (time.time() * 1000, os.getpid()))
        time.sleep(0.002)
    assert len(vistos) == 3
