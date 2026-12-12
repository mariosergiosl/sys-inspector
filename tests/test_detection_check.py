# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_detection_check.py
# DESCRIPTION: Calibrating the measuring instrument.
#
# The test scenario is the instrument used to measure whether detection works. An instrument that is never calibrated
# measures nothing: if an artifact stops being detected, the result still looks normal and the wrong conclusion becomes
# indistinguishable from the right one.
#
# The central distinction of these tests: "the module did not run because gcc is missing" is legitimate; "the artifact
# exists on the host and the capture did not see it" is a failure. Treating both as failures would hide exactly the case
# that matters, and that confusion is what delayed the diagnosis of the difference between the lab agents.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

from src.core.detection_check import (check_detection, format_report,
                                      ARTEFATOS, OK, NAO_GERADO, NAO_VISTO,
                                      SEM_ROTULO)


def _arvore(entradas):
    """entries: list of (cmd, [labels])."""
    return dict((i, {"pid": 100 + i, "cmd": cmd, "context_tags": tags,
                     "anomaly_score": 0})
                for i, (cmd, tags) in enumerate(entradas))


def _estado(conferencia, artefato):
    for r in conferencia["results"]:
        if r["artifact"] == artefato:
            return r["state"]
    raise AssertionError("artefato ausente do relatorio: %s" % artefato)


# ------------------------------------------------------------------------------
# A DISTINCAO QUE IMPORTA
# ------------------------------------------------------------------------------
def test_artifact_present_and_captured_is_ok():
    ps = "1 /tmp/chaos/kryptominer"
    arvore = _arvore([("/tmp/chaos/kryptominer", ["MINER"])])

    assert _estado(check_detection(ps, arvore), "kryptominer") == OK


def test_artifact_present_but_not_captured_is_a_failure():
    """The only case that condemns the tool: the host has it, and the capture did not see it."""
    ps = "1 /tmp/chaos/kryptominer"
    conferencia = check_detection(ps, _arvore([]))

    assert _estado(conferencia, "kryptominer") == NAO_VISTO
    assert conferencia["summary"]["missed"] == 1
    assert conferencia["failures"]


def test_module_that_never_ran_is_not_a_failure():
    """
    An agent without gcc does not generate the compiled artifacts. Counting that as a detection failure would blame
    the tool
    for something it did right, and the noise would hide the actual failure.
    """
    conferencia = check_detection("", _arvore([]))

    assert _estado(conferencia, "kryptominer") == NAO_GERADO
    assert conferencia["summary"]["missed"] == 0
    assert not conferencia["failures"]


def test_captured_without_the_expected_signal_is_a_failure():
    """
    Seeing the process is not enough. That is how DELETED was lost: the process appeared in the tree, but without the
    signal
    that explained why it mattered.
    """
    ps = "1 /tmp/chaos/deleted_sleep"
    arvore = _arvore([("/tmp/chaos/deleted_sleep", ["UNSAFE"])])

    conferencia = check_detection(ps, arvore)
    assert _estado(conferencia, "deleted_sleep") == SEM_ROTULO
    assert conferencia["summary"]["unlabelled"] == 1


def test_an_artifact_without_expected_signal_only_needs_to_be_seen():
    """
    Not every artifact exists to trigger a signal: some generate load or noise. Requiring a label from them would
    produce a
    failure where there is none.
    """
    ps = "1 /tmp/chaos/artifact_io.py"
    arvore = _arvore([("python3 /tmp/chaos/artifact_io.py", [])])

    assert _estado(check_detection(ps, arvore), "artifact_io.py") == OK


# ------------------------------------------------------------------------------
# SCENARIO COVERAGE
# ------------------------------------------------------------------------------
def test_every_artifact_of_the_scenario_is_checked():
    """
    The check must cover the whole scenario. An artifact missing from this list would never be checked, and the gap
    would go
    unnoticed exactly like the one that motivated this analysis.
    """
    nomes = [a[0] for a in ARTEFATOS]
    for esperado in ("kryptominer", "deleted_sleep", "artifact_zombie.py",
                     "artifact_unsafe.py", "fake_edr"):
        assert esperado in nomes


def test_signals_expected_from_the_scenario_are_real_labels():
    """
    Requiring a label the collector never produces would create a permanent failure and train the operator to ignore
    the
    report.
    """
    import io
    import os
    import re
    fonte = io.open(os.path.join("src", "collectors", "process_tree.py"),
                    encoding="utf-8").read()
    produzidos = set(re.findall(
        r'(?:context_tags\.append|context_tags\.add|tags_accumulated\.add)'
        r'\(\s*"([^"]+)"', fonte))

    for item in ARTEFATOS:
        rotulo = item[1]
        if rotulo:
            assert rotulo in produzidos, "sinal inexistente cobrado: %s" % rotulo


def test_dependencies_are_declared_for_compiled_artifacts():
    """
    Without declaring the dependency, an agent without gcc would show as a detection failure, which was the wrong
    reading made
    in the lab.
    """
    from src.core.detection_check import DEPENDENCIAS
    assert DEPENDENCIAS.get("fake_edr") == "gcc"


# ------------------------------------------------------------------------------
# THE REPORT
# ------------------------------------------------------------------------------
def test_report_separates_skipped_from_missed():
    ps = "1 /tmp/chaos/kryptominer"
    texto = format_report(check_detection(ps, _arvore([])))

    assert "NAO VISTO" in texto
    assert "nao gerado" in texto


def test_report_names_the_missing_tool():
    """Saying only "not generated" would leave the operator without knowing what to do."""
    texto = format_report(check_detection("", _arvore([]), ferramentas=set()))
    assert "nao tem gcc" in texto


def test_a_present_tool_is_not_blamed_for_the_absence():
    """
    Observed when calibrating the lab: the report said the artifact was missing "because it requires gcc" on a host
    that HAS
    gcc. Pointing to the wrong cause is worse than pointing to none, because it sends the operator to install what is
    already there.
    """
    texto = format_report(check_detection("", _arvore([]), ferramentas={"gcc"}))
    assert "nao tem gcc" not in texto
    assert "nao estava em execucao" in texto


def test_report_states_plainly_when_nothing_slipped_through():
    ps = "1 /tmp/chaos/kryptominer"
    arvore = _arvore([("/tmp/chaos/kryptominer", ["MINER"])])

    assert "Termometro aferido" in format_report(check_detection(ps, arvore))


def test_report_shows_what_came_instead_of_the_expected_signal():
    """Knowing what came instead is what allows diagnosing without repeating everything."""
    ps = "1 /tmp/chaos/deleted_sleep"
    arvore = _arvore([("/tmp/chaos/deleted_sleep", ["UNSAFE"])])

    # UX-043: the text says what was missing (the marker) and still says what came.
    texto = format_report(check_detection(ps, arvore))
    assert "esperava a marca DELETED no processo, veio" in texto and "UNSAFE" in texto
