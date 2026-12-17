# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_capabilities.py
# DESCRIPTION: What each host can measure, and what it can exercise.
#
# Without this answer, "agent X did not report scenario Y" is ambiguous between two OPPOSITE things: detection failed,
# or
# the host never had a way to generate that scenario. Both produce exactly the same visible result, and that ambiguity
# consumed a whole diagnosis in the lab before it was found that one of the machines simply had no compiler.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import io
import re
import os


from src.core.capabilities import (describe_host, detection_capabilities,
                                   generation_capabilities, missing_for_scenarios,
                                   summarize, FERRAMENTAS_DE_CENARIO)

FONTE = os.path.join("src", "controllers", "server_controller.py")


# ------------------------------------------------------------------------------
# AS DUAS PERGUNTAS
# ------------------------------------------------------------------------------
def test_the_two_sides_stay_separate():
    """
    Merging detection and generation would lose the distinction between "did not see" and "had no way to see", which
    is
    exactly what this module exists to preserve.
    """
    retrato = describe_host()
    assert "detect" in retrato
    assert "generate" in retrato


def test_detection_reports_whether_ebpf_is_available():
    """
    Without eBPF the capture shrinks to what /proc shows. That must be stated, not assumed by whoever reads the
    report.
    """
    assert "ebpf" in detection_capabilities()


def test_detection_reports_privilege():
    """
    An agent without root produces an incomplete report WITHOUT an apparent error, which is the failure mode this
    project
    avoids the most.
    """
    assert "root" in detection_capabilities()


def test_generation_covers_every_tool_the_scenario_uses():
    """
    A tool missing from this list would never be reported, and the gap it causes in the scenario would stay
    unexplained.
    """
    gerar = generation_capabilities()
    for ferramenta in ("gcc", "podman", "tc", "iptables"):
        assert ferramenta in gerar
    assert set(gerar) == set(FERRAMENTAS_DE_CENARIO)


# ------------------------------------------------------------------------------
# A LEITURA
# ------------------------------------------------------------------------------
def test_missing_tools_are_named():
    """Saying "limited" without saying what is missing helps nobody act."""
    caps = {"generate": {"gcc": False, "podman": False, "tc": True}}
    assert missing_for_scenarios(caps) == ["gcc", "podman"]


def test_a_complete_host_lists_nothing_missing():
    caps = {"generate": {"gcc": True, "podman": True}}
    assert missing_for_scenarios(caps) == []


def test_the_summary_warns_when_ebpf_is_absent():
    """It is the most important information of the row: it changes how much everything that agent produces is worth."""
    resumo = summarize({"detect": {"ebpf": False, "root": True}, "generate": {}})
    assert "SEM eBPF" in resumo


def test_the_summary_warns_when_running_without_privilege():
    resumo = summarize({"detect": {"ebpf": True, "root": False}, "generate": {}})
    assert "SEM root" in resumo


def test_an_agent_that_never_reported_is_not_treated_as_incapable():
    """
    An agent older than this version does not send capabilities. Showing it as incapable would charge as absence what
    is
    only protocol silence.
    """
    assert "desconhecidas" in summarize({})


# ------------------------------------------------------------------------------
# THE PATH TO THE SCREEN
# ------------------------------------------------------------------------------
def test_the_agent_sends_capabilities_in_the_check_in():
    fonte = io.open(os.path.join("src", "core", "outbox.py"),
                    encoding="utf-8").read()
    assert "capabilities" in fonte
    assert "describe_host" in fonte


def test_the_server_stores_what_it_receives():
    fonte = io.open(os.path.join("src", "core", "database.py"),
                    encoding="utf-8").read()
    assert "def set_capabilities" in fonte
    assert "def get_capabilities" in fonte


def test_the_server_exposes_the_screen():
    codigo = io.open(FONTE, encoding="utf-8").read()
    assert "'/capabilities'" in codigo
    assert "_serve_capabilities" in codigo


def test_the_screen_explains_why_limited_is_not_failure():
    """
    Without this sentence the analyst guesses, and guessing wrong here leads to treating a healthy host as
    compromised, or
    the opposite.
    """
    codigo = io.open(FONTE, encoding="utf-8").read()
    bloco = codigo.split("def corpo_das_capacidades")[1].split("def coletas_com_instalacao")[0]
    # A long sentence comes in neighboring literals; join before searching.
    bloco = re.sub(r"\"\s*\n\s*\"", "", bloco)
    assert "nao acusa menos por" in bloco
    assert "nao tem como gerar" in bloco
