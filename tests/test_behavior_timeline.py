# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_behavior_timeline.py
# DESCRIPTION: Behavior over time, not the picture of one instant.
#
# A capture answers "this was running". The question that decides the response to an incident is another: "did this run
# once or does it always run?". An artifact that reappears every few minutes has active persistence and will come back
# after being killed; one that appeared a single time may have been a manual action. These are different incidents, and
# the difference only shows when looking at several captures.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import io
import os

import pytest

from src.core.snapshot_diff import (build_timeline, classify, summarize_risk,
                                    ROTULO_CRITICO, ROTULO_REDE, ROTULO_ROOT,
                                    ROTULO_ORFAO)

FONTE = os.path.join("src", "controllers", "server_controller.py")


def _captura(cmds):
    return {"processes": dict(
        (i, {"pid": 100 + i, "cmd": c, "anomaly_score": 0})
        for i, c in enumerate(cmds))}


# ------------------------------------------------------------------------------
# RECORRENCIA
# ------------------------------------------------------------------------------
def test_a_command_seen_in_every_capture_is_counted():
    """
    The case that motivated the screen: knowing the same artifact ran several times over time, not just that it
    existed at
    one instant.
    """
    capturas = [_captura(["miner"]), _captura(["miner"]), _captura(["miner"])]
    linha = build_timeline(capturas)[0]

    assert linha["cmd"] == "miner"
    assert linha["count"] == 3


def test_a_one_off_command_is_not_listed():
    """
    Appearing a single time does not make a behavior. Listing it would fill the screen with the whole system and hide
    what
    actually repeats.
    """
    capturas = [_captura(["bash", "efemero"]), _captura(["bash"])]
    assert [r["cmd"] for r in build_timeline(capturas)] == ["bash"]


def test_which_captures_contained_it_are_recorded():
    """
    Knowing HOW MANY times is not enough: the distribution over time tells something constant from something that came
    back
    after vanishing.
    """
    capturas = [_captura(["miner"]), _captura([]), _captura(["miner"])]
    assert build_timeline(capturas)[0]["captures"] == [0, 2]


def test_the_same_command_twice_in_one_capture_counts_once():
    """
    A command with several simultaneous instances did not run several TIMES: the column measures presence over time,
    not
    quantity.
    """
    payload = {"processes": {1: {"pid": 1, "cmd": "miner"},
                             2: {"pid": 2, "cmd": "miner"}}}
    assert build_timeline([payload, payload])[0]["count"] == 2


def test_the_riskiest_recurring_command_comes_first():
    """Active persistence is the combination of repeating a lot with high risk."""
    def _cap(score):
        return {"processes": {1: {"pid": 1, "cmd": "banal", "anomaly_score": 0},
                              2: {"pid": 2, "cmd": "miner",
                                  "anomaly_score": score}}}
    linhas = build_timeline([_cap(90), _cap(90)])
    assert linhas[0]["cmd"] == "miner"


def test_the_highest_score_ever_seen_is_kept():
    """
    An artifact may go unnoticed in one capture and be caught in the next. Keeping the highest risk ever observed
    keeps the
    latest, and possibly incomplete, reading from erasing what was already known.
    """
    baixo = {"processes": {1: {"pid": 1, "cmd": "x", "anomaly_score": 5}}}
    alto = {"processes": {1: {"pid": 1, "cmd": "x", "anomaly_score": 95}}}
    assert build_timeline([alto, baixo])[0]["max_score"] == 95


def test_empty_history_does_not_break():
    assert build_timeline([]) == []
    assert build_timeline([None, {}]) == []


# ------------------------------------------------------------------------------
# READING OF EACH PROCESS
# ------------------------------------------------------------------------------
def test_high_risk_is_labelled():
    """
    The criterion is the SIGNAL present, not the size of the number: 8+2 is a deleted binary running from a writable
    directory. The numeric threshold that existed here (>= 70) measured the sum of a bit field and so left exactly
    this
    case out, while promoting a defunct process (128).
    """
    assert ROTULO_CRITICO in classify({"alert_score": 8 + 2})


def test_a_defunct_process_alone_is_not_critical():
    assert ROTULO_CRITICO not in classify({"alert_score": 128})


def test_a_quiet_process_gets_no_labels():
    """Rotular tudo equivale a nao rotular nada."""
    assert classify({"pid": 5, "ppid": 4, "uid": 1000}) == []


def test_network_activity_is_labelled():
    """
    "Born in an odd way" almost always goes through the network: a new process with an active connection is something
    other
    than a local utility.
    """
    assert ROTULO_REDE in classify({"connections": ["10.0.0.1:4444"]})


def test_running_as_root_is_labelled():
    assert ROTULO_ROOT in classify({"uid": 0})


def test_a_reparented_process_is_labelled():
    """
    A parent equal to init means whoever created it already died: the chain that would explain the origin was lost,
    and
    that is information.
    """
    assert ROTULO_ORFAO in classify({"pid": 900, "ppid": 1})


def test_init_itself_is_not_called_reparented():
    assert ROTULO_ORFAO not in classify({"pid": 1, "ppid": 1})


def test_risk_summary_counts_what_needs_attention():
    """
    Counts by the SIGNALS present. The values used before (90, 10, 75) were numbers chosen around a threshold that no
    longer exists, because the field is a set of bits and not a magnitude.
    """
    itens = [{"alert_score": 8 + 2},  # deleted binary in /dev/shm: yes
             {"alert_score": 128},  # defunct process: no
             {"alert_score": 4},  # network tool: no
             {"alert_score": 32 + 256}]  # mineracao + imutavel juntos: sim
    assert summarize_risk(itens) == 2


# ------------------------------------------------------------------------------
# A TELA
# ------------------------------------------------------------------------------
@pytest.fixture(scope="module")
def codigo():
    return io.open(FONTE, encoding="utf-8").read()


def test_history_shows_the_timeline(codigo):
    assert "_render_timeline" in codigo
    assert "build_timeline" in codigo


def test_timeline_window_is_bounded(codigo):
    """
    Each capture of the timeline requires decrypting a whole report. Without a limit, opening the page would become
    heavy
    work on the server.
    """
    assert "JANELA_TIMELINE" in codigo


TELA = io.open(os.path.join("src", "controllers", "tela_comparacao.py"), encoding="utf-8").read()


def test_diff_labels_each_process(codigo):
    """The screen must answer "is any of these critical?" without opening the report."""
    bloco = TELA.split("def _sinais")[1].split("def _linha_de_achado")[0]
    assert "classify(proc)" in bloco


def test_diff_shows_where_a_new_process_came_from(codigo):
    """
    A new process matters less by itself than by who created it: a shell born from a web server is not the same as a
    shell
    born from a login.
    """
    bloco = TELA.split("def _sinais")[1].split("def _linha_de_achado")[0]
    assert "criado por" in bloco


def test_diff_says_when_the_parent_is_missing(codigo):
    """Not finding the parent is a relevant fact, not a blank field."""
    bloco = TELA.split("def _sinais")[1].split("def _linha_de_achado")[0]
    assert "a origem se perdeu" in bloco
