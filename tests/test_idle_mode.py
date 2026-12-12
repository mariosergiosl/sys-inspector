# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_idle_mode.py
# DESCRIPTION: The agent idle mode (C-105): the heavy capture is no longer mandatory on every cycle and happens for a
# reason.
#
# WHY: Until v1.2.0 the daemon was not idle at all. It ran collect_and_store (eBPF, inventory, findings, encryption) on
# EVERY cycle and only then talked to the server. On a large set of hosts that is paying the cost of forensics all the
# time on machines where nothing happened.
#
# WHAT IT PROVES: the decision to capture, which is the heart of the item, without starting eBPF. The deciding function
#                 is
# pure: it looks at configuration and clock, and returns the reason or None. Testing it in isolation is what allows
# covering the bad case (the agent that does NOT capture) without a kernel nearby.
#
# The bad case is what matters here. An agent that captures too little raises no alarm: it simply stays quiet, and quiet
# is exactly what is expected of it. That is why each case below also checks that the ABSENCE of a capture comes with
# the
# explanation (D-020).
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import io
import os
import time

import pytest

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _fonte(caminho):
    """Reads a project file as text, tolerating stray bytes."""
    with io.open(os.path.join(RAIZ, caminho), encoding="utf-8",
                 errors="replace") as fh:
        return fh.read()


def _agente(idle_mode=True, capture_every=3600, ultima=None):
    """
    A holder with the minimum the decision uses, without building the controller.

    The actual DaemonController loads the public key, opens the database and instantiates the outbox in __init__. None
    of
    that takes part in the decision to capture, and requiring all of it would make the test depend on the lab exactly
    at the
    point that must be cheap to exercise.
    """
    mod = pytest.importorskip(
        "src.controllers.daemon_controller",
        reason="o controlador importa o coletor, que exige pwd (Linux)")

    class _Portador(object):
        _motivo_para_capturar = mod.DaemonController._motivo_para_capturar
        _porque_nao_capturou = mod.DaemonController._porque_nao_capturou

    portador = _Portador()
    portador.idle_mode = idle_mode
    portador.capture_every = capture_every
    portador._ultima_captura = ultima
    return portador


# ==============================================================================
# THE DEFAULT DOES NOT CHANGE FOR WHOEVER DID NOT ASK
# ==============================================================================

def test_com_o_modo_desligado_captura_em_todo_ciclo():
    """
    LOSS OF FUNCTIONALITY this item must not cause. With idle_mode off, which is the default, the behavior is exactly
    the one
    from before: capture on every cycle, always.
    """
    agente = _agente(idle_mode=False, ultima=time.time())
    assert agente._motivo_para_capturar() == "mode-off"


def test_o_modo_nasce_desligado_na_configuracao():
    """
    Turning it on changes what a deployed agent does. That is a decision of the operator, and not a side effect of
    updating
    the tool, by the same criterion already applied to directed acquisition.
    """
    cfg = _fonte("conf/config.yaml")
    assert "idle_mode: false" in cfg, (
        'idle mode started being born ON in the configuration (C-105)')


def test_o_padrao_do_codigo_tambem_e_desligado():
    """
    An old configuration, without the new key, must not inherit the mode on. The agent nobody touched must keep
    behaving as
    before.
    """
    src = _fonte("src/controllers/daemon_controller.py")
    assert "get('idle_mode', False)" in src, (
        'the idle mode default stopped being off in the code (C-105)')


# ==============================================================================
# WHEN THE CAPTURE HAPPENS
# ==============================================================================

def test_a_primeira_captura_sai_no_primeiro_ciclo():
    """
    Without this, a freshly installed agent would stay invisible in the panel until the first cadence expired, and
    whoever
    installed it would conclude the install failed. "Never captured" is different from "a long time ago".
    """
    assert _agente(ultima=None)._motivo_para_capturar() == "first"


def test_a_cadencia_vencida_dispara_a_captura():
    """It is what keeps the historical series alive on a host where nothing happens."""
    agente = _agente(capture_every=60, ultima=time.time() - 61)
    assert agente._motivo_para_capturar() == "schedule"


def test_a_cadencia_no_limite_exato_dispara():
    """
    The limit is inclusive. A cycle that falls exactly on the cadence must capture, otherwise the capture slips a
    whole cycle
    each round and the series drifts backwards without anyone noticing.
    """
    agente = _agente(capture_every=60, ultima=time.time() - 60)
    assert agente._motivo_para_capturar() == "schedule"


def test_dentro_da_cadencia_nao_captura():
    """
    FAILS ON THE DEFECTIVE VERSION: before C-105 there was no decision at all, the heavy capture ran on every cycle.
    """
    agente = _agente(capture_every=3600, ultima=time.time() - 10)
    assert agente._motivo_para_capturar() is None


def test_cadencia_zero_deixa_a_captura_so_por_comando():
    """
    DECLARED SCENARIO: with capture_every=0 the agent only captures when the analyst asks. It is a legitimate choice
                       for a
    large set of hosts, and it must work without becoming "never captures again" by accident.
    """
    agente = _agente(capture_every=0, ultima=time.time())
    assert agente._motivo_para_capturar() is None


# ==============================================================================
# THE AGENT THAT DOES NOT CAPTURE MUST SAY WHY
# ==============================================================================

def test_ciclo_sem_captura_explica_quanto_falta():
    """
    D-020 applied to the log. An idle agent that logs nothing is indistinguishable from a stuck agent, and whoever
    looks at
    the log at three in the morning has no way to tell the difference.
    """
    agente = _agente(capture_every=600, ultima=time.time() - 100)
    frase = agente._porque_nao_capturou()
    assert "proxima captura" in frase
    assert "600" in frase, "a frase nao diz qual e a cadencia configurada"


def test_a_conta_do_tempo_que_falta_nunca_e_negativa():
    """
    ADVERSE SCENARIO: the host clock may go backwards, and an agent saying the next capture comes in minus twenty
                      seconds is
    worse than a silent agent, because it looks like a defect where there is only a clock.
    """
    agente = _agente(capture_every=60, ultima=time.time() - 9999)
    assert "-" not in agente._porque_nao_capturou()


def test_cadencia_desligada_diz_que_esta_desligada():
    """"It will never capture by itself" is information too important to stay implicit in a number."""
    frase = _agente(capture_every=0, ultima=time.time())._porque_nao_capturou()
    assert "cadencia desligada" in frase
    assert "comando do analista" in frase


def test_o_laco_registra_a_ausencia_de_captura():
    """The sentence existing is not enough: the loop must write it."""
    src = _fonte("src/controllers/daemon_controller.py")
    assert "self._porque_nao_capturou()" in src, (
        'the loop stopped logging why it did not capture (C-105)')
    assert "[IDLE]" in src


# ==============================================================================
# COLLISION WITH WHAT ALREADY EXISTED
# ==============================================================================

def test_a_captura_sob_demanda_reinicia_a_cadencia():
    """
    COLLISION with the analyst command: without restarting the cadence, a requested capture would be followed, seconds
    later, by another one by schedule. Two nearly identical captures in the series, and the cost the mode exists to
    avoid paid
    twice exactly when someone is looking.
    """
    src = _fonte("src/controllers/daemon_controller.py")
    inicio = src.index("if nome == CMD_COLLECT:")
    bloco = src[inicio:inicio + 900]
    assert "self._ultima_captura = time.time()" in bloco, (
        "a captura sob demanda nao reinicia mais a cadencia (C-105)")


def test_a_captura_de_cenario_tambem_reinicia_a_cadencia():
    """Same reason, through the chaos scenario path."""
    src = _fonte("src/controllers/daemon_controller.py")
    inicio = src.index("elif nome == CMD_CHAOS_COLLECT:")
    bloco = src[inicio:inicio + 900]
    assert "self._ultima_captura = time.time()" in bloco


def test_o_ciclo_unico_captura_mesmo_com_o_modo_ligado():
    """
    COLLISION with --once: a one-off run must capture, and with the mode on it falls in the "first" case, because
    there was
    never a capture in this run. If this case breaks, `--mode daemon --once` becomes a command that does nothing,
    which is
    the worst possible failure for a one-off use.
    """
    assert _agente(idle_mode=True, ultima=None)._motivo_para_capturar() == "first"


def test_o_laco_so_marca_a_captura_quando_ela_ocorreu():
    """
    The last capture stamp goes in AFTER collect_and_store, and not before. Stamping before, a capture that failed
    would
    postpone the next one by the whole cadence, and the agent would spend an hour without capturing because of an
    error that
    lasted one second.
    """
    src = _fonte("src/controllers/daemon_controller.py")
    inicio = src.index("motivo = self._motivo_para_capturar()")
    # 2026-11-24: escalation branch (F-241); 2026-11-30: escalation recipe (C-115).
    bloco = src[inicio:inicio + 2200]
    # Revised on 2026-11-24 (F-241): the single call carries the escalation label.
    pos_coleta = bloco.index("self.collect_and_store(engine, ")
    pos_marca = bloco.index("self._ultima_captura = time.time()")
    assert pos_coleta < pos_marca, (
        'the last capture stamp moved to BEFORE the capture (C-105)')
