# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_engine_lifecycle.py
# DESCRIPTION: The engine is reused between cycles without accumulating resources.
#
# Observed on a deployed agent: an agent running for about two hours reached cycle 285 and exhausted the process
# descriptor
# limit. From then on it could no longer open the key or the database, and captures stopped being stored WITHOUT it
# stopping.
#
# That is the most dangerous failure mode this project has found: the agent kept looking like it worked while producing
# no
# evidence at all. An agent that dies is visible among the hosts; one that goes silent takes hours to be noticed, and in
# that interval the operator believes collection is running.
#
# The cause: _poll_loop runs in a NEW thread at each capture, and called open_perf_buffer in each one. BCC opens one
# descriptor per CPU at each call and does not close the previous ones.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import io
import os

import pytest

FONTE = os.path.join("src", "core", "engine.py")


@pytest.fixture(scope="module")
def codigo():
    return io.open(FONTE, encoding="utf-8").read()


# ------------------------------------------------------------------------------
# THE LEAK
# ------------------------------------------------------------------------------
class _CanalFalso(object):
    def __init__(self, nome, abertos):
        self.nome, self.abertos = nome, abertos

    def open_perf_buffer(self, tratador, page_cnt=64, lost_cb=None):
        self.abertos.append((self.nome, lost_cb))


def _backend_com_bpf_falso():
    """BackendBcc with the BPF object replaced by one that counts the openings (C-025)."""
    B = pytest.importorskip("src.probes.backend", reason="backend importa bcc")
    abertos = []
    b = B.BackendBcc(log=lambda *_a: None)
    b.bpf = {nome: _CanalFalso(nome, abertos) for nome in
             ("events", "events_raros", "dns_events", "tls_events", "args_events", "events_de_root", "args_de_root")}
    return b, abertos


def test_the_perf_buffer_is_opened_only_once():
    """
    The guard is what prevents the build-up. Without it, each cycle opens a descriptor per CPU that will never be
    closed, and
    the agent has an expiry date. Since C-025 the guard lives in the probe engine (BackendBcc.abrir_canais); measured
    here.
    """
    b, abertos = _backend_com_bpf_falso()
    tratadores = dict((c, lambda *a: None) for c in
                      ("events", "dns_events", "tls_events", "args_events"))
    for _ciclo in range(3):
        b.abrir_canais(tratadores, lambda *_a: None)
    assert sorted(n for n, _l in abertos) == sorted(
        list(tratadores) + ["events_raros", "events_de_root", "args_de_root"])


def test_the_flag_starts_false():
    """Iniciar como aberto puliaria a unica abertura legitima."""
    b, _abertos = _backend_com_bpf_falso()
    assert b._canais_abertos is False


def test_the_bpf_object_is_also_created_only_once(monkeypatch):
    """
    The buffer guard is only valid because the BPF object survives between cycles. If it were recreated, the old
    buffer would
    point to a dead object.
    """
    E = pytest.importorskip("src.core.engine", reason="engine importa bcc")
    motor = E.SysInspectorEngine.__new__(E.SysInspectorEngine)
    vivo = object()
    motor.backend = vivo
    # D-051: the probe engine is born in criar_motor (CO-RE or BCC).
    monkeypatch.setattr(E, "criar_motor", lambda *a, **k: (_ for _ in ()).throw(
        AssertionError("recriou o motor de sondas")))
    motor._init_bpf()
    assert motor.backend is vivo


def test_the_reason_is_written_down(codigo):
    """
    The previous comment already said "only once" and was wrong, because the function runs in a new thread at each
    capture.
    Without explaining why the guard exists, someone would remove it again by the same reasoning.
    """
    bloco = codigo.split("def _poll_loop")[1].split("def start")[0]
    assert "thread" in bloco.lower()
    assert "descriptor" in bloco.lower()


# ------------------------------------------------------------------------------
# THE TREE, WHICH IS ALSO REUSED
# ------------------------------------------------------------------------------
def test_the_tree_can_be_emptied_between_captures():
    """
    Same engine, independent captures: without a reset the tree accumulated processes already ended and the report
    claimed
    they existed.
    """
    from src.collectors.process_tree import ProcessTree

    arvore = ProcessTree()
    arvore.add_or_update(10, 1, "x", 0, 120)
    arvore.reset()

    assert arvore.nodes == {}
