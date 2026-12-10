# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_engine_lifecycle.py
# DESCRIPTION: O motor e reaproveitado entre ciclos sem acumular recursos.
#
#              Observado em campo: um agente rodando ha cerca de duas horas
#              chegou ao ciclo 285 e esgotou o limite de descritores do
#              processo. A partir dali nao conseguia mais abrir nem a chave nem
#              o banco, e as capturas deixaram de ser gravadas SEM que ele
#              parasse.
#
#              Esse e o modo de falha mais perigoso que este projeto ja
#              encontrou: o agente continuava aparentando funcionar enquanto nao
#              produzia mais evidencia alguma. Um agente que morre e visivel na
#              frota; um que emudece leva horas para ser notado, e nesse
#              intervalo o operador acredita estar coletando.
#
#              A causa: _poll_loop roda em uma thread NOVA a cada captura, e
#              chamava open_perf_buffer em cada uma. O BCC abre um descritor por
#              CPU a cada chamada e nao fecha os anteriores.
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
# O VAZAMENTO
# ------------------------------------------------------------------------------
class _CanalFalso(object):
    def __init__(self, nome, abertos):
        self.nome, self.abertos = nome, abertos

    def open_perf_buffer(self, tratador, lost_cb=None):
        self.abertos.append((self.nome, lost_cb))


def _backend_com_bpf_falso():
    """BackendBcc com o objeto BPF trocado por um que conta as aberturas (C-025)."""
    B = pytest.importorskip("src.probes.backend", reason="backend importa bcc")
    abertos = []
    b = B.BackendBcc(log=lambda *_a: None)
    b.bpf = {nome: _CanalFalso(nome, abertos) for nome in
             ("events", "dns_events", "tls_events", "args_events")}
    return b, abertos


def test_the_perf_buffer_is_opened_only_once():
    """
    A guarda e o que impede o acumulo. Sem ela, cada ciclo abre um descritor por
    CPU que nunca sera fechado, e o agente tem prazo de validade. Desde o C-025 a
    guarda mora no motor de sondas (BackendBcc.abrir_canais); medido aqui.
    """
    b, abertos = _backend_com_bpf_falso()
    tratadores = dict((c, lambda *a: None) for c in
                      ("events", "dns_events", "tls_events", "args_events"))
    for _ciclo in range(3):
        b.abrir_canais(tratadores, lambda n: None)
    assert sorted(n for n, _l in abertos) == sorted(tratadores)


def test_the_flag_starts_false():
    """Iniciar como aberto puliaria a unica abertura legitima."""
    b, _abertos = _backend_com_bpf_falso()
    assert b._canais_abertos is False


def test_the_bpf_object_is_also_created_only_once(monkeypatch):
    """
    A guarda do buffer so e valida porque o objeto BPF sobrevive entre ciclos.
    Se ele fosse recriado, o buffer antigo apontaria para um objeto morto.
    """
    E = pytest.importorskip("src.core.engine", reason="engine importa bcc")
    motor = E.SysInspectorEngine.__new__(E.SysInspectorEngine)
    vivo = object()
    motor.backend = vivo
    # D-051: o motor de sondas nasce em criar_motor (CO-RE ou BCC).
    monkeypatch.setattr(E, "criar_motor", lambda *a, **k: (_ for _ in ()).throw(
        AssertionError("recriou o motor de sondas")))
    motor._init_bpf()
    assert motor.backend is vivo


def test_the_reason_is_written_down(codigo):
    """
    O comentario anterior ja dizia "only once" e estava errado, porque a funcao
    roda numa thread nova a cada captura. Sem explicar por que a guarda existe,
    alguem a removeria de novo pelo mesmo raciocinio.
    """
    bloco = codigo.split("def _poll_loop")[1].split("def start")[0]
    assert "thread" in bloco.lower()
    assert "descriptor" in bloco.lower()


# ------------------------------------------------------------------------------
# A ARVORE, QUE TAMBEM E REAPROVEITADA
# ------------------------------------------------------------------------------
def test_the_tree_can_be_emptied_between_captures():
    """
    Mesmo motor, capturas independentes: sem reset a arvore acumulava processos
    ja encerrados e o laudo afirmava que existiam.
    """
    from src.collectors.process_tree import ProcessTree

    arvore = ProcessTree()
    arvore.add_or_update(10, 1, "x", 0, 120)
    arvore.reset()

    assert arvore.nodes == {}
