# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_alertas_por_host.py
# DESCRIPTION: [F-676, F-690] An alert is of one host, and leaves the memory after the window.
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================
from src.core.notify import Notifier


def _avisos(monkeypatch, janela=3600):
    n = Notifier({"notify": {"enabled": True, "min_severity": "High", "repeat_window": janela}})
    monkeypatch.setattr(n, "_telegram", lambda texto: True)
    return n


ACHADO = {"fingerprint": "f1", "title": "t", "severity": "Critical"}


def test_mesmo_achado_em_dois_hosts_avisa_os_dois(monkeypatch):
    """[F-676] FAILS on 6a05f87: the second host was never announced."""
    n = _avisos(monkeypatch)
    assert n.notify("web1", [ACHADO], agora=1000.0)["sent"] == 1
    assert n.notify("web2", [ACHADO], agora=1001.0)["sent"] == 1
    assert n.notify("web1", [ACHADO], agora=1002.0)["sent"] == 0


def test_host_com_nome_igual_e_agente_diferente(monkeypatch):
    n = _avisos(monkeypatch)
    assert n.enfileirar("web", [ACHADO], agente="u1") and n.enfileirar("web", [ACHADO], agente="u2")
    n._fila.join()
    assert len(n._avisados) == 2


def test_alerta_fora_da_janela_sai_da_memoria(monkeypatch):
    """[F-690] FAILS on 6a05f87: every different finding stayed for good."""
    n = _avisos(monkeypatch, janela=60)
    for i in range(50):
        n.notify("h", [dict(ACHADO, fingerprint="f%d" % i)], agora=1000.0 + i)
    n.notify("h", [dict(ACHADO, fingerprint="z")], agora=2000.0)
    assert len(n._avisados) == 1
