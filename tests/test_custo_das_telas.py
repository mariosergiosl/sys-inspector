# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_custo_das_telas.py
# DESCRIPTION: What a screen reads does not grow with the number of hosts, of requests or of
#              captures kept (F-711 to F-715, F-779).
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================
import time

import pytest

from src.controllers import server_controller as srv
from src.core import commands, correlation, custody, events


@pytest.fixture
def fila(tmp_path):
    f = commands.CommandQueue(str(tmp_path / "c.db"))
    f.enqueue("u1", "chaos", {})
    f.enqueue("u2", "scap", {})
    with f._conn() as conn:
        for i in range(400):
            conn.execute("INSERT INTO agent_commands (agent_uuid, command, status, created_at) VALUES (?, ?, ?, ?)",
                         ("u%d" % (i % 3), "collect", "DONE", time.time()))
        conn.commit()
    return f


def test_pedido_antigo_nao_some_atras_dos_de_outro_tipo(fila):
    """[F-715, F-712, F-779] FAILS on 6a05f87: 400 captures hid the scenario and the SCAP request."""
    assert [c["agent_uuid"] for c in fila.list_for(None, limit=200, command="chaos")] == ["u1"]
    assert set(fila.ultimos("scap")) == set(["u2"]) and set(fila.ultimos()) == set(["u0", "u1", "u2"])
    assert fila.ultimos()["u1"]["command"] == "collect"
    assert fila.pendentes_por_agente() == {"u1": 1, "u2": 1}


def test_correlacao_nao_cresce_com_o_quadrado_dos_eventos():
    """[F-713] FAILS on 6a05f87: 8,000 events took the square of it in comparisons."""
    evs = []
    for i in range(4000):
        for tipo in (events.EV_PROCESS_START, events.EV_PERSISTENCE):
            ev = events.make_event(1000.0 + i * 0.01, tipo, "u", "/tmp/x%d" % i, {})
            ev["corrected_ts"] = ev["ts"]
            evs.append(ev)
    inicio = time.time()
    achados = correlation.rule_persistence_after_activity(evs)
    assert len(achados) == 4000 and time.time() - inicio < 3
    assert achados[7].evidence["processo"] == "/tmp/x7"


def test_correlacao_continua_por_host_e_dentro_da_janela():
    def ev(tipo, host, ts):
        e = events.make_event(ts, tipo, host, "/tmp/x", {})
        e["corrected_ts"] = ts
        return e
    base = [ev(events.EV_PROCESS_START, "a", 100.0)]
    regra = correlation.rule_persistence_after_activity
    assert regra(base + [ev(events.EV_PERSISTENCE, "a", 400.0)]) and not regra(base + [ev(events.EV_PERSISTENCE, "a", 401.0)])
    assert not regra(base + [ev(events.EV_PERSISTENCE, "b", 101.0)]) and not regra(base + [ev(events.EV_PERSISTENCE, "a", 99.0)])


def test_custodia_conferida_uma_vez_por_conteudo(monkeypatch):
    """[F-711] The second opening does not repeat the signatures; another key or record does."""
    vezes = []
    monkeypatch.setattr(custody, "conferencia_viva", lambda *a: vezes.append(a) or {"assinatura": "x", "carimbo": "y"})
    custody._CONFERIDAS.clear()
    for registro, chave in (({"digest": "1"}, None), ({"digest": "1"}, None), ({"digest": "2"}, None), ({"digest": "1"}, {"k": 1})):
        custody.conferencia_viva_guardada(registro, chave, None)["assinatura"] = "mudado"
    assert len(vezes) == 3 and custody.conferencia_viva_guardada({"digest": "1"}, None)["assinatura"] == "x"
    custody._CONFERIDAS.clear()


def test_processos_do_historico_sao_abertos_uma_vez():
    """[F-714]"""
    class _C(object):
        abertas = 0

        def decrypt(self, bundle):
            self.abertas += 1
            return {"processes": {"1": {"cmd": "a", "pid": 1, "anomaly_score": 0},
                                  "2": {"cmd": "a", "pid": 2, "anomaly_score": 8}, "3": {"cmd": ""}}}
    c = _C()
    srv._PROCESSOS_LIDOS.clear()
    lidos = [srv.processos_para_comparar(c, {"d": 1}) for _ in range(3)]
    assert c.abertas == 1 and lidos[2]["processes"] == {"2": {"cmd": "a", "pid": 2, "anomaly_score": 8}}
    assert srv.processos_para_comparar(c, None) is None
    srv._PROCESSOS_LIDOS.clear()
