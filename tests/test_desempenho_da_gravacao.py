# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_desempenho_da_gravacao.py
# DESCRIPTION: [F-073] Short speed test for the CI: 200 captures of 170 events go through the
#              queue and the timeline. The ceiling is loose on purpose, several times the time
#              measured in the lab, so that only a large loss of speed fails; the measured
#              capacity comes from tools/simulate_agents.py, on a server of its own.
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import time

from src.core import ingest
from src.core.database import DatabaseManager
from src.core.events import EventStore

CAPTURAS = 200
EVENTOS = 170
TETO_S = 40.0


def test_duzentas_capturas_guardadas_dentro_do_teto(tmp_path):
    base = str(tmp_path / "server.db")
    banco, fila, eventos = DatabaseManager(db_path=base), ingest.IngestQueue(base), EventStore(base)
    inicio = time.time()
    for n in range(CAPTURAS):
        agente = "agente-%d" % (n % 50)
        assert fila.grant_slots(agente, pending=1)["slots"] >= 1 or n >= fila.max_slots * 20
        fila.enqueue(agente, {"bundle": {"cipher": "x" * 40000},
                              "metrics": {"score": 10, "cpu": 1, "mem": 2, "pids": 130},
                              "custody": {"digest": "d%d" % n, "previous_digest": "0" * 64},
                              "findings_summary": {}})
        eventos.add([{"ts": 1000.0 + n + e / 1000.0, "type": "exec", "agent_uuid": agente,
                      "subject": "processo %d" % e, "detail": {"pid": e}} for e in range(EVENTOS)])
    while fila.stats()["pending"]:
        ingest.process_batch(fila, banco)
    gasto = time.time() - inicio
    assert len(eventos.timeline(limit=CAPTURAS * EVENTOS + 1)) == CAPTURAS * EVENTOS
    assert gasto < TETO_S, "%.1f s for %d captures" % (gasto, CAPTURAS)
