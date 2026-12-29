# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_fila_sem_espera_fixa.py
# DESCRIPTION: [F-073] The ingestion stores batches in a row while the queue has
#              captures, up to a ceiling per round, and waits only when the queue
#              is empty; until 2026-12-22 it stored one batch and waited 3 seconds.
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import io
import os
from contextlib import closing

from src.core.database import DatabaseManager
from src.core.ingest import IngestQueue, TETO_POR_RODADA, drenar

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
UUID = "11111111-2222-3333-4444-555555555555"


def _fila(tmp_path, quantas, vagas=5):
    db = DatabaseManager(db_path=str(tmp_path / "f.db"), max_snapshots=0, estado_dir=str(tmp_path))
    fila = IngestQueue(db.db_path, max_slots=vagas)
    for i in range(quantas):
        fila.enqueue(UUID, {"bundle": {"i": i}, "custody": {"digest": "d%d" % i}})
    return db, fila


def _gravadas(db):
    with closing(db._get_conn()) as conn:
        return conn.execute("SELECT COUNT(*) FROM snapshots").fetchone()[0]


def test_uma_rodada_esvazia_a_fila_maior_que_um_lote(tmp_path):
    db, fila = _fila(tmp_path, 23)
    assert drenar(fila, db) == 23
    assert _gravadas(db) == 23
    assert fila.next_batch() == []


def test_teto_por_rodada(tmp_path):
    db, fila = _fila(tmp_path, 23)
    assert drenar(fila, db, teto=10) == 10
    assert drenar(fila, db, teto=10) == 10
    assert drenar(fila, db, teto=10) == 3
    assert drenar(fila, db, teto=10) == 0


def test_fila_vazia_devolve_zero(tmp_path):
    db, fila = _fila(tmp_path, 0)
    assert drenar(fila, db) == 0


def test_laco_do_servidor_so_espera_com_a_fila_vazia():
    fonte = io.open(os.path.join(RAIZ, "src/controllers/server_controller.py"), encoding="utf-8").read()
    laco = fonte.split("def _drain():")[1].split("t_queue = threading.Thread")[0]
    assert "drenar(self.queue, self.db, on_stored=depois," in laco
    assert "parar=self.shutdown_event.is_set, ao_esgotar=depois.esgotou)" in laco
    assert "if done < TETO_POR_RODADA:\n                    self.shutdown_event.wait(3)" in laco
    assert TETO_POR_RODADA >= 500


def test_encerramento_para_entre_dois_lotes(tmp_path):
    """[AUD-266] The batch in hand ends; what is left stays in the queue for the next start."""
    db, fila = _fila(tmp_path, 23)
    assert drenar(fila, db, parar=lambda: _gravadas(db) >= 5) == 5
    assert _gravadas(db) == 5 and drenar(fila, db) == 18
