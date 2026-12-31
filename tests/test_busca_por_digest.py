# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_busca_por_digest.py
# DESCRIPTION: [F-912] The server looked for a digest by reading every capture of
#              the host. With 14 thousand captures (22 GB of database) each search
#              took 20 seconds: at the contact the agent gave up in 15, never
#              delivered, and its queue stopped; at the delivery the server read
#              everything again for each capture.
#
#              What is checked is the plan of the query, and not the time. The
#              cases run on SQLite and, with SI_PG_DSN, on PostgreSQL.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import time
from contextlib import closing

import pytest

from src.core import database, sqldb
from src.core.database import DatabaseManager

DSN = os.environ.get("SI_PG_DSN", "")
QUANTAS = 3000


class _Anota(object):
    """Connection that keeps the queries it runs."""

    def __init__(self, conn, lidas):
        self.__dict__.update(_c=conn, _lidas=lidas)

    def __getattr__(self, nome):
        return getattr(self._c, nome)

    def execute(self, sql, parametros=()):
        self._lidas.append((sql, parametros))
        return self._c.execute(sql, parametros)


@pytest.fixture(params=["sqlite", "postgresql"])
def db(request, tmp_path):
    destino = str(tmp_path / "s.db")
    if request.param == "postgresql":
        if not DSN or sqldb.psycopg2 is None:
            pytest.skip("SI_PG_DSN nao definido ou psycopg2 ausente")
        with closing(sqldb.psycopg2.connect(DSN)) as con:
            con.autocommit = True
            con.cursor().execute("DROP SCHEMA public CASCADE; CREATE SCHEMA public")
        destino = DSN
    base = DatabaseManager(db_path=destino, max_snapshots=0, estado_dir=str(tmp_path))
    # The rows of a database of an older version: written before the indexes exist.
    with closing(base._get_conn()) as con:
        con.executemany(
            "INSERT INTO snapshots (agent_uuid, timestamp, json_blob, digest, previous_digest, custody, custody_check) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            [("h%d" % (i % 2), 1000.0 + i, "x", "d%d" % i, "d%d" % (i - 2), '{"digest": "d%d"}' % i, "{}")
             for i in range(QUANTAS)])
        con.commit()
    yield base
    sqldb.fechar_ociosas()


BUSCAS = {
    "confirma": (lambda b: b.digests_present(["d2", "d3", "d4", "nunca"], "h0"), ["d2", "d4"], "idx_snap_digest"),
    "guardada": (lambda b: b.captura_guardada("h0", "d8")["custody"], {"digest": "d8"}, "idx_snap_digest"),
    "custodia": (lambda b: b.get_custody_by_digest("h1", "d9"), {"digest": "d9"}, "idx_snap_digest"),
    "elo": (lambda b: b.refazer_elo_seguinte("h0", "d10", lambda c: {"visto": 1}), 1, "idx_snap_elo"),
}


@pytest.mark.parametrize("nome", sorted(BUSCAS))
def test_search_by_digest_does_not_read_every_capture_of_the_host(db, nome, monkeypatch):
    """FAILS on 1cb654a: the plan has only the agent, or no index at all."""
    buscar, esperado, indice = BUSCAS[nome]
    assert buscar(db) == esperado, "same answer before the index"
    assert db.prepare_screens() is True
    if db.motor == sqldb.MOTOR_POSTGRESQL:
        with closing(db._get_conn()) as con:
            con.execute("ANALYZE snapshots")
    abrir, lidas = db._get_conn, []
    monkeypatch.setattr(db, "_get_conn", lambda: _Anota(abrir(), lidas))
    assert buscar(db) == esperado
    consultas = [(s, p) for s, p in lidas if s.startswith("SELECT") and "digest" in s.split("WHERE")[1]]
    assert len(consultas) == 1
    explicar = "EXPLAIN " if db.motor == sqldb.MOTOR_POSTGRESQL else "EXPLAIN QUERY PLAN "
    with closing(abrir()) as con:
        plano = " | ".join(str(r[-1]) for r in con.execute(explicar + consultas[0][0], consultas[0][1]).fetchall())
    assert indice in plano, plano
    if db.motor == sqldb.MOTOR_SQLITE:
        assert "digest=?" in plano.split(indice)[1], plano


def test_storing_a_capture_does_not_read_the_history_of_the_host(tmp_path, monkeypatch):
    """
    [F-914] FAILS on f0972c0: the link of each capture was looked for in the rows of every
    capture of the host. Any other query of the reception that does it fails here too.
    """
    pytest.importorskip("src.controllers.server_controller")
    from src.core import custody
    from src.core.ingest import IngestQueue, process_batch
    from tests.test_ingestao_tenta_de_novo import _servidor
    base = DatabaseManager(db_path=str(tmp_path / "s.db"), max_snapshots=0, estado_dir=str(tmp_path))
    fila, depois = IngestQueue(base.db_path), _servidor(tmp_path, base)
    assert base.prepare_screens() is True
    lidas, abrir, anterior = [], sqldb.conectar, None

    def _conectar(destino):
        con = abrir(destino)
        con.set_trace_callback(lambda sql: lidas.append(sql))
        return con
    monkeypatch.setattr(sqldb, "conectar", _conectar)
    for i in range(3):
        registro = custody.build_record({"i": i}, "h0", "t", anterior)
        anterior = registro["digest"]
        fila.enqueue("h0", {"bundle": {"i": i}, "custody": registro})
        assert process_batch(fila, base, on_stored=depois) == 1
        assert base.digests_present([anterior], "h0") == [anterior]
        base.update_agent_status("h0", "ONLINE", hostname="h")
        assert base.get_previous_snapshot_id("h0", i + 1) == (i or None)
    monkeypatch.setattr(sqldb, "conectar", abrir)
    consultas = sorted(set(s for s in lidas if " snapshots " in s and s.lstrip()[:6] in ("SELECT", "UPDATE", "DELETE")))
    assert len(consultas) > 5
    with closing(base._get_conn()) as con:
        for sql in consultas:
            for linha in con.execute("EXPLAIN QUERY PLAN " + sql).fetchall():
                passo = linha[-1]
                if "snapshots" in passo and "INTEGER PRIMARY KEY" not in passo and "COVERING INDEX" not in passo:
                    assert "agent_uuid=? AND" in passo or not passo.startswith("SCAN") and "INDEX" not in passo, (
                        sql, passo)


def test_the_previous_capture_with_content(db):
    """Tombstones are passed over, in more than one page of ids; the other agent does not count."""
    with closing(db._get_conn()) as con:
        ids = [r[0] for r in con.execute("SELECT id FROM snapshots WHERE agent_uuid = 'h0' ORDER BY id").fetchall()]
        con.execute("UPDATE snapshots SET json_blob = ? WHERE agent_uuid = 'h0' AND id > ?",
                    (database.TOMBSTONE, ids[-131]))
        con.commit()
    assert db.get_previous_snapshot_id("h0", ids[-1]) == ids[-131]
    assert db.get_previous_snapshot_id("h0", ids[0]) is None
    assert db.get_previous_snapshot_id("nenhum", ids[-1]) is None


def test_a_digest_of_any_size_does_not_stop_the_index(db):
    """The digest comes from the agent; an ordinary index of PostgreSQL refuses a long text."""
    grande = "".join(chr(33 + (i * i * 7 + i // 90) % 90) for i in range(60000))
    db.insert_snapshot({"a": 1}, agent_uuid="h0", custody={"digest": grande, "previous_digest": grande})
    assert db.prepare_screens() is True
    db.insert_snapshot({"a": 1}, agent_uuid="h0", custody={"digest": grande + "b", "previous_digest": grande})
    assert db.digests_present([grande, grande + "b"], "h0") == [grande, grande + "b"]


def test_a_slow_confirmation_does_not_hold_the_contact(db, monkeypatch):
    """FAILS on 1cb654a: the search ran to the end, whatever the time."""
    lento = {sqldb.MOTOR_SQLITE: "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 400000000) "
                                 "SELECT COUNT(*) FROM n",
             sqldb.MOTOR_POSTGRESQL: "SELECT pg_sleep(60)"}[db.motor]
    inicio = time.monotonic()
    with closing(db._get_conn()) as con:
        with pytest.raises(Exception):
            with sqldb.com_prazo(con, 0.3):
                con.execute(lento).fetchall()
        assert time.monotonic() - inicio < 10
        # The connection goes on, with no limit left in it.
        assert con.execute("SELECT COUNT(*) FROM snapshots").fetchone()[0] == QUANTAS
        if db.motor == sqldb.MOTOR_POSTGRESQL:
            assert con.execute("SHOW statement_timeout").fetchone()[0] == "0"

    pedidos = []
    original = sqldb.com_prazo
    monkeypatch.setattr(database.sqldb, "com_prazo", lambda c, s: pedidos.append(s) or original(c, s))
    assert db.digests_present(["d2"], "h0") == ["d2"]
    assert pedidos == [database.PRAZO_DA_CONFIRMACAO] and pedidos[0] <= 5


def test_a_confirmation_past_the_time_confirms_nothing(db, monkeypatch):
    """Nothing is confirmed by halves: the agent keeps the captures and asks again."""
    if db.motor != sqldb.MOTOR_SQLITE:
        pytest.skip("the time of PostgreSQL has whole milliseconds")
    monkeypatch.setattr(database, "PRAZO_DA_CONFIRMACAO", -1)
    assert db.digests_present(["d2", "d4"], "h0") == []
