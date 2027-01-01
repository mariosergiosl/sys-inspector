# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_telas_com_banco_grande.py
# DESCRIPTION: [F-530] The Retention, Scenarios and Captures screens took from 5
#              to 10 seconds with 65 thousand captures (7.6 GB), because their
#              queries walked over the content of every capture.
#
#              The cases run on SQLite and, with SI_PG_DSN, on PostgreSQL.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import sqlite3
import time
from contextlib import closing

import pytest

from src.core import screen_data, sqldb
from src.core.database import CALENDARIO_SELECT, TOMBSTONE, DatabaseManager
from src.core.retention import RetentionPolicy

DSN = os.environ.get("SI_PG_DSN", "")
RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


@pytest.fixture(params=["sqlite", "postgresql"])
def destino(request, tmp_path):
    if request.param == "sqlite":
        yield str(tmp_path / "s.db")
        return
    if not DSN or sqldb.psycopg2 is None:
        pytest.skip("SI_PG_DSN nao definido ou psycopg2 ausente")
    with closing(sqldb.psycopg2.connect(DSN)) as con:
        con.autocommit = True
        con.cursor().execute("DROP SCHEMA public CASCADE; CREATE SCHEMA public")
    yield DSN
    sqldb.fechar_ociosas()


def _banco(destino, tmp_path):
    return DatabaseManager(db_path=destino, max_snapshots=0, estado_dir=str(tmp_path))


def _encher(db):
    """Captures of every type; one with no instant in the custody and one tombstone."""
    ids = []
    for i, tipo in enumerate(["full", "chaos", "escalation", "full", "chaos", "full"]):
        custodia = {"digest": "d%d" % i}
        if i != 3:
            custodia["captured_at"] = 1000.5 + i
        ids.append(db.insert_snapshot({"dado": "x" * (100 + i)}, agent_uuid="h%d" % (i % 2),
                                      custody=custodia, findings_summary={"High": i} if i else None,
                                      capture_type=tipo))
    with closing(db._get_conn()) as con:
        con.execute("UPDATE snapshots SET json_blob = ?, purged_at = 1 WHERE id = ?", (TOMBSTONE, ids[0]))
        con.execute("UPDATE snapshots SET capture_type = NULL WHERE id = ?", (ids[5],))
        con.commit()
    return ids


def test_calendar_rows_are_the_same_before_and_after_the_preparation(destino, tmp_path):
    db = _banco(destino, tmp_path)
    ids = _encher(db)
    fim = time.time() + 5
    gravadas = db.get_calendar_rows(0, fim)
    assert [l["id"] for l in gravadas] == ids
    assert [l["captured_at"] for l in gravadas] == [1000.5, 1001.5, 1002.5, None, 1004.5, 1005.5]
    assert gravadas[0]["findings_summary"] == {} and gravadas[2]["findings_summary"]["High"] == 2
    # Database of an older version: the captures without the table of instants.
    with closing(db._get_conn()) as con:
        con.execute("DELETE FROM capture_instants")
        con.commit()
    assert db.get_calendar_rows(0, fim) == gravadas
    assert db.prepare_screens() is True
    assert db.prepare_screens() is True, "a second start finds nothing to do"
    with closing(db._get_conn()) as con:
        assert con.execute("SELECT COUNT(*) FROM capture_instants").fetchone()[0] == len(ids)
    assert db.get_calendar_rows(0, fim) == gravadas
    assert db.get_calendar_rows(0, fim, agent_filter="h1") == [l for l in gravadas if l["agent_uuid"] == "h1"]
    assert [l["id"] for l in db.get_calendar_rows_before(fim, n=2)] == ids[-4:]


def test_preparation_stops_and_continues_at_the_next_start(destino, tmp_path):
    db = _banco(destino, tmp_path)
    _encher(db)
    with closing(db._get_conn()) as con:
        con.execute("DELETE FROM capture_instants")
        con.commit()
    voltas = []
    indices = len(screen_data.INDICES[sqldb.motor_do_destino(destino)])
    parar = lambda: len(voltas) >= indices + 2 or voltas.append(1)  # noqa: E731
    assert screen_data.preparar(db._get_conn, parar, lote=1, pausa=0) is False
    with closing(db._get_conn()) as con:
        assert 0 < con.execute("SELECT COUNT(*) FROM capture_instants").fetchone()[0] < 6
    assert screen_data.preparar(db._get_conn, lote=1, pausa=0) is True


def test_usage_in_one_reading_gives_the_sums_of_each_type(destino, tmp_path):
    db = _banco(destino, tmp_path)
    _encher(db)
    for preparado in (False, True):
        if preparado:
            assert db.prepare_screens() is True
        with closing(db._get_conn()) as con:
            somas = RetentionPolicy._somas_por_tipo(con)
            pesos = dict((r[0], r[1]) for r in con.execute("SELECT id, LENGTH(json_blob) FROM snapshots"))
        uso = RetentionPolicy(destino).usage()
        assert (uso["snapshots"], uso["tombstones"]) == (6, 1)
        assert sum(d["peso"] for d in somas.values()) == sum(pesos.values())
        assert [(t, uso["por_tipo"][t]["capturas"], uso["por_tipo"][t]["lapides"])
                for t in ("full", "escalation", "chaos")] == [("full", 3, 1), ("escalation", 1, 0), ("chaos", 2, 0)]
        assert uso["por_tipo"]["full"]["mais_antiga"] is not None


def test_scenario_captures_of_all_hosts(destino, tmp_path):
    db = _banco(destino, tmp_path)
    ids = _encher(db)
    achadas = db.get_captures_of_type("chaos", 0)
    assert dict((u, [c["id"] for c in v]) for u, v in achadas.items()) == {"h1": [ids[1]], "h0": [ids[4]]}
    assert achadas["h1"][0]["capture_type"] == "chaos"
    assert db.get_captures_of_type("chaos", time.time() + 60) == {}


@pytest.mark.skipif(sqlite3.sqlite_version_info < (3, 41), reason="older SQLite reads the row for an expression")
def test_the_queries_of_the_screens_do_not_open_the_row_of_the_capture(tmp_path):
    """The defect: SCAN snapshots, with the content of every capture in the way."""
    db = _banco(str(tmp_path / "s.db"), tmp_path)
    _encher(db)
    assert db.prepare_screens() is True
    lidas = []
    with closing(db._get_conn()) as con:
        # Python 3.6 keeps the callback as a dictionary key: a method of a list does not serve.
        con.set_trace_callback(lambda sql: lidas.append(sql))
        RetentionPolicy._somas_por_tipo(con)
        con.set_trace_callback(None)
        for sql in lidas + [
                CALENDARIO_SELECT + " WHERE timestamp BETWEEN 1 AND 2 ORDER BY timestamp, id",
                "SELECT id, agent_uuid, timestamp FROM snapshots WHERE capture_type = 'chaos' "
                "AND timestamp >= 1 ORDER BY timestamp DESC, id DESC"]:
            plano = " | ".join(r[3] for r in con.execute("EXPLAIN QUERY PLAN " + sql) if "snapshots" in r[3])
            assert "COVERING INDEX" in plano, (sql, plano)


def test_the_scenarios_screen_does_not_read_the_whole_history():
    with open(os.path.join(RAIZ, "src", "controllers", "server_controller.py"), encoding="utf-8") as f:
        corpo = f.read().split("def _serve_cenarios(")[1].split("\n    def ")[0]
    assert "get_history" not in corpo and 'get_captures_of_type("chaos"' in corpo
