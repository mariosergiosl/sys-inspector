# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_database.py
# DESCRIPTION: DatabaseManager (SQLite) tests: insertion, hot columns, get_history contract, agent filter, time window
#              and
# retention. Covers F3 (get_history) and C1 (hot columns + row id).
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import time
import tempfile

import pytest

from src.core.database import DatabaseManager


@pytest.fixture
def db():
    """New DatabaseManager in a temporary directory."""
    d = tempfile.mkdtemp()
    return DatabaseManager(db_path=os.path.join(d, "test.db"), max_snapshots=100)


def test_insert_returns_row_id(db):
    """insert_snapshot returns the row id (int), no longer True (C1)."""
    rid = db.insert_snapshot({"x": 1}, agent_uuid="a")
    assert isinstance(rid, int)
    assert rid > 0


def test_hot_columns_persisted(db):
    """As metricas passadas alimentam as colunas quentes (C1)."""
    db.insert_snapshot({"x": 1}, agent_uuid="a",
                       metrics={"cpu": 12.5, "mem": 345, "pids": 7, "score": 64})
    row = db.get_history(0, time.time() + 10)[0]
    assert row["cpu_avg"] == 12.5
    assert row["mem_used_mb"] == 345
    assert row["alert_score"] == 64
    # [F-261] 64 is only net_error, Low level: since 2026-10-09 it is not an alert (decided on that date: Info and Low
    # do not
    # light up). See test_alerta_medio_ou_acima.
    assert row["is_alert"] == 0


def test_is_alert_zero_when_no_score(db):
    """Without a score, is_alert stays 0."""
    db.insert_snapshot({"x": 1}, agent_uuid="a", metrics={"score": 0})
    row = db.get_history(0, time.time() + 10)[0]
    assert row["alert_score"] == 0
    assert row["is_alert"] == 0


def test_get_history_contract_and_order(db):
    """get_history returns dicts with the expected keys, sorted DESC (F3)."""
    db.insert_snapshot({"n": 1}, agent_uuid="a", metrics={"score": 0})
    time.sleep(0.02)
    db.insert_snapshot({"n": 2}, agent_uuid="b", metrics={"score": 5})
    rows = db.get_history(0, time.time() + 10)
    assert len(rows) == 2
    # [F-255] capture_type entered the contract on 2026-10-09, on purpose: the report navigation bar shows the type of
    # each
    # capture.
    expected_keys = {"id", "timestamp", "agent_uuid", "cpu_avg",
                     "mem_used_mb", "alert_score", "is_alert", "capture_type"}
    assert set(rows[0].keys()) == expected_keys
    # Descending order by timestamp: the most recent first.
    assert rows[0]["timestamp"] >= rows[1]["timestamp"]


def test_get_history_agent_filter(db):
    """The agent filter restricts correctly (F3)."""
    db.insert_snapshot({}, agent_uuid="a")
    db.insert_snapshot({}, agent_uuid="b")
    rows = db.get_history(0, time.time() + 10, agent_filter="a")
    assert len(rows) == 1
    assert all(r["agent_uuid"] == "a" for r in rows)


def test_get_history_empty_window(db):
    """A time window that covers nothing returns an empty list (F3)."""
    db.insert_snapshot({}, agent_uuid="a")
    assert db.get_history(0, 1) == []


def test_retention_keeps_only_max_snapshots():
    """
    The count cap keeps the CONTENT of max_snapshots captures per agent, and the ROWS of all.

    Until 2026-11-20 this test required 3 rows, that is, it took as correct the DELETE of the whole row that broke the
    custody chain. Now the 6 rows stay (digest and link preserved) and only 3 keep content.
    """
    d = tempfile.mkdtemp()
    small = DatabaseManager(db_path=os.path.join(d, "r.db"), max_snapshots=3)
    ids = [small.insert_snapshot({"i": i}, agent_uuid="a") for i in range(6)]
    rows = small.get_history(0, time.time() + 10, agent_filter="a")
    assert len(rows) == 6
    com_conteudo = [i for i in ids if small.get_snapshot_details(i)]
    assert com_conteudo == ids[3:]


def test_get_snapshot_details_roundtrip(db):
    """get_snapshot_details returns the stored blob for the returned id."""
    rid = db.insert_snapshot({"hello": "world"}, agent_uuid="a")
    assert db.get_snapshot_details(rid) == {"hello": "world"}
