# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_retention.py
# DESCRIPTION: How long the evidence stays, and what can be deleted from it.
#
# Measured on deployed agents: 1.2 GB of database in one day with two agents, of which 1.03 GB were payloads the
# ingestion
# queue kept forever after they had already been saved. Each capture existed twice.
#
# But deleting evidence is not a storage decision, it is a FORENSIC decision: the captures are chained by digest, and
# removing one breaks the chain between the previous and the next. A naive policy would silently destroy the property
# that
# gives the set its forensic value.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import sqlite3
import time

import pytest

from src.core.retention import (RetentionPolicy, MODE_FORENSIC)
from src.core.database import DatabaseManager, HAS_PAYLOAD


@pytest.fixture
def banco(tmp_path):
    """
    Database with the ACTUAL schema, created by the DatabaseManager.

    Until 2026-11-20 this file created its own table, with json_blob accepting NULL, and the schema in use has
    json_blob NOT
    NULL. The tests passed and retention failed on every host with IntegrityError: the test reproduced the assumption
    of
    whoever wrote it, not the database that runs.
    """
    caminho = str(tmp_path / "s.db")
    DatabaseManager(db_path=caminho, max_snapshots=0)
    return caminho


def _inserir(caminho, agente="a", quando=None, peso=1000, n=1):
    conn = sqlite3.connect(caminho)
    for _ in range(n):
        conn.execute("INSERT INTO snapshots (agent_uuid, timestamp, json_blob, "
                     "digest, previous_digest) VALUES (?, ?, ?, ?, ?)",
                     (agente, quando or time.time(), "x" * peso,
                      "dig", "ant"))
    conn.commit()
    conn.close()


def _sobrando(caminho):
    conn = sqlite3.connect(caminho)
    n = conn.execute("SELECT COUNT(*) FROM snapshots "
                     "WHERE " + HAS_PAYLOAD).fetchone()[0]
    conn.close()
    return n


def _linhas(caminho):
    conn = sqlite3.connect(caminho)
    n = conn.execute("SELECT COUNT(*) FROM snapshots").fetchone()[0]
    conn.close()
    return n


# ------------------------------------------------------------------------------
# A DECISAO PERICIAL
# ------------------------------------------------------------------------------
def test_forensic_mode_deletes_nothing(banco):
    """
    A criminal investigation admits no gap. In forensic mode the disk is the operator's problem, never a reason to
    delete
    evidence.
    """
    _inserir(banco, quando=time.time() - 400 * 86400, n=20)
    politica = RetentionPolicy(banco, {"retention": {"mode": MODE_FORENSIC}})

    politica.apply()
    assert _sobrando(banco) == 20


def test_purging_never_removes_the_row(banco):
    """
    The row is the link of the chain. Deleting it would break the chaining between the previous and the next capture,
    and
    every later verification would fail without anyone knowing why.
    """
    _inserir(banco, quando=time.time() - 400 * 86400, n=5)
    RetentionPolicy(banco, {"retention": {"max_age_days": 90}}).apply()

    assert _linhas(banco) == 5
    assert _sobrando(banco) == 0


def test_the_tombstone_keeps_what_verifies_the_chain(banco):
    """Without digest and previous digest, the tombstone would be useless."""
    _inserir(banco, quando=time.time() - 400 * 86400)
    RetentionPolicy(banco, {"retention": {"max_age_days": 90}}).apply()

    conn = sqlite3.connect(banco)
    linha = conn.execute("SELECT digest, previous_digest, purged_at "
                         "FROM snapshots").fetchone()
    conn.close()
    assert linha[0] == "dig"
    assert linha[1] == "ant"
    assert linha[2]  # removal moment recorded


# ------------------------------------------------------------------------------
# THE THREE LIMITS
# ------------------------------------------------------------------------------
def test_old_payload_is_purged(banco):
    _inserir(banco, quando=time.time() - 200 * 86400, n=3)
    _inserir(banco, quando=time.time(), n=2)

    RetentionPolicy(banco, {"retention": {"max_age_days": 90}}).apply()
    assert _sobrando(banco) == 2


def test_a_noisy_agent_does_not_consume_the_whole_quota(banco):
    """
    It was the defect of retention by global count: a short-cycle host pushed the others out and deleted its own
    history in
    hours.
    """
    _inserir(banco, agente="falante", n=10)
    _inserir(banco, agente="quieto", n=2)

    RetentionPolicy(banco, {"retention": {"max_per_agent": 5,
                                          "max_age_days": 0,
                                          "max_total_mb": 0}}).apply()

    conn = sqlite3.connect(banco)
    quieto = conn.execute("SELECT COUNT(*) FROM snapshots WHERE agent_uuid='quieto' "
                          "AND " + HAS_PAYLOAD).fetchone()[0]
    falante = conn.execute("SELECT COUNT(*) FROM snapshots WHERE agent_uuid='falante' "
                           "AND " + HAS_PAYLOAD).fetchone()[0]
    conn.close()
    assert quieto == 2       # intocado
    assert falante == 5      # limitado


def test_size_ceiling_protects_the_volume(banco):
    """
    It is the only limit that actually protects: age and count may be satisfied and still a peak of large captures
    fills the
    disk.
    """
    _inserir(banco, peso=1048576, n=10)   # 10 MB

    RetentionPolicy(banco, {"retention": {"max_total_mb": 5,
                                          "max_age_days": 0,
                                          "max_per_agent": 0}}).apply()
    assert _sobrando(banco) <= 5


def test_the_oldest_goes_first_when_space_runs_out(banco):
    """Discarding the most recent would invert the value: the present is what gets investigated."""
    _inserir(banco, peso=1048576, n=4)

    RetentionPolicy(banco, {"retention": {"max_total_mb": 2,
                                          "max_age_days": 0,
                                          "max_per_agent": 0}}).apply()

    conn = sqlite3.connect(banco)
    vivos = [r[0] for r in conn.execute(
        "SELECT id FROM snapshots WHERE " + HAS_PAYLOAD + " ORDER BY id")]
    conn.close()
    assert vivos == sorted(vivos, reverse=False)
    assert 1 not in vivos  # the oldest left


def test_nothing_to_purge_is_not_an_error(banco):
    _inserir(banco, n=2)
    assert RetentionPolicy(banco).apply()["purged"] == 0


# ------------------------------------------------------------------------------
# ESPACO REALMENTE DEVOLVIDO
# ------------------------------------------------------------------------------
def test_space_is_returned_to_the_system(banco):
    """
    SQLite marks the page as free and reuses it, but NEVER shrinks the file by itself. Without VACUUM, deleting
    captures frees
    not one byte and the policy looks like it does not work.
    """
    _inserir(banco, peso=200000, n=40)
    politica = RetentionPolicy(banco, {"retention": {"max_per_agent": 2,
                                                     "max_age_days": 0,
                                                     "max_total_mb": 0}})
    politica.apply()

    import os
    antes = os.path.getsize(banco)
    politica.reclaim_space()
    assert os.path.getsize(banco) < antes


@pytest.mark.parametrize("ficam,compacta", [(38, False), (2, True)])
def test_the_database_is_compacted_only_when_half_of_it_is_free(banco, monkeypatch, ficam, compacta):
    """
    [F-837] FAILS on ab56534: each 500 removals wrote the whole database again. With 14 GB the server stored
    nothing for seven minutes, and the heartbeats of nine agents in that time were lost.
    """
    import os
    from src.core import retention
    monkeypatch.setattr(retention, "FREE_TO_COMPACT", 100000, raising=False)
    _inserir(banco, peso=200000, n=40)
    politica = RetentionPolicy(banco, {"retention": {
        "by_type": {"full": {"auto": True, "max_per_agent": ficam, "max_age_days": 0, "max_total_mb": 0}},
        "vacuum_every": 1}})
    feitas, original = [], politica.reclaim_space
    monkeypatch.setattr(politica, "reclaim_space", lambda: (feitas.append(1), original()))
    antes = os.path.getsize(banco)
    assert politica.apply()["purged"] == 40 - ficam
    assert bool(feitas) is compacta and (os.path.getsize(banco) < antes / 2) is compacta


def test_without_room_on_the_disk_the_database_is_not_compacted(banco, monkeypatch, caplog):
    """[F-812] FAILS on 8a63b6f: the copy filled the disk of the host, and other services stopped."""
    from types import SimpleNamespace
    from src.core import sqldb
    _inserir(banco, peso=200000, n=10)
    livre = {"n": 1048576}
    feitas, original = [], sqldb.compactar
    monkeypatch.setattr(sqldb, "shutil", SimpleNamespace(disk_usage=lambda p: SimpleNamespace(free=livre["n"])),
                        raising=False)
    monkeypatch.setattr(sqldb, "compactar", lambda conn: (feitas.append(1), original(conn)))
    politica = RetentionPolicy(banco)
    with caplog.at_level("WARNING"):
        assert politica.reclaim_space() is False
    assert not feitas and "more of free disk space needed" in caplog.text
    livre["n"] = 1 << 30
    assert politica.reclaim_space() is True and feitas == [1]


def test_usage_reports_what_can_still_be_reclaimed(banco):
    _inserir(banco, n=3)
    uso = RetentionPolicy(banco).usage()

    assert uso["snapshots"] == 3
    assert "file_mb" in uso
    assert "reclaimable_mb" in uso


def test_usage_reports_the_active_mode(banco):
    """
    The mode must be visible: someone could present in court material collected in relaxed mode believing it to be the
    other.
    """
    uso = RetentionPolicy(banco, {"retention": {"mode": MODE_FORENSIC}}).usage()
    assert uso["mode"] == MODE_FORENSIC


# ------------------------------------------------------------------------------
# THE LEAK THAT MOTIVATED EVERYTHING
# ------------------------------------------------------------------------------
def test_the_queue_discards_the_payload_once_stored(tmp_path):
    """
    The queue is a transport buffer, not a second archive. Keeping the payload after the capture was saved kept each
    piece of
    evidence twice, and since the queue never had retention the copy grew without limit: measured on deployed agents,
    785
    entries took 1.03 GB, against 65 MB of the captures actually kept.
    """
    from src.core.ingest import IngestQueue

    fila = IngestQueue(str(tmp_path / "q.db"))
    fila.enqueue("agente", {"processes": {"1": {"cmd": "x" * 5000}}})

    item = fila.next_batch(1)[0]
    antes = len(str(item["payload"]))
    fila.mark_done(item["id"])

    import sqlite3
    conn = sqlite3.connect(str(tmp_path / "q.db"))
    depois = conn.execute("SELECT LENGTH(payload) FROM ingest_queue "
                          "WHERE id = ?", (item["id"],)).fetchone()[0]
    conn.close()

    assert depois < antes / 10


def test_the_queue_keeps_the_trail_after_discarding(tmp_path):
    """
    The content goes away, the trail stays: who delivered, when, with which digest and what the outcome was. It is the
    record
    that matters for audit.
    """
    from src.core.ingest import IngestQueue

    fila = IngestQueue(str(tmp_path / "q.db"))
    fila.enqueue("agente-a", {"x": 1})
    item = fila.next_batch(1)[0]
    fila.mark_done(item["id"])

    import sqlite3
    conn = sqlite3.connect(str(tmp_path / "q.db"))
    linha = conn.execute("SELECT agent_uuid, status FROM ingest_queue "
                         "WHERE id = ?", (item["id"],)).fetchone()
    conn.close()
    assert linha[0] == "agente-a"
    assert linha[1] == "DONE"


def test_a_processed_entry_is_not_handed_out_again(tmp_path):
    """Without a payload, reprocessing would produce an empty capture in place of the actual one."""
    from src.core.ingest import IngestQueue

    fila = IngestQueue(str(tmp_path / "q.db"))
    fila.enqueue("agente", {"x": 1})
    item = fila.next_batch(1)[0]
    fila.mark_done(item["id"])

    assert fila.next_batch(10) == []
