# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/screen_data.py
# DESCRIPTION: What the screens of captures read without touching the content.
#
# WHY:         The encrypted content is in the middle of the row of the capture,
#              and SQLite walks over it to reach the columns that come after. With
#              65 thousand captures (7.6 GB) the Retention, Scenarios and Captures
#              screens took from 5 to 10 seconds (2026-12-23). The indexes below
#              hold everything those screens read, and the instant of the capture,
#              which is inside the custody record, has a small table of its own.
#
# WHERE:       Only the server. The indexes of a big database take some seconds,
#              so they are made in the background after the start; without them
#              the screens give the same answer, more slowly.
#
# NOTES:       Compatible with Python 3.6.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import json
import logging
import time
from contextlib import closing

from src.core import sqldb

LOG = logging.getLogger("Database")

# PostgreSQL keeps the content outside the row, so there the period and the type
# are enough. It also limits the size of an index row, and the summary is free text.
#
# The two of the digest come first: the server looks for a digest at every contact and
# at every delivery. Without them a host with 14 thousand captures took 20 seconds in
# each search, the agent gave up in 15 and its queue stopped (2026-12-31). The digest
# comes from the agent: on PostgreSQL the hash index takes a text of any size.
INDICES = {
    sqldb.MOTOR_SQLITE: (
        ("idx_snap_digest", "snapshots(agent_uuid, digest)"),
        ("idx_snap_elo", "snapshots(agent_uuid, previous_digest)"),
        ("idx_snap_calendario", "snapshots(timestamp, id, agent_uuid, capture_type, findings_summary)"),
        ("idx_snap_tipo", "snapshots(capture_type, timestamp, agent_uuid, LENGTH(json_blob))"),
        ("idx_hb_tamanho", "heartbeats(received_at, LENGTH(data))")),
    sqldb.MOTOR_POSTGRESQL: (
        ("idx_snap_digest", "snapshots USING hash (digest)"),
        ("idx_snap_elo", "snapshots USING hash (previous_digest)"),
        ("idx_snap_calendario", "snapshots(timestamp, id)"),
        ("idx_snap_tipo", "snapshots(capture_type, timestamp, agent_uuid)")),
}

TABELA_DO_INSTANTE = ("CREATE TABLE IF NOT EXISTS capture_instants ("
                      "snapshot_id INTEGER PRIMARY KEY, captured_at REAL)")


def tamanho_do_texto(conn, coluna):
    """
    SQL with the size of a text column. On PostgreSQL OCTET_LENGTH answers from
    the header of the value, and LENGTH would read all of it; the content is ASCII.
    """
    funcao = "OCTET_LENGTH" if sqldb.motor_da_conexao(conn) == sqldb.MOTOR_POSTGRESQL else "LENGTH"
    return "%s(%s)" % (funcao, coluna)


def instante_da_custodia(bruto):
    """Instant in which the agent captured, from the custody record; None without it."""
    try:
        valor = json.loads(bruto).get("captured_at") if bruto else None
        return float(valor) if valor else None
    except Exception:
        return None


def guardar_instante(conn, snap_id, bruto):
    """Keeps the instant of one capture, in the transaction that stores it."""
    conn.execute("INSERT INTO capture_instants (snapshot_id, captured_at) VALUES (?, ?) "
                 "ON CONFLICT DO NOTHING", (snap_id, instante_da_custodia(bruto)))


def preparar(abrir, parar=None, lote=500, pausa=0.05):
    """
    Makes the missing indexes and the instants of the captures already stored.

    PARAMETER abrir: function that opens a connection.
    PARAMETER parar: function that says whether to stop; the rest is done at the
                     next start.
    Returns True when nothing is missing.
    """
    inicio, feitos = time.time(), 0
    with closing(abrir()) as conn:
        for nome, colunas in INDICES[sqldb.motor_da_conexao(conn)]:
            if parar and parar():
                return False
            conn.execute("CREATE INDEX IF NOT EXISTS %s ON %s" % (nome, colunas))
            conn.commit()
    ultimo = 0
    while not (parar and parar()):
        with closing(abrir()) as conn:
            linhas = conn.execute(
                "SELECT s.id, s.custody FROM snapshots s WHERE s.id > ? AND NOT EXISTS "
                "(SELECT 1 FROM capture_instants i WHERE i.snapshot_id = s.id) "
                "ORDER BY s.id LIMIT ?", (ultimo, lote)).fetchall()
            for linha in linhas:
                guardar_instante(conn, linha[0], linha[1])
            conn.commit()
        if not linhas:
            break
        ultimo = linhas[-1][0]
        feitos += len(linhas)
        time.sleep(pausa)
    else:
        return False
    if feitos:
        LOG.info("[DB] Indexes and instants of %d stored capture(s) ready in %.0f s", feitos,
                 time.time() - inicio)
    return True
