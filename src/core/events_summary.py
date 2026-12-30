# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: src/core/events_summary.py
# DESCRIPTION: Count of the timeline events by host and by 15 minutes, written
#              in the same transaction as the events.
#
# WHY:         The calendar of the Timeline read every event of the month. With
#              8.8 million events the screen took 66 seconds, and grouping them
#              in the database took 22 seconds (2026-12-23). The summary has one
#              row per finding and per type of event in each 15 minutes, and the
#              result of the calendar is the same.
#
# INTERVAL:    15 minutes because every time zone in use is a multiple of it, so
#              a local day or hour is always a whole number of intervals.
#
# STATE:       One row says up to which event the summary goes. Events stored
#              before this version, by an older version or by the copy tool are
#              noticed when the server starts and are summarized in steps, in
#              the background. Until then the calendar reads the events.
#
# NOTES:       Compatible with Python 3.6.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

from collections import Counter

from src.core import sqldb
from src.core.findings import SEV_CRITICAL, SEV_HIGH, SEV_LOW, SEV_MEDIUM

INTERVALO_S = 900
TIPO_ACHADO = "finding.raised"
SEVERIDADES = (SEV_CRITICAL, SEV_HIGH, SEV_MEDIUM, SEV_LOW)
TABELAS = ("events_summary", "events_summary_state")
LINHAS_POR_COMANDO = 50
# Value of "feito" that asks for the whole summary to be made again.
REFAZER = -1

_SOMAR = (" ON CONFLICT (intervalo, agent_uuid, type, subject, severity) "
          "DO UPDATE SET quantos = events_summary.quantos + excluded.quantos")
_COLUNAS = "INSERT INTO events_summary (intervalo, agent_uuid, type, subject, severity, quantos) "


def preparar(conn):
    """
    Creates the tables and, with events outside the summary, marks what is missing.

    Runs with the write lock of the events held, so that no event enters between
    the reading of the last id and the record of it.
    """
    sqldb.travar_para_escrita(conn, "events")
    # Without rowid the rows are kept in key order, and the period is read in sequence.
    fim = " WITHOUT ROWID" if sqldb.motor_da_conexao(conn) == sqldb.MOTOR_SQLITE else ""
    conn.execute(sqldb.ddl("""
        CREATE TABLE IF NOT EXISTS events_summary (
            intervalo INTEGER NOT NULL,
            agent_uuid TEXT NOT NULL,
            type TEXT NOT NULL,
            subject TEXT NOT NULL,
            severity TEXT NOT NULL,
            quantos INTEGER NOT NULL,
            PRIMARY KEY (intervalo, agent_uuid, type, subject, severity)
        )""") + fim)
    conn.execute(sqldb.ddl("""
        CREATE TABLE IF NOT EXISTS events_summary_state (
            id INTEGER PRIMARY KEY,
            ultimo INTEGER NOT NULL,
            feito INTEGER NOT NULL,
            limite INTEGER NOT NULL
        )"""))
    ultimo = _ultimo_evento(conn)
    estado = _estado(conn)
    if estado is not None and estado["ultimo"] == ultimo and estado["feito"] != REFAZER:
        return
    conn.execute("DELETE FROM events_summary")
    conn.execute("DELETE FROM events_summary_state")
    conn.execute("INSERT INTO events_summary_state (id, ultimo, feito, limite) VALUES (1, ?, 0, ?)",
                 (ultimo, ultimo))


def _ultimo_evento(conn):
    return conn.execute("SELECT MAX(id) FROM events").fetchone()[0] or 0


def _estado(conn):
    return conn.execute("SELECT ultimo, feito, limite FROM events_summary_state WHERE id = 1").fetchone()


def pronto(conn):
    """True when every event is in the summary."""
    estado = _estado(conn)
    return estado is not None and estado["feito"] == estado["limite"]


def _chave(corrigido, agente, tipo, assunto, severidade):
    """Only a finding with a severity of the calendar keeps its subject; the rest is a count."""
    if tipo != TIPO_ACHADO or severidade not in SEVERIDADES:
        assunto = severidade = ""
    return (int(corrigido / INTERVALO_S), agente or "", tipo or "", assunto or "", severidade or "")


def somar(conn, eventos):
    """
    Adds stored events to the summary, in the transaction that stored them.

    PARAMETER eventos: (corrected_ts, agent_uuid, type, subject, severity) of each new one.
    """
    linhas = [chave + (n,) for chave, n in Counter(_chave(*ev) for ev in eventos).items()]
    for i in range(0, len(linhas), LINHAS_POR_COMANDO):
        lote = linhas[i:i + LINHAS_POR_COMANDO]
        conn.execute(_COLUNAS + "VALUES " + ", ".join(["(?, ?, ?, ?, ?, ?)"] * len(lote)) + _SOMAR,
                     [valor for linha in lote for valor in linha])
    conn.execute("UPDATE events_summary_state SET ultimo = ? WHERE id = 1", (_ultimo_evento(conn),))


def subtrair(conn, eventos):
    """
    [F-538] Events that leave the table leave the summary, in the same transaction.

    PARAMETER eventos: (id, corrected_ts, agent_uuid, type, subject, severity). The ones still to
    be summarized are not in it. [F-679] By event, not by interval: the retention counts from the
    reception, and an old event received today stays.
    """
    estado = _estado(conn)
    if estado is None or estado["feito"] == REFAZER:
        return
    contas = {}
    for numero, corrigido, agente, tipo, assunto, severidade in eventos:
        if numero <= estado["feito"] or numero > estado["limite"]:
            chave = _chave(corrigido, agente, tipo, assunto, severidade)
            contas[chave] = contas.get(chave, 0) + 1
    onde = "WHERE intervalo = ? AND agent_uuid = ? AND type = ? AND subject = ? AND severity = ?"
    for chave, n in contas.items():
        conn.execute("UPDATE events_summary SET quantos = quantos - ? " + onde, (n,) + chave)
        conn.execute("DELETE FROM events_summary " + onde + " AND quantos <= 0", chave)


def pedir_de_novo(conn):
    """After a failure: the calendar goes back to the events until the next start of the server."""
    conn.execute("UPDATE events_summary_state SET feito = ? WHERE id = 1", (REFAZER,))


def preencher(conn, quantos):
    """
    Summarizes one step of the events that were already stored.

    Returns (done, limit) after the step. The position is recorded in the same
    transaction, so an interruption neither repeats nor skips an event.
    """
    sqldb.travar_para_escrita(conn, "events")
    estado = _estado(conn)
    if estado is None or estado["feito"] in (estado["limite"], REFAZER):
        conn.rollback()
        return None
    ate = min(estado["feito"] + quantos, estado["limite"])
    # Both cut the fraction; the CAST of PostgreSQL alone would round.
    intervalo = ("CAST(TRUNC(corrected_ts / %d) AS BIGINT)"
                 if sqldb.motor_da_conexao(conn) == sqldb.MOTOR_POSTGRESQL
                 else "CAST(corrected_ts / %d AS INTEGER)") % INTERVALO_S
    conta = "type = '%s' AND severity IN (%s)" % (TIPO_ACHADO, ", ".join("'%s'" % s for s in SEVERIDADES))
    conn.execute(
        _COLUNAS + "SELECT %s, agent_uuid, type, CASE WHEN %s THEN COALESCE(subject, '') ELSE '' END, "
        "CASE WHEN %s THEN severity ELSE '' END, COUNT(*) FROM events "
        "WHERE id > ? AND id <= ? GROUP BY 1, 2, 3, 4, 5" % (intervalo, conta, conta) + _SOMAR,
        (estado["feito"], ate))
    conn.execute("UPDATE events_summary_state SET feito = ? WHERE id = 1", (ate,))
    conn.commit()
    return ate, estado["limite"]


def intervalos(inicio, fim):
    """
    First interval and the one after the last, or None when the period does not
    begin and end at the edge of an interval. The screens end a day at
    23:59:59.999, which counts as the edge.
    """
    primeiro, sobra = divmod(float(inicio), INTERVALO_S)
    depois = int((float(fim) + 1) // INTERVALO_S)
    if sobra or not -1 <= depois * INTERVALO_S - float(fim) <= 1:
        return None
    return int(primeiro), depois


def linhas(conn, inicio, fim, agent_uuid=None):
    """
    Cursor with the summary of the period, in time order; None when it cannot
    answer (period out of the edges, or events still outside the summary).
    """
    faixa = intervalos(inicio, fim)
    if faixa is None or not pronto(conn):
        return None
    sql = ("SELECT agent_uuid, type, severity, subject, intervalo * %d AS corrected_ts, quantos "
           "FROM events_summary WHERE intervalo >= ? AND intervalo < ?" % INTERVALO_S)
    parametros = list(faixa)
    if agent_uuid:
        sql += " AND agent_uuid = ?"
        parametros.append(agent_uuid)
    return conn.execute(sql + " ORDER BY intervalo", parametros)


def por_tipo(conn):
    """[F-531] {type: number of events}; None with events still outside the summary."""
    if not pronto(conn):
        return None
    return dict((r[0], int(r[1])) for r in conn.execute(
        "SELECT type, SUM(quantos) FROM events_summary GROUP BY type"))
