# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_resumo_dos_eventos.py
# DESCRIPTION: [F-529] The calendar of the Timeline read every event of the month
#              (66 s with 8.8 million events). It now reads a count by host and
#              15 minutes, and the numbers must be the same as reading the events.
#
#              The cases run on SQLite and, with SI_PG_DSN, on PostgreSQL.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import datetime
import os
import random
from contextlib import closing

import pytest

from src.core import calendario, events_summary, sqldb
from src.core.events import EventStore, make_event

DSN = os.environ.get("SI_PG_DSN", "")
INICIO = datetime.datetime(2026, 12, 1).timestamp()
FIM = datetime.datetime(2026, 12, 8).timestamp()
SEVERIDADES = ("Critical", "High", "Medium", "Low", "Info", "")


@pytest.fixture(params=["sqlite", "postgresql"])
def destino(request, tmp_path):
    if request.param == "sqlite":
        yield str(tmp_path / "ev.db")
        return
    if not DSN or sqldb.psycopg2 is None:
        pytest.skip("SI_PG_DSN nao definido ou psycopg2 ausente")
    with closing(sqldb.psycopg2.connect(DSN)) as con:
        con.autocommit = True
        con.cursor().execute("DROP SCHEMA public CASCADE; CREATE SCHEMA public")
    yield DSN
    sqldb.fechar_ociosas()


def _eventos(n=3000, semente=7):
    sorte = random.Random(semente)
    saida = []
    for i in range(n):
        tipo = sorte.choice(["finding.raised"] * 3 + ["capture.taken", "kernel.observed", "log.journald"])
        saida.append(make_event(INICIO + sorte.random() * (FIM - INICIO - 1), tipo, "h%d" % sorte.randrange(4),
                                "assunto %d" % sorte.randrange(25), severity=sorte.choice(SEVERIDADES),
                                clock_offset=sorte.choice([0, 0.25, -3]), capture_id=i))
    return saida


def _hora(ts):
    return datetime.datetime.fromtimestamp(ts).strftime("%d %H")


def _confere(store, inicio=INICIO, fim=FIM, agente=None):
    """The summary gives, by day and by hour, what the events give."""
    for resumir in (calendario.resumir_dias_achados, lambda e: calendario._resumir_achados(e, _hora)):
        assert (resumir(store.rows_for_calendar(inicio, fim, agente))
                == resumir(store.daily_rows(inicio, fim, agente)))


def _usa_o_resumo(store, inicio=INICIO, fim=FIM):
    return all("quantos" in r for r in store.rows_for_calendar(inicio, fim))


def _sem_resumo(destino):
    """Database as an older version left it: events, and no summary."""
    with closing(sqldb.conectar(destino)) as con:
        for t in events_summary.TABELAS:
            con.execute("DROP TABLE %s" % t)
        con.commit()


def test_same_calendar_as_reading_the_events(destino):
    store = EventStore(destino)
    eventos = _eventos()
    assert store.add(eventos) == len(eventos)
    assert _usa_o_resumo(store)
    _confere(store)
    _confere(store, agente="h2")
    # One day, with the end the screen uses.
    _confere(store, INICIO + 86400, INICIO + 2 * 86400 - 0.001)


def test_calendar_does_not_read_the_events_table(destino, monkeypatch):
    """The defect: one row read for each event of the month."""
    store = EventStore(destino)
    store.add([make_event(INICIO + i / 10.0, "finding.raised", "h", "x", severity="High", capture_id=i)
               for i in range(5000)])
    monkeypatch.setattr(store, "daily_rows", lambda *a, **k: pytest.fail("read the events"))
    linhas = list(store.rows_for_calendar(INICIO, FIM))
    assert len(linhas) == 1 and linhas[0]["quantos"] == 5000


def test_event_sent_again_is_counted_once(destino):
    store = EventStore(destino)
    eventos = _eventos(200)
    assert store.add(eventos + eventos[:50]) == 200
    assert store.add(eventos) == 0
    mistura = eventos[:30] + _eventos(40, semente=8)
    assert store.add(mistura) == 40
    assert sum(r["quantos"] for r in store.rows_for_calendar(INICIO, FIM)) == 240
    _confere(store)


def test_events_of_an_older_version_are_summarized_in_steps(destino):
    EventStore(destino).add(_eventos())
    _sem_resumo(destino)
    store = EventStore(destino)
    # Before the filling the screen is right, from the events.
    assert not _usa_o_resumo(store)
    _confere(store)
    # Stops in the middle, new events arrive, the server starts again.
    passos = []
    assert store.fill_summary(parar=lambda: len(passos) >= 3 or passos.append(1), lote=700, pausa=0) is False
    store.add(_eventos(300, semente=9))
    _confere(store)
    store = EventStore(destino)
    assert not _usa_o_resumo(store)
    assert store.fill_summary(lote=700, pausa=0) is True
    assert _usa_o_resumo(store)
    _confere(store)
    assert store.fill_summary() is True, "nothing left to do"
    _confere(store)


def test_events_written_without_the_summary_are_noticed_at_the_start(destino):
    """Return to an older version and back, or the copy tool."""
    store = EventStore(destino)
    store.add(_eventos(500))
    with closing(sqldb.conectar(destino)) as con:
        EventStore._inserir(con, [("fora", INICIO + 5, INICIO + 5, "finding.raised", "h9", "novo", "{}",
                                   "High", 0.0, 1, INICIO + 5)])
        con.commit()
    store = EventStore(destino)
    _confere(store)
    assert store.fill_summary(pausa=0) is True
    assert _usa_o_resumo(store)
    _confere(store)


def test_failure_of_the_summary_keeps_the_events(destino, monkeypatch):
    store = EventStore(destino)
    store.add(_eventos(100))
    with monkeypatch.context() as m:
        m.setattr(events_summary, "_chave", lambda *a: 1 / 0)
        assert store.add(_eventos(50, semente=3)) == 50
    assert not _usa_o_resumo(store)
    _confere(store)
    store.add(_eventos(20, semente=4))
    store = EventStore(destino)
    assert store.fill_summary(pausa=0) is True
    assert _usa_o_resumo(store)
    _confere(store)


def test_one_bad_event_neither_takes_the_others_nor_enters_the_count(destino):
    store = EventStore(destino)
    ruim = make_event(INICIO + 1, "process.start", "h", "ruim")
    ruim["type"] = None
    assert store.add(_eventos(60) + [ruim]) == 60
    assert sum(r["quantos"] for r in store.rows_for_calendar(INICIO, FIM)) == 60


def test_period_out_of_the_edges_reads_the_events(destino):
    store = EventStore(destino)
    store.add(_eventos(400))
    assert events_summary.intervalos(INICIO + 10, FIM) is None
    assert events_summary.intervalos(INICIO, FIM - 60) is None
    assert events_summary.intervalos(0, 1800) == events_summary.intervalos(0, 1799.999) == (0, 2)
    _confere(store, INICIO + 10, FIM - 60)


@pytest.mark.parametrize("minutos", [330, 345, -210, 0])
def test_every_time_zone_begins_the_day_at_an_edge(minutos):
    """India is 5:30 ahead of UTC, Nepal 5:45, Newfoundland 3:30 behind."""
    meia_noite = 20000 * 86400 - minutos * 60
    assert events_summary.intervalos(meia_noite, meia_noite + 86400 - 0.001) is not None


def test_server_fills_the_summary_and_the_copy_tool_does_not_copy_it():
    raiz = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with open(os.path.join(raiz, "src", "controllers", "server_controller.py"), encoding="utf-8") as f:
        assert "self.events.fill_summary(parar=self.shutdown_event.is_set)" in f.read()
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "copia_529", os.path.join(raiz, "tools", "copiar_sqlite_para_postgres.py"))
    copia = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(copia)
    assert set(events_summary.TABELAS) | {"capture_instants"} == set(copia.DERIVADAS)
    assert not set(copia.DERIVADAS) & (set(dict(copia.TABELAS)) | set(copia.SEM_COPIA))
