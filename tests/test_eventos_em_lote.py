# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_eventos_em_lote.py
# DESCRIPTION: [F-073] Timeline events stored many per command, with the same result as
#              one by one: repeated ones ignored and counted right, and a bad event that
#              does not take the others with it.
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os

import pytest

from src.core import events, sqldb

DESTINOS = ["sqlite"] + (["postgresql"] if os.environ.get("SI_PG_DSN") and sqldb.psycopg2 else [])


@pytest.fixture(params=DESTINOS)
def base(request, tmp_path):
    if request.param == "sqlite":
        return events.EventStore(str(tmp_path / "e.db"))
    dsn = os.environ["SI_PG_DSN"]
    conn = sqldb.conectar(dsn)
    conn.execute("DROP SCHEMA public CASCADE")
    conn.execute("CREATE SCHEMA public")
    conn.close()
    return events.EventStore(dsn)


def _evento(n, **troca):
    ev = {"ts": 1000.0 + n, "type": "exec", "agent_uuid": "a", "subject": "s%d" % n, "detail": {"n": n}}
    ev.update(troca)
    return ev


def test_muitos_eventos_em_poucos_comandos(base, monkeypatch):
    comandos = []
    original = events.EventStore._inserir
    monkeypatch.setattr(events.EventStore, "_inserir",
                        staticmethod(lambda conn, linhas: comandos.append(len(linhas)) or original(conn, linhas)))
    assert base.add([_evento(n) for n in range(120)]) == 120
    assert comandos == [50, 50, 20]
    # Resent, with one new in the middle and one repeated inside the same batch.
    assert base.add([_evento(n) for n in range(60)] + [_evento(500), _evento(500)]) == 1
    assert len(base.timeline(limit=1000)) == 121


def test_evento_ruim_nao_leva_os_outros(base):
    ruins = [_evento(1, subject={"a": object()}), _evento(2, detail={"x": object()})]
    assert base.add([_evento(n + 10) for n in range(5)] + ruins + [_evento(n + 20) for n in range(5)]) == 10
    assert len(base.timeline(limit=1000)) == 10
