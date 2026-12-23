# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_conexoes_reaproveitadas_postgresql.py
# DESCRIPTION: [F-073] PostgreSQL connections used again after close(). The cases with a
#              database run when SI_PG_DSN points to a disposable one; the ceiling and
#              the state check run always, with a stand-in connection.
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import threading

import pytest

from src.core import sqldb

DSN = os.environ.get("SI_PG_DSN", "")
precisa_driver = pytest.mark.skipif(sqldb.psycopg2 is None, reason="psycopg2 ausente")
precisa_pg = pytest.mark.skipif(not DSN or sqldb.psycopg2 is None, reason="SI_PG_DSN nao definido")


@pytest.fixture(autouse=True)
def sem_sobra():
    sqldb.fechar_ociosas()
    yield
    sqldb.fechar_ociosas()


def _pid(conn):
    return conn.execute("SELECT pg_backend_pid()").fetchone()[0]


class Falsa(object):
    def __init__(self, situacao=0, autocommit=True):
        self.closed, self.autocommit, self.situacao = 0, autocommit, situacao

    def get_transaction_status(self):
        return self.situacao

    def close(self):
        self.closed = 1


@precisa_driver
def test_so_volta_conexao_parada_e_ate_o_teto():
    assert not sqldb._devolver("d", Falsa(situacao=2))           # inside a transaction
    assert not sqldb._devolver("d", Falsa(autocommit=False))
    aceitas = [sqldb._devolver("d", Falsa()) for _ in range(sqldb.MAX_OCIOSAS + 2)]
    assert aceitas == [True] * sqldb.MAX_OCIOSAS + [False, False]


@precisa_pg
def test_a_mesma_conexao_atende_a_operacao_seguinte():
    a = sqldb.conectar(DSN)
    primeiro = _pid(a)
    a.close()
    a.close()                          # closing twice does not return it twice
    b, c = sqldb.conectar(DSN), sqldb.conectar(DSN)
    assert _pid(b) == primeiro and _pid(c) != primeiro
    with pytest.raises(sqldb.psycopg2.InterfaceError):
        a.execute("SELECT 1")
    b.close()
    c.close()


@precisa_pg
def test_transacao_nao_confirmada_nao_passa_adiante():
    a = sqldb.conectar(DSN)
    a.execute("CREATE TABLE IF NOT EXISTS si_reuso (n INTEGER)")
    a.execute("DELETE FROM si_reuso")
    a.commit()
    a.execute("INSERT INTO si_reuso VALUES (1)")
    a.close()
    b = sqldb.conectar(DSN)
    assert b.execute("SELECT COUNT(*) FROM si_reuso").fetchone()[0] == 0
    b.execute("DROP TABLE si_reuso")
    b.close()


@precisa_pg
def test_leitura_em_lotes_largada_no_meio_nao_volta():
    a = sqldb.conectar(DSN)
    primeiro = _pid(a)
    lotes = a.ler_em_lotes("SELECT generate_series(1, 2000)", pagina=10)
    next(lotes)
    a.close()
    b = sqldb.conectar(DSN)
    assert _pid(b) != primeiro
    b.execute("CREATE TABLE IF NOT EXISTS si_reuso (n INTEGER)")
    b.execute("INSERT INTO si_reuso VALUES (1)")
    lotes.close()                      # its cleanup does not undo what the other one does
    b.commit()
    assert b.execute("SELECT COUNT(*) FROM si_reuso").fetchone()[0] == 1
    b.execute("DROP TABLE si_reuso")
    b.close()


@precisa_pg
def test_conexao_derrubada_enquanto_ociosa_e_trocada():
    a, vigia = sqldb.conectar(DSN), sqldb.conectar(DSN)
    pid = _pid(a)
    a.close()
    vigia.execute("SELECT pg_terminate_backend(?)", (pid,))
    b = sqldb.conectar(DSN)
    assert _pid(b) != pid
    b.close()
    vigia.close()


@precisa_pg
def test_threads_nunca_dividem_a_mesma_conexao():
    erros = []

    def trabalha():
        try:
            for _ in range(40):
                conn = sqldb.conectar(DSN)
                conn.execute("SELECT set_config('si.dono', ?, false)", (str(threading.get_ident()),))
                assert conn.execute("SELECT current_setting('si.dono')").fetchone()[0] == str(threading.get_ident())
                conn.close()
        except Exception as exc:
            erros.append(repr(exc))

    ts = [threading.Thread(target=trabalha) for _ in range(12)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert erros == []
