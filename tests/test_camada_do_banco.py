# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_camada_do_banco.py
# DESCRIPTION: Single database access layer (src/core/sqldb.py), first part of Round D (C-092).
#
# Before, six modules opened SQLite each in its own way and used constructs only SQLite knows (INSERT OR IGNORE, INSERT
# OR
# REPLACE, lastrowid, PRAGMA, AUTOINCREMENT, sqlite3 exceptions). This suite proves three things:
#
# 1. No module outside sqldb imports sqlite3: that is what lets the PostgreSQL engine come in at a single place.
# 2. The behavior stayed the same: event deduplication, replacement of the run record, id of the inserted row, database
# size, compaction, duplicates in the queue and the schema created (types and AUTOINCREMENT).
# 3. What changed on purpose: the ALTER only runs when the column is missing, another error is no longer swallowed, and
#    a
# postgresql:// destination is refused before creating a folder or file.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import ast
import os
import sqlite3

import pytest

from src.core import sqldb
from src.core.commands import CommandQueue, CMD_COLLECT
from src.core.database import DatabaseManager
from src.core.events import EventStore
from src.core.executed import ExecutionLedger
from src.core.ingest import IngestQueue
from src.core.retention import RetentionPolicy

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _modulos_do_src():
    """
    The whole of src/ and main.py, which also talks to the database (AUD-081).

    tools/ is left out on purpose: the copy tool reads the source SQLite file with sqlite3 (VACUUM INTO and backup),
    and
    that is its job.
    """
    yield os.path.join(RAIZ, "main.py")
    for base, _, arquivos in os.walk(os.path.join(RAIZ, "src")):
        for nome in arquivos:
            if nome.endswith(".py"):
                yield os.path.join(base, nome)


# ------------------------------------------------------------------------------
# 1. A single place
# ------------------------------------------------------------------------------
def test_nenhum_modulo_fora_da_camada_importa_sqlite3():
    """Import read through the syntax tree, not through a text search."""
    fora = []
    for caminho in _modulos_do_src():
        if caminho.endswith(os.path.join("core", "sqldb.py")):
            continue
        with open(caminho, encoding="utf-8") as arq:
            arvore = ast.parse(arq.read(), caminho)
        for no in ast.walk(arvore):
            nomes = []
            if isinstance(no, ast.Import):
                nomes = [a.name for a in no.names]
            elif isinstance(no, ast.ImportFrom):
                nomes = [no.module or ""]
            if any(n.split(".")[0] == "sqlite3" for n in nomes):
                fora.append(os.path.relpath(caminho, RAIZ))
    assert fora == [], fora


# ------------------------------------------------------------------------------
# 2. A camada em si
# ------------------------------------------------------------------------------
def test_conexao_devolve_linha_por_nome_e_por_posicao(tmp_path):
    conn = sqldb.conectar(str(tmp_path / "a.db"))
    try:
        linha = conn.execute("SELECT 7 AS sete").fetchone()
        assert linha["sete"] == 7 and linha[0] == 7
    finally:
        conn.close()


def test_destino_postgresql_recusado_sem_mostrar_a_senha(monkeypatch):
    # Without the driver on purpose: with it installed, the case tried to connect over the network (AUD-085). The path
    # with the
    # driver is in test_banco_postgresql.py.
    monkeypatch.setattr(sqldb, "psycopg2", None)
    with pytest.raises(sqldb.MotorIndisponivel) as erro:
        sqldb.conectar("postgresql://inspetor:segredo@db.lab/si")
    texto = str(erro.value)
    assert "segredo" not in texto
    assert "postgresql://inspetor@db.lab/si" in texto


def test_destino_postgresql_nao_cria_pasta_nem_arquivo(tmp_path, monkeypatch):
    """Without the check, DatabaseManager created 'postgresql:/...' on disk."""
    # Without the driver: with it, DatabaseManager went on, created the default state folder (/var/lib/sys-inspector)
    # and
    # tried the network (AUD-085).
    monkeypatch.setattr(sqldb, "psycopg2", None)
    monkeypatch.chdir(tmp_path)
    with pytest.raises(sqldb.MotorIndisponivel):
        DatabaseManager(db_path="postgresql://u@h/banco")
    assert os.listdir(str(tmp_path)) == []


def test_motor_do_destino():
    assert sqldb.motor_do_destino("/var/lib/si/s.db") == sqldb.MOTOR_SQLITE
    assert sqldb.motor_do_destino(":memory:") == sqldb.MOTOR_SQLITE
    assert sqldb.motor_do_destino("POSTGRES://h/b") == sqldb.MOTOR_POSTGRESQL


def test_marcador_de_ddl_desconhecido_nao_passa_em_silencio():
    assert sqldb.ddl("id {ID_AUTO}") == "id INTEGER PRIMARY KEY AUTOINCREMENT"
    with pytest.raises(KeyError):
        sqldb.ddl("x {TIPO_QUE_NAO_EXISTE}")


def test_adicionar_coluna_so_altera_quando_falta(tmp_path):
    conn = sqldb.conectar(str(tmp_path / "c.db"))
    try:
        conn.execute("CREATE TABLE t (a TEXT)")
        assert sqldb.adicionar_coluna(conn, "t", "b", "INTEGER") is True
        assert sqldb.adicionar_coluna(conn, "t", "b", "INTEGER") is False
        assert sqldb.adicionar_coluna(conn, "t", "B", "INTEGER") is False
        assert sqldb.colunas(conn, "t") == {"a", "b"}
    finally:
        conn.close()


def test_adicionar_coluna_nao_engole_outro_erro(tmp_path):
    """Read-only database: before, the try/except called this 'already exists'."""
    caminho = str(tmp_path / "ro.db")
    conn = sqldb.conectar(caminho)
    conn.execute("CREATE TABLE t (a TEXT)")
    conn.commit()
    conn.close()
    ro = sqlite3.connect("file:%s?mode=ro" % caminho, uri=True)
    try:
        with pytest.raises(sqldb.ErroOperacional):
            sqldb.adicionar_coluna(ro, "t", "nova", "TEXT")
    finally:
        ro.close()


def test_nomes_invalidos_recusados(tmp_path):
    conn = sqldb.conectar(str(tmp_path / "n.db"))
    try:
        with pytest.raises(ValueError):
            sqldb.colunas(conn, "t; DROP TABLE x")
        with pytest.raises(ValueError):
            sqldb.adicionar_coluna(conn, "t", "a b", "TEXT")
    finally:
        conn.close()


# ------------------------------------------------------------------------------
# 3. Module behavior, the same as before
# ------------------------------------------------------------------------------
def test_esquema_sai_com_os_mesmos_tipos(tmp_path):
    caminho = str(tmp_path / "e.db")
    DatabaseManager(db_path=caminho, max_snapshots=0)
    conn = sqlite3.connect(caminho)
    try:
        tipos = {l[1]: l[2] for l in conn.execute("PRAGMA table_info(snapshots)")}
        assert tipos["id"] == "INTEGER"
        assert tipos["is_alert"] == "BOOLEAN"
        assert tipos["synced"] == "BOOLEAN"
        agentes = {l[1]: l[2] for l in conn.execute("PRAGMA table_info(agents)")}
        assert agentes["last_seen"] == "DATETIME"
        assert "capture_every" in agentes and "idle_mode" in agentes
        sql = conn.execute("SELECT sql FROM sqlite_master WHERE name='snapshots'"
                           ).fetchone()[0]
        assert "AUTOINCREMENT" in sql
        assert conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
    finally:
        conn.close()


def test_banco_antigo_ganha_as_colunas_e_guarda_os_dados(tmp_path):
    caminho = str(tmp_path / "velho.db")
    conn = sqlite3.connect(caminho)
    conn.execute("CREATE TABLE agents (uuid TEXT PRIMARY KEY, hostname TEXT, "
                 "ip_address TEXT, os_info TEXT, status TEXT, last_seen DATETIME)")
    conn.execute("INSERT INTO agents (uuid, hostname) VALUES ('a1', 'velho')")
    conn.commit()
    conn.close()
    DatabaseManager(db_path=caminho, max_snapshots=0)
    conn = sqlite3.connect(caminho)
    try:
        cols = {l[1] for l in conn.execute("PRAGMA table_info(agents)")}
        assert {"fqdn", "capabilities", "capture_every"} <= cols
        assert conn.execute("SELECT hostname FROM agents WHERE uuid='a1'"
                            ).fetchone()[0] == "velho"
    finally:
        conn.close()


def test_insert_snapshot_devolve_o_id_numerico(tmp_path):
    db = DatabaseManager(db_path=str(tmp_path / "s.db"), max_snapshots=0)
    primeiro = db.insert_snapshot({"x": 1}, agent_uuid="a1")
    segundo = db.insert_snapshot({"x": 2}, agent_uuid="a1")
    assert isinstance(primeiro, int) and segundo == primeiro + 1


def test_pedido_devolve_o_id_numerico(tmp_path):
    fila = CommandQueue(str(tmp_path / "c.db"))
    um = fila.enqueue("a1", CMD_COLLECT)
    outro = fila.enqueue("a2", CMD_COLLECT)
    assert isinstance(um, int) and outro == um + 1


def test_evento_repetido_nao_duplica(tmp_path):
    ev = EventStore(str(tmp_path / "ev.db"))
    evento = {"ts": 100.0, "type": "process", "agent_uuid": "a1",
              "subject": "bash", "detail": {"pid": 1}, "severity": "High"}
    assert ev.add([evento]) == 1
    assert ev.add([evento]) == 0
    conn = sqlite3.connect(ev.db_path)
    try:
        assert conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 1
    finally:
        conn.close()


def test_evento_invalido_continua_descartado_sem_derrubar_o_lote(tmp_path):
    """ON CONFLICT DO NOTHING does not cover NOT NULL; the error falls into the except of the loop."""
    ev = EventStore(str(tmp_path / "ev2.db"))
    bom = {"ts": 1.0, "type": "process", "agent_uuid": "a1"}
    sem_tipo = {"ts": 2.0, "type": None, "agent_uuid": "a1"}
    assert ev.add([sem_tipo, bom]) == 1


def test_registro_de_execucao_substitui_o_resultado(tmp_path):
    reg = ExecutionLedger(str(tmp_path / "x.db"))
    reg.remember(5, "collect", "primeiro")
    reg.remember(5, "collect", "segundo")
    assert reg.already_done(5) == "segundo"
    conn = sqlite3.connect(reg.db_path)
    try:
        assert conn.execute("SELECT COUNT(*) FROM executed_commands"
                            ).fetchone()[0] == 1
    finally:
        conn.close()


def test_fila_de_ingestao_acusa_duplicidade(tmp_path):
    fila = IngestQueue(str(tmp_path / "i.db"))
    carga = {"custody": {"digest": "abc"}}
    assert fila.enqueue("a1", carga) == "received"
    assert fila.enqueue("a1", carga) == "duplicate"


def test_retencao_mede_o_banco_e_compacta(tmp_path):
    caminho = str(tmp_path / "r.db")
    db = DatabaseManager(db_path=caminho, max_snapshots=0)
    for i in range(20):
        db.insert_snapshot({"x": "y" * 20000, "i": i}, agent_uuid="a1")
    politica = RetentionPolicy(caminho, {})
    uso = politica.usage()
    assert uso["snapshots"] == 20 and uso["file_mb"] > 0
    assert politica.reclaim_space() is True
