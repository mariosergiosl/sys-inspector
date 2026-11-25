# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_camada_do_banco.py
# DESCRIPTION: Camada unica de acesso ao banco (src/core/sqldb.py), primeira
#              parte da Rodada D (C-092).
#
#              Antes, seis modulos abriam o SQLite cada um a sua maneira e
#              usavam construcoes que so o SQLite conhece (INSERT OR IGNORE,
#              INSERT OR REPLACE, lastrowid, PRAGMA, AUTOINCREMENT, excecoes do
#              sqlite3). Esta suite prova tres coisas:
#
#              1. Nenhum modulo fora de sqldb importa sqlite3: e o que permite
#                 o motor PostgreSQL entrar num lugar so.
#              2. O comportamento ficou igual: deduplicacao de eventos,
#                 substituicao do registro de execucao, id da linha inserida,
#                 tamanho do banco, compactacao, duplicidade na fila e o
#                 esquema criado (tipos e AUTOINCREMENT).
#              3. O que mudou de proposito: o ALTER so roda quando falta a
#                 coluna, outro erro nao e mais engolido, e destino
#                 postgresql:// e recusado antes de criar pasta ou arquivo.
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
    """src/ inteiro e o main.py, que tambem fala com o banco (AUD-081).

    tools/ fica de fora de proposito: a ferramenta de copia le o arquivo SQLite
    de origem com sqlite3 (VACUUM INTO e backup), e isso e o trabalho dela.
    """
    yield os.path.join(RAIZ, "main.py")
    for base, _, arquivos in os.walk(os.path.join(RAIZ, "src")):
        for nome in arquivos:
            if nome.endswith(".py"):
                yield os.path.join(base, nome)


# ------------------------------------------------------------------------------
# 1. Um lugar so
# ------------------------------------------------------------------------------
def test_nenhum_modulo_fora_da_camada_importa_sqlite3():
    """Importacao lida pela arvore sintatica, nao por busca de texto."""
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
    # Sem o driver de proposito: com ele instalado, o caso tentava conectar na
    # rede (AUD-085). O caminho com driver esta em test_banco_postgresql.py.
    monkeypatch.setattr(sqldb, "psycopg2", None)
    with pytest.raises(sqldb.MotorIndisponivel) as erro:
        sqldb.conectar("postgresql://inspetor:segredo@db.lab/si")
    texto = str(erro.value)
    assert "segredo" not in texto
    assert "postgresql://inspetor@db.lab/si" in texto


def test_destino_postgresql_nao_cria_pasta_nem_arquivo(tmp_path, monkeypatch):
    """Sem a conferencia, o DatabaseManager criava 'postgresql:/...' no disco."""
    # Sem o driver: com ele, o DatabaseManager seguia, criava a pasta de estado
    # padrao (/var/lib/sys-inspector) e tentava a rede (AUD-085).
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
    """Banco somente leitura: antes o try/except chamava isso de 'ja existe'."""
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
# 3. Comportamento dos modulos, igual ao de antes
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
    """ON CONFLICT DO NOTHING nao cobre NOT NULL; o erro cai no except do laco."""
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
