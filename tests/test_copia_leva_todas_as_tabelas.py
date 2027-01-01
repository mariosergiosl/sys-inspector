# -*- coding: utf-8 -*-
"""
The copy to PostgreSQL takes every table of the server.

Collection plans, the export queue and the TAXII collection stayed behind, with a
warning that they were not of sys-inspector. The export queue also needs the numbering
of the source: it is emptied after the delivery, and the cursor keeps the last id sent.
"""
import glob
import importlib.util
import os
import re

import pytest

from src.core import sqldb

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DSN = os.environ.get("SI_PG_DSN", "")
NOVAS = ("collection_plans", "collection_bursts", "export_events", "export_seen", "export_cursor", "taxii_objects",
         "panel_settings")


def _copia():
    spec = importlib.util.spec_from_file_location(
        "copia_534", os.path.join(RAIZ, "tools", "copiar_sqlite_para_postgres.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_every_table_of_the_server_is_known_to_the_copy():
    """A table added to the server and forgotten here loses its data in the migration."""
    criadas = set()
    for caminho in glob.glob(os.path.join(RAIZ, "src", "**", "*.py"), recursive=True):
        with open(caminho, encoding="utf-8") as arq:
            criadas |= set(re.findall(r"CREATE TABLE IF NOT EXISTS ([a-z_]+)", arq.read()))
    copia = _copia()
    assert len(criadas) > 30
    assert criadas - set(dict(copia.TABELAS)) - set(copia.SEM_COPIA) - set(copia.DERIVADAS) == set()


def _banco(tmp_path):
    from src.core.config_painel import ConfigDoPainel
    from src.core.database import DatabaseManager
    from src.core.fila_de_saida import FilaDeSaida
    from src.core.plano_coleta import PlanosDeColeta
    from src.core.taxii import Colecao
    caminho = str(tmp_path / "servidor.db")
    DatabaseManager(db_path=caminho, max_snapshots=0)
    ConfigDoPainel(caminho, {})
    FilaDeSaida(caminho, {})._criar_tabelas()
    PlanosDeColeta(caminho, None)
    Colecao({"name": "taxii", "type": "taxii"}).abrir_banco(caminho)
    conn = sqldb.conectar(caminho)
    conn.execute("INSERT INTO collection_plans (name, kind, hosts, start_at, created_at, status) "
                 "VALUES ('night', 'now', '[]', 1.5, 1.5, 'active')")
    for agente, trecho in (("b", 0), ("a", 1), ("a", 0)):
        conn.execute("INSERT INTO collection_bursts (plan_id, agent_uuid, slot, start_at, captures, state) "
                     "VALUES (1, ?, ?, 2.5, 3, 'waiting')", (agente, trecho))
        conn.execute("INSERT INTO export_seen (agent_uuid, fingerprint, ts) VALUES (?, ?, 1.0)",
                     (agente, "f%d" % trecho))
    for i in range(7):
        conn.execute("INSERT INTO export_events (created_at, agent_uuid, capture_id, findings) "
                     "VALUES (1.0, 'a', ?, '[]')", (i,))
    conn.execute("DELETE FROM export_events")
    conn.execute("INSERT INTO panel_settings (section, value, action, created_at, effective_at) "
                 "VALUES ('retention', '{}', 'change', 1.0, 1.0)")
    conn.execute("INSERT INTO export_cursor (destination, last_id, sent) VALUES ('siem', 7, 7)")
    conn.execute("INSERT INTO taxii_objects (added, stix_id, stix_type, version, content) "
                 "VALUES ('x', 'note--1', 'note', 'v', '{}')")
    conn.commit()
    conn.close()
    return caminho


def test_schema_of_the_destination_has_every_table_copied(tmp_path):
    """The export queue without a destination creates no table: the copy would stop there."""
    copia, destino = _copia(), str(tmp_path / "novo.db")
    copia.criar_esquema(destino, str(tmp_path))
    conn = sqldb.conectar(destino)
    try:
        assert set(dict(copia.TABELAS)) - set(sqldb.tabelas(conn)) == set()
    finally:
        conn.close()


def test_largest_id_ever_used_is_read_from_the_source(tmp_path):
    conn = sqldb.conectar(_banco(tmp_path))
    try:
        assert _copia().maiores_ids(conn)["export_events"] == 7
    finally:
        conn.close()


@pytest.mark.skipif(not DSN, reason="SI_PG_DSN nao definido")
def test_plans_queue_and_taxii_reach_postgresql(tmp_path):
    def limpar():
        conn = sqldb.conectar(DSN)
        conn.execute("DROP SCHEMA IF EXISTS public CASCADE")
        conn.execute("CREATE SCHEMA public")
        conn.close()
    copia, mensagens = _copia(), []
    limpar()
    try:
        assert copia.copiar(_banco(tmp_path), DSN, saida=mensagens.append) == copia.SAIDA_OK, mensagens
        assert not [m for m in mensagens if "nao e do sys-inspector" in m]
        assert set(NOVAS) <= {m.split()[1] for m in mensagens if m.startswith("[OK]")}
        conn = sqldb.conectar(DSN)
        try:
            assert conn.execute("SELECT COUNT(*) FROM collection_bursts").fetchone()[0] == 3
            # The next event has to come after the last one already sent, or it never goes out.
            conn.execute("INSERT INTO export_events (created_at, agent_uuid, capture_id, findings) "
                         "VALUES (2.0, 'a', 9, '[]')")
            conn.commit()
            assert conn.execute("SELECT MAX(id) FROM export_events").fetchone()[0] == 8
        finally:
            conn.close()
    finally:
        limpar()
