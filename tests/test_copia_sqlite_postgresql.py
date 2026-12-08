# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_copia_sqlite_postgresql.py
# DESCRIPTION: Ferramenta tools/copiar_sqlite_para_postgres.py.
#
#              A copia vale pelo que a conferencia prova: contagem e SHA-256
#              de cada tabela iguais nos dois lados, ids preservados e o
#              proximo id automatico depois do maior copiado. A conferencia
#              tem de acusar quando a carga perde uma linha (cenario adverso
#              forcado abaixo), e o destino com dados e recusado sem nenhuma
#              escrita.
#
#              Precisa de SI_PG_DSN apontando para um banco descartavel.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import sys

import pytest

from src.core import sqldb
from src.core.database import DatabaseManager
from src.core.commands import CommandQueue, CMD_COLLECT
from src.core.events import EventStore, make_event
from src.core.ingest import IngestQueue

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(RAIZ, "tools"))
import copiar_sqlite_para_postgres as copia  # noqa: E402

# Texto com acento, montado por chr() para o arquivo seguir US-ASCII.
ACENTO = "acentua" + chr(231) + chr(227) + "o"

DSN = os.environ.get("SI_PG_DSN", "")
pytestmark = pytest.mark.skipif(
    not DSN or sqldb.psycopg2 is None,
    reason="SI_PG_DSN nao definido ou psycopg2 ausente")


def _recriar(dsn):
    conn = sqldb.conectar(dsn)
    try:
        conn.execute("DROP SCHEMA IF EXISTS public CASCADE")
        conn.execute("CREATE SCHEMA public")
    finally:
        conn.close()


@pytest.fixture
def pg():
    _recriar(DSN)
    yield DSN
    _recriar(DSN)


@pytest.fixture
def origem(tmp_path):
    """Banco SQLite do servidor com lacunas de id, como um banco usado tem."""
    caminho = str(tmp_path / "servidor.db")
    db = DatabaseManager(db_path=caminho, max_snapshots=0)
    db.update_agent_status("a1", "ONLINE", hostname="beta",
                           hostnames=["beta"], capture_every=300)
    ids = [db.insert_snapshot({"i": i, "texto": ACENTO + " %d" % i},
                              agent_uuid="a1", metrics={"score": i * 30},
                              custody={"digest": "d%d" % i},
                              findings_summary={"High": i})
           for i in range(5)]
    conn = sqldb.conectar(caminho)
    conn.execute("DELETE FROM snapshots WHERE id = ?", (ids[2],))
    conn.commit()
    conn.close()
    CommandQueue(caminho).enqueue("a1", CMD_COLLECT, {"x": 1})
    EventStore(caminho).add([make_event(1800000000.5, "process", "a1", "bash",
                                        {"pid": 1}, "High", 0.25, ids[1])])
    IngestQueue(caminho).enqueue("a1", {"custody": {"digest": "q"}})
    return caminho, ids


def _linhas(dsn_ou_arquivo, sql):
    conn = sqldb.conectar(dsn_ou_arquivo)
    try:
        return [tuple(l) for l in conn.execute(sql)]
    finally:
        conn.close()


def test_copia_identica_com_ids_preservados(pg, origem):
    caminho, ids = origem
    mensagens = []
    assert copia.copiar(caminho, pg, saida=mensagens.append) == copia.SAIDA_OK
    assert any(m.startswith("[OK]") and "snapshots" in m for m in mensagens)
    assert not any(m.startswith("[DIF]") for m in mensagens)
    assert _linhas(pg, "SELECT id FROM snapshots ORDER BY id") == [
        (i,) for i in ids if i != ids[2]]
    # Proximo id depois do maior copiado, nao a partir de 1.
    db = DatabaseManager(db_path=pg, max_snapshots=0,
                         estado_dir=os.path.dirname(caminho))
    assert db.insert_snapshot({"novo": 1}, agent_uuid="a1") == ids[-1] + 1
    assert _linhas(pg, "SELECT capture_id FROM events") == [(ids[1],)]


def test_destino_com_dados_e_recusado_sem_escrita(pg, origem):
    caminho, _ = origem
    assert copia.copiar(caminho, pg, saida=lambda m: None) == copia.SAIDA_OK
    antes = _linhas(pg, "SELECT id, digest FROM snapshots ORDER BY id")
    mensagens = []
    assert copia.copiar(caminho, pg, saida=mensagens.append) == copia.SAIDA_RECUSA
    assert any("--substituir" in m for m in mensagens)
    assert _linhas(pg, "SELECT id, digest FROM snapshots ORDER BY id") == antes


def test_substituir_lista_o_que_remove_e_copia_de_novo(pg, origem):
    caminho, _ = origem
    copia.copiar(caminho, pg, saida=lambda m: None)
    mensagens = []
    assert copia.copiar(caminho, pg, substituir=True,
                        saida=mensagens.append) == copia.SAIDA_OK
    assert any(m.startswith("--- Removendo do destino") and "snapshots" in m
               for m in mensagens)
    assert _linhas(pg, "SELECT COUNT(*) FROM snapshots") == [(4,)]


def test_conferencia_acusa_linha_perdida(pg, origem, monkeypatch):
    """Carga que perde a ultima linha de cada tabela tem de sair com DIF."""
    caminho, _ = origem
    original = sqldb.ConexaoPg.inserir_lote

    def perde_uma(self, sql, linhas, pagina=500):
        return original(self, sql, list(linhas)[:-1], pagina)

    monkeypatch.setattr(sqldb.ConexaoPg, "inserir_lote", perde_uma)
    mensagens = []
    assert copia.copiar(caminho, pg, saida=mensagens.append) == copia.SAIDA_DIFERENCA
    assert any(m.startswith("[DIF]") and "snapshots" in m for m in mensagens)


def test_origem_nao_e_alterada(pg, origem):
    caminho, _ = origem
    antes = open(caminho, "rb").read()
    copia.copiar(caminho, pg, saida=lambda m: None)
    assert open(caminho, "rb").read() == antes


def test_recusas_de_uso(tmp_path):
    assert copia.copiar(str(tmp_path / "nao-existe.db"), DSN,
                        saida=lambda m: None) == copia.SAIDA_RECUSA
    assert copia.copiar(str(tmp_path / "x.db"), str(tmp_path / "y.db"),
                        saida=lambda m: None) == copia.SAIDA_RECUSA


def test_senha_nao_aparece_na_saida(pg, origem):
    caminho, _ = origem
    mensagens = []
    copia.copiar(caminho, "postgresql://u:senha-xyz@127.0.0.1:1/b",
                 saida=mensagens.append)
    assert mensagens and not any("senha-xyz" in m for m in mensagens)


def test_chave_de_assinatura_do_agente_e_copiada(pg, origem):
    """agent_signing_keys (2026-12-08) vai para o PostgreSQL identica."""
    from cryptography.hazmat.backends import default_backend
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from src.core.chaves_agentes import ChavesDosAgentes
    caminho, _ = origem
    chave = rsa.generate_private_key(public_exponent=65537, key_size=2048,
                                     backend=default_backend())
    pem = chave.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo).decode("ascii")
    impressao = ChavesDosAgentes(caminho).cadastrar("a1", pem, "teste")
    assert copia.copiar(caminho, pg, saida=lambda m: None) == copia.SAIDA_OK
    copiada = ChavesDosAgentes(pg).chave("a1")
    assert copiada["pem"] == pem and copiada["impressao"] == impressao
