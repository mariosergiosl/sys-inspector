# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_achados_da_rodada_7.py
# DESCRIPTION: Achados da rodada 7 da auditoria (AUD-081 a AUD-089, sobre o
#              motor PostgreSQL da Rodada D) e o horario do ultimo contato
#              (F-413). Um bloco por achado; cada caso reprova no codigo de
#              ec2f5b6, onde o defeito estava.
#
#              Os casos que precisam do PostgreSQL rodam com SI_PG_DSN
#              apontando para um banco descartavel; os demais rodam sempre.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import datetime
import http.client
import logging
import os
import subprocess
import sys
import threading
import time
import types
from http.server import HTTPServer

import pytest

from src.core import sqldb
from src.core.crypto import encrypt_data, load_public_key
from src.core.database import DatabaseManager

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(RAIZ, "tools"))
import copiar_sqlite_para_postgres as copia  # noqa: E402

DSN = os.environ.get("SI_PG_DSN", "")
precisa_pg = pytest.mark.skipif(
    not DSN or sqldb.psycopg2 is None,
    reason="SI_PG_DSN nao definido ou psycopg2 ausente")
ENTRYPOINT = os.path.join(RAIZ, "containers", "server", "entrypoint.sh")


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


# ------------------------------------------------------------------------------
# AUD-081: --decrypt-snapshot le o banco do servidor, inclusive no PostgreSQL
# ------------------------------------------------------------------------------
def _par_de_chaves(pasta):
    from cryptography.hazmat.backends import default_backend
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    chave = rsa.generate_private_key(public_exponent=65537, key_size=2048,
                                     backend=default_backend())
    priv = os.path.join(str(pasta), "private_key.pem")
    pub = os.path.join(str(pasta), "public_key.pem")
    with open(priv, "wb") as arq:
        arq.write(chave.private_bytes(serialization.Encoding.PEM,
                                      serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption()))
    with open(pub, "wb") as arq:
        arq.write(chave.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo))
    return priv, pub


def _decifrar_pela_linha_de_comando(tmp_path, storage):
    priv, pub = _par_de_chaves(tmp_path)
    destino = sqldb.destino_da_config(storage)
    db = DatabaseManager(db_path=destino, max_snapshots=0,
                         estado_dir=str(tmp_path))
    pacote = encrypt_data({"marca": "conteudo-da-captura-81"},
                          load_public_key(pub))
    snap = db.insert_snapshot(pacote, agent_uuid="a1")
    import yaml
    conf = tmp_path / "config.yaml"
    conf.write_text(yaml.safe_dump({
        "general": {"mode": "server", "log_level": "INFO"},
        "storage": storage,
        "security": {"private_key_path": priv, "public_key_path": pub}}))
    saida = subprocess.run(
        [sys.executable, os.path.join(RAIZ, "main.py"), "--mode", "server",
         "--config", str(conf), "--decrypt-snapshot", str(snap)],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, cwd=RAIZ,
        timeout=120)
    return saida.stdout.decode("utf-8", "replace")


def test_decifrar_captura_no_sqlite(tmp_path):
    texto = _decifrar_pela_linha_de_comando(
        tmp_path, {"type": "sqlite", "sqlite_path": str(tmp_path / "s.db")})
    assert "conteudo-da-captura-81" in texto, texto


@precisa_pg
def test_decifrar_captura_no_postgresql(tmp_path, pg):
    """REPROVA ec2f5b6: o comando abria o sqlite_path e dizia 'not found'."""
    texto = _decifrar_pela_linha_de_comando(
        tmp_path, {"type": "postgresql", "postgresql_dsn": pg,
                   "sqlite_path": str(tmp_path / "estado.db")})
    assert "conteudo-da-captura-81" in texto, texto


# ------------------------------------------------------------------------------
# AUD-084: senha fora de toda mensagem, inclusive a do ?password=
# ------------------------------------------------------------------------------
@pytest.mark.parametrize("destino, esperado", [
    ("postgresql://u:segredo@h/b", "postgresql://u@h/b"),
    ("postgresql://u@h/b?password=segredo", "postgresql://u@h/b"),
    ("postgresql://u@h/b?sslmode=require&password=segredo&x=1",
     "postgresql://u@h/b?sslmode=require&x=1"),
    ("postgresql://u:segredo@h/b?application_name=a@b",
     "postgresql://u@h/b?application_name=a@b"),
    ("postgresql://u@h/b?PASSWORD=segredo", "postgresql://u@h/b"),
    ("postgresql://u:seg%40redo@h/b", "postgresql://u@h/b"),
    ("/var/lib/sys-inspector/s.db", "/var/lib/sys-inspector/s.db"),
])
def test_destino_sem_senha(destino, esperado):
    assert sqldb.destino_sem_senha(destino) == esperado
    assert "segredo" not in sqldb.destino_sem_senha(destino)


def test_mensagem_de_erro_sem_a_senha_decodificada():
    destino = "postgresql://u:seg%40redo@h/b?password=outra"
    msg = 'FATAL: password authentication failed (senha "seg@redo", outra)'
    limpo = sqldb.ocultar_senha(msg, destino)
    assert "seg@redo" not in limpo and "outra" not in limpo


@precisa_pg
def test_conexao_recusada_nao_mostra_password_da_consulta():
    from urllib.parse import urlsplit
    partes = urlsplit(DSN)
    ruim = "postgresql://%s@%s%s?password=senha-errada-84" % (
        partes.username, partes.hostname, partes.path)
    with pytest.raises(sqldb.MotorIndisponivel) as erro:
        sqldb.conectar(ruim)
    assert "senha-errada-84" not in str(erro.value)


# ------------------------------------------------------------------------------
# AUD-086: queda de conexao nao mascara o erro original; cursores fechados
# ------------------------------------------------------------------------------
@precisa_pg
def test_erro_original_sobrevive_a_limpeza_que_falha(pg):
    conn = sqldb.conectar(pg)
    try:
        conn.execute("CREATE TABLE t (a BIGINT UNIQUE)")
        conn.execute("INSERT INTO t (a) VALUES (?)", (1,))
        original = conn._cru

        def cai_na_limpeza(sql):
            if sql.startswith("ROLLBACK"):
                raise RuntimeError("conexao caiu")
            return original(sql)

        conn._cru = cai_na_limpeza
        with pytest.raises(sqldb.ErroDeIntegridade):
            conn.execute("INSERT INTO t (a) VALUES (?)", (1,))
    finally:
        conn._cru = original
        conn.close()


@precisa_pg
def test_fechar_com_conexao_caida_nao_levanta(pg):
    conn = sqldb.conectar(pg)
    conn.execute("CREATE TABLE t (a BIGINT)")
    conn.execute("INSERT INTO t (a) VALUES (?)", (1,))

    def cai(sql):
        raise RuntimeError("conexao caiu")

    conn._cru = cai
    conn.close()
    assert conn._c.closed


@precisa_pg
def test_cursor_de_gravacao_fecha_na_hora(pg):
    conn = sqldb.conectar(pg)
    try:
        conn.execute("CREATE TABLE t (a BIGINT)")
        cur = conn.execute("INSERT INTO t (a) VALUES (?)", (1,))
        assert cur._cur is None and cur.rowcount == 1
        leitura = conn.execute("SELECT a FROM t")
        assert leitura.fetchall() == [[1]]
        assert leitura._cur.closed
    finally:
        conn.close()


# ------------------------------------------------------------------------------
# AUD-083: copia e conferencia em lotes
# ------------------------------------------------------------------------------
@pytest.fixture
def origem(tmp_path):
    caminho = str(tmp_path / "servidor.db")
    db = DatabaseManager(db_path=caminho, max_snapshots=0)
    db.update_agent_status("a1", "ONLINE", hostname="beta")
    for i in range(7):
        db.insert_snapshot({"i": i}, agent_uuid="a1",
                           custody={"digest": "d%d" % i})
    return caminho


@precisa_pg
def test_copia_le_e_confere_em_lotes(pg, origem, monkeypatch):
    """REPROVA ec2f5b6: a tabela inteira ia para a memoria com fetchall."""
    lotes = []
    original = sqldb.ler_em_lotes

    def registra(conn, sql, parametros=(), pagina=500):
        for lote in original(conn, sql, parametros, pagina):
            lotes.append((sqldb.motor_da_conexao(conn), sql.split(" FROM ")[1]
                          .split()[0], len(lote)))
            yield lote

    monkeypatch.setattr(sqldb, "ler_em_lotes", registra)
    monkeypatch.setattr(copia, "LOTE", 2)
    assert copia.copiar(origem, pg, saida=lambda m: None) == copia.SAIDA_OK
    da_tabela = [(m, n) for m, t, n in lotes if t == "snapshots"]
    # Origem lida para copiar e para conferir, destino lido para conferir:
    # 7 linhas em lotes de 2 dao 4 lotes em cada uma das tres leituras.
    assert len(da_tabela) == 12 and max(n for _, n in da_tabela) == 2
    assert {m for m, _ in da_tabela} == {sqldb.MOTOR_SQLITE,
                                         sqldb.MOTOR_POSTGRESQL}


@precisa_pg
def test_leitura_em_lotes_no_postgresql_usa_cursor_do_servidor(pg):
    conn = sqldb.conectar(pg)
    try:
        conn.execute("CREATE TABLE t (a BIGINT)")
        conn.executemany("INSERT INTO t (a) VALUES (?)", [(i,) for i in range(5)])
        conn.commit()
        tamanhos = [len(l) for l in sqldb.ler_em_lotes(
            conn, "SELECT a FROM t ORDER BY a", (), 2)]
        assert tamanhos == [2, 2, 1]
        # A conexao volta ao modo de antes: um INSERT seguinte grava.
        conn.execute("INSERT INTO t (a) VALUES (?)", (9,))
        conn.commit()
        assert conn.execute("SELECT COUNT(*) FROM t").fetchone()[0] == 6
    finally:
        conn.close()


# ------------------------------------------------------------------------------
# AUD-087: destino com dados recusado antes de qualquer DDL
# ------------------------------------------------------------------------------
@precisa_pg
def test_destino_com_dados_so_no_destino_e_recusado_sem_ddl(pg, origem):
    """REPROVA ec2f5b6: o esquema era criado antes, e a conferencia so olhava
    as tabelas que a origem tem."""
    conn = sqldb.conectar(pg)
    conn.execute("CREATE TABLE executed_commands (command_id BIGINT PRIMARY KEY, "
                 "command TEXT, finished_at DOUBLE PRECISION, result TEXT)")
    conn.execute("INSERT INTO executed_commands VALUES (1, 'collect', 1.0, 'ok')")
    conn.commit()
    conn.close()
    mensagens = []
    assert copia.copiar(origem, pg, saida=mensagens.append) == copia.SAIDA_RECUSA
    assert any("executed_commands" in m for m in mensagens)
    conn = sqldb.conectar(pg)
    try:
        assert sqldb.tabelas(conn) == {"executed_commands"}
    finally:
        conn.close()


# ------------------------------------------------------------------------------
# AUD-088: traducao ignora literal e comentario; pgpass com escape
# ------------------------------------------------------------------------------
def test_marcador_em_comentario_nao_vira_parametro():
    sql = "SELECT a -- quem? ninguem\nFROM t WHERE b = ? /* e aqui? */"
    assert sqldb.traduzir_marcadores(sql) == (
        "SELECT a -- quem? ninguem\nFROM t WHERE b = %s /* e aqui? */")


def test_current_timestamp_em_literal_nao_e_trocado():
    sql = "INSERT INTO t (a, b) VALUES ('CURRENT_TIMESTAMP', CURRENT_TIMESTAMP)"
    saida = sqldb.traduzir(sql)
    assert "('CURRENT_TIMESTAMP', (to_char(" in saida


def test_tipo_em_literal_de_ddl_nao_e_trocado():
    saida = sqldb.traduzir("CREATE TABLE t (a REAL DEFAULT 'REAL')")
    assert saida == "CREATE TABLE t (a DOUBLE PRECISION DEFAULT 'REAL')"


def _write_pgpass(tmp_path, dsn, senha):
    with open(ENTRYPOINT, encoding="utf-8") as arq:
        script = arq.read()
    inicio = script.index("write_pgpass() {")
    funcao = script[inicio:script.index("\n}\n", inicio) + 3]
    segredo = tmp_path / "pg_password"
    segredo.write_bytes(senha)
    destino = tmp_path / "pgpass"
    roteiro = ("set -e\nPG_DSN='%s'\nPG_PASSWORD_FILE=%s\nPGPASS_FILE=%s\n%s\n"
               "write_pgpass\n" % (dsn, segredo, destino, funcao))
    codigo = subprocess.call(["bash", "-c", roteiro])
    return codigo, (destino.read_text() if destino.exists() else None)


def test_pgpass_escapa_dois_pontos_e_barra(tmp_path):
    """REPROVA ec2f5b6: a senha ia crua, e ':' ou barra quebravam a linha."""
    barra = chr(92)
    codigo, texto = _write_pgpass(tmp_path, "postgresql://si@db:6543/base",
                                  ("a:b" + barra + "c\n").encode("ascii"))
    assert codigo == 0
    assert texto == "db:6543:base:si:a" + barra + ":b" + barra + barra + "c\n"


@pytest.mark.parametrize("dsn", [
    "postgresql://si:senha@db/base",
    "postgresql://si@db/base?password=senha",
    "postgresql://si@db/base?passfile=/tmp/x",
    'postgresql://si@db/base?application_name=a"b',
    "mysql://si@db/base",
    "postgresql://db/base",
])
def test_endereco_recusado_pelo_entrypoint(tmp_path, dsn):
    codigo, texto = _write_pgpass(tmp_path, dsn, b"x\n")
    assert codigo == 1 and texto is None


# ------------------------------------------------------------------------------
# AUD-089: bordas do compose e do entrypoint
# ------------------------------------------------------------------------------
def test_healthcheck_do_postgresql_por_tcp():
    import yaml
    with open(os.path.join(RAIZ, "containers", "server", "docker-compose.yml"),
              encoding="utf-8") as arq:
        dados = yaml.safe_load(arq)
    teste = dados["services"]["postgres"]["healthcheck"]["test"]
    assert teste[teste.index("-h") + 1] == "127.0.0.1"


def test_volume_ja_configurado_com_sqlite_avisa(tmp_path):
    with open(ENTRYPOINT, encoding="utf-8") as arq:
        script = arq.read()
    trecho = script[script.index('if [ ! -f "${CONFIG_FILE}" ]; then'):
                    script.index('echo "========================================"')]
    conf = tmp_path / "config.yaml"
    conf.write_text('storage:\n  type: "sqlite"\n')
    roteiro = ("CONFIG_FILE=%s\nPG_DSN=postgresql://si@db/base\n"
               "write_config() { echo nao-devia; }\n%s" % (conf, trecho))
    saida = subprocess.run(["bash", "-c", roteiro], stdout=subprocess.PIPE
                           ).stdout.decode()
    assert "keeps its own storage" in saida and "nao-devia" not in saida


def test_compose_guarda_o_segredo_em_pasta_propria():
    """REPROVA ec2f5b6: a senha ficava ao lado do compose, em 0644 (AUD-082)."""
    with open(os.path.join(RAIZ, "containers", "server", "docker-compose.yml"),
              encoding="utf-8") as arq:
        texto = arq.read()
    assert "install -d -m 0700 segredo" in texto
    for leia in ("README.md", "README.pt-BR.md"):
        with open(os.path.join(RAIZ, "containers", "server", leia),
                  encoding="utf-8") as arq:
            assert "install -d -m 0700 segredo" in arq.read(), leia


# ------------------------------------------------------------------------------
# F-413: horario do ultimo contato igual ao gravado
# ------------------------------------------------------------------------------
from src.controllers import server_controller as srv  # noqa: E402

UUID = "7daf4613-bb13-46b2-b208-69b651fc1079"


class _Db(object):
    def get_fleet_status(self):
        return [{"uuid": UUID, "hostname": "lab", "ip_address": "192.168.56.161",
                 "status": "ONLINE", "last_seen": "2026-11-24 10:00:00",
                 "cycle_seconds": 35, "findings": {}, "hostnames": [],
                 "ip_addresses": []}]


class _Comandos(object):
    def list_for(self, *a, **k):
        return []

    def pending_count(self, *a, **k):
        return 0


class _Ctl(object):
    def __init__(self):
        self.auth_enabled = False
        self.auth_hash = self.auth_user = ""
        self.logger = logging.getLogger("teste")
        self.config = {"server": {}}
        self.db = _Db()
        self.commands = _Comandos()


def test_epoch_do_last_seen_e_exato():
    assert srv.epoch_do_last_seen("2026-11-24 10:00:00") == 1795514400.0
    with pytest.raises(ValueError):
        srv.epoch_do_last_seen("ontem")


def test_ultimo_contato_mostra_o_utc_gravado(monkeypatch):
    """REPROVA ec2f5b6: o fuso vinha de now() - utcnow(), duas leituras do
    relogio, e um microssegundo entre elas levava ao segundo anterior."""
    class Relogio(datetime.datetime):
        @classmethod
        def now(cls, tz=None):
            return datetime.datetime(2026, 11, 24, 7, 0, 0)

        @classmethod
        def utcnow(cls):
            return datetime.datetime(2026, 11, 24, 10, 0, 0, 1)

    falso = types.SimpleNamespace(**{k: getattr(datetime, k) for k in dir(datetime)
                                     if not k.startswith("__")})
    falso.datetime = Relogio
    monkeypatch.setattr(srv, "datetime", falso)
    monkeypatch.setenv("TZ", "America/Sao_Paulo")
    time.tzset()
    httpd = HTTPServer(("127.0.0.1", 0), srv.ServerHTTPHandler)
    httpd.controller = _Ctl()
    t = threading.Thread(target=httpd.serve_forever)
    t.daemon = True
    t.start()
    try:
        c = http.client.HTTPConnection("127.0.0.1", httpd.server_address[1],
                                       timeout=10)
        c.request("GET", "/")
        corpo = c.getresponse().read().decode("utf-8", "replace")
        c.close()
    finally:
        httpd.shutdown()
        httpd.server_close()
        monkeypatch.undo()
        time.tzset()
    assert "2026-11-24 10:00:00 UTC" in corpo
    assert "2026-11-24 07:00:00" in corpo


# ------------------------------------------------------------------------------
# Rodada 8 (notas de robustez): limpeza que falha em ler_em_lotes e
# inserir_lote nao esconde o erro original nem deixa o autocommit desligado
# ------------------------------------------------------------------------------
class _ConexaoQueFalha(object):
    """Delegacao para a conexao do psycopg2, com falhas escolhidas."""

    def __init__(self, bruta, cursor_nomeado_falha=False):
        object.__setattr__(self, "_bruta", bruta)
        object.__setattr__(self, "_falha", cursor_nomeado_falha)

    def cursor(self, *a, **k):
        if self._falha and k.get("name"):
            raise RuntimeError("cursor nomeado recusado")
        return self._bruta.cursor(*a, **k)

    def __getattr__(self, nome):
        return getattr(self._bruta, nome)

    def __setattr__(self, nome, valor):
        setattr(self._bruta, nome, valor)


@precisa_pg
def test_falha_ao_criar_o_cursor_devolve_o_autocommit(pg):
    """REPROVA fdfcb2c: o cursor era criado fora do try, e a conexao ficava
    com o autocommit desligado depois da falha."""
    conn = sqldb.conectar(pg)
    bruta = conn._c
    try:
        conn._c = _ConexaoQueFalha(bruta, cursor_nomeado_falha=True)
        with pytest.raises(RuntimeError, match="cursor nomeado"):
            list(sqldb.ler_em_lotes(conn, "SELECT 1", (), 10))
        assert bruta.autocommit is True
    finally:
        conn._c = bruta
        conn.close()


@precisa_pg
def test_lote_que_falha_mantem_o_erro_original(pg):
    """REPROVA fdfcb2c: com o ROLLBACK falhando, o erro da limpeza substituia
    o da gravacao."""
    conn = sqldb.conectar(pg)
    original = conn._cru
    try:
        conn.execute("CREATE TABLE t (a BIGINT UNIQUE)")

        def cai_no_rollback(sql):
            if sql == "ROLLBACK":
                raise RuntimeError("conexao caiu")
            return original(sql)

        conn._cru = cai_no_rollback
        with pytest.raises(sqldb.ErroDeIntegridade):
            conn.inserir_lote("INSERT INTO t (a) VALUES (?)", [(1,), (1,)])
    finally:
        conn._cru = original
        conn.close()
