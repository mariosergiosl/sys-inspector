# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_restauracao_e_certificados_do_agente.py
# DESCRIPTION: Findings of the review of 2026-12-29: restore over a database whose -wal stayed behind, database in use
# refused, count of captures compared with the copy; renewal whose answer was lost, client pair replaced together,
# log line of a refused renewal; revocation of every accepted certificate of the agent; agent CA with one file
# missing; cold archive forced to the disk and written one capture at a time.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import io
import json
import logging
import os
import sqlite3
import subprocess
import sys
import tarfile
import time
import tracemalloc
import urllib.error
from contextlib import closing

import pytest
import yaml

from src.core import arquivo_frio, autenticacao as aut, backup, mtls, sqldb
from src.core.acessos import RegistroDeAcessos
from src.core.database import DatabaseManager
from src.core.outbox import Outbox

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AGENTE = "host-a"
DSN = os.environ.get("SI_PG_DSN", "")
MOTORES = ["sqlite", pytest.param("postgresql", marks=pytest.mark.skipif(
    not DSN or sqldb.psycopg2 is None, reason="SI_PG_DSN nao definido ou psycopg2 ausente"))]


@pytest.fixture(params=MOTORES)
def destino(request, tmp_path):
    """Database of the case: a file, and also a disposable PostgreSQL schema when SI_PG_DSN points to one."""
    if request.param == "sqlite":
        return str(tmp_path / "s.db")
    conn = sqldb.conectar(DSN)
    try:
        conn.execute("DROP SCHEMA IF EXISTS public CASCADE")
        conn.execute("CREATE SCHEMA public")
    finally:
        conn.close()
    return DSN


# Writes captures and ends without closing the database: the -wal stays.
MORRE_SEM_FECHAR = """
import os, sqlite3, sys
c = sqlite3.connect(sys.argv[1])
c.execute("PRAGMA journal_mode=WAL"); c.execute("PRAGMA wal_autocheckpoint=0")
c.execute("CREATE TABLE IF NOT EXISTS snapshots (id INTEGER PRIMARY KEY, dado TEXT)")
c.executemany("INSERT INTO snapshots (dado) VALUES (?)", [(sys.argv[3] * 3000,)] * int(sys.argv[2]))
c.commit()
os._exit(9)
"""


def _gravar(banco, quantas, letra):
    subprocess.call([sys.executable, "-c", MORRE_SEM_FECHAR, banco, str(quantas), letra])


def _contar(banco):
    c = sqlite3.connect(banco)
    try:
        return (c.execute("SELECT COUNT(*) FROM snapshots").fetchone()[0],
                c.execute("SELECT COUNT(*) FROM snapshots WHERE dado LIKE 'B%'").fetchone()[0],
                c.execute("PRAGMA integrity_check").fetchone()[0])
    finally:
        c.close()


@pytest.fixture
def copia(tmp_path):
    """(archive, config, config path, database): a copy with 20 captures; the database has 60, 40 in the -wal."""
    banco = str(tmp_path / "server.db")
    config = {"storage": {"sqlite_path": banco},
              "server": {"ssl_cert": str(tmp_path / "tls" / "c.pem"), "ssl_key": str(tmp_path / "tls" / "k.pem")}}
    cfg = str(tmp_path / "config.yaml")
    with open(cfg, "w") as arq:
        yaml.safe_dump(config, arq)
    _gravar(banco, 20, "A")
    arquivo, _m = backup.criar(config, cfg, str(tmp_path / "copias"), agora=1796000000)
    _gravar(banco, 40, "B")
    assert os.path.getsize(banco + "-wal") > 0
    return arquivo, config, cfg, banco


def test_restauracao_nao_mistura_o_wal_do_banco_anterior(copia):
    arquivo, config, cfg, banco = copia
    r = backup.restaurar(arquivo, forcar=True, config=config, caminho_config=cfg, agora=1796000100)
    assert r["banco"]["capturas"] == 20
    assert _contar(banco) == (20, 0, "ok")
    guardado = [g for g in r["guardados"] if "server.db.antes" in g and not g.endswith(("-wal", "-shm"))]
    # The previous database keeps everything it had, with its -wal beside it.
    assert len(guardado) == 1 and os.path.exists(guardado[0] + "-wal")
    assert _contar(guardado[0]) == (60, 40, "ok")
    assert not [n for n in os.listdir(os.path.dirname(banco)) if ".parcial" in n]


def test_restauracao_recusa_banco_em_uso(copia):
    arquivo, config, cfg, banco = copia
    outro = subprocess.Popen(
        [sys.executable, "-c", "import sys\nfrom src.core import sqldb\nt = sqldb.marcar_em_uso(sys.argv[1])\n"
         "print('pronto'); sys.stdout.flush(); sys.stdin.read()", banco],
        cwd=RAIZ, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    try:
        assert outro.stdout.readline().strip() == b"pronto"
        with pytest.raises(backup.ErroDeBackup) as erro:
            backup.restaurar(arquivo, forcar=True, config=config, caminho_config=cfg)
        assert "em uso" in str(erro.value)
    finally:
        outro.communicate(b"")
    assert _contar(banco) == (60, 40, "ok")
    # A process without the lock, with the file open.
    leitor = subprocess.Popen([sys.executable, "-c", "import sys\na = open(sys.argv[1])\nprint('pronto')\n"
                               "sys.stdout.flush(); sys.stdin.read()", banco],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    try:
        leitor.stdout.readline()
        assert str(leitor.pid) in sqldb.em_uso(banco)
    finally:
        leitor.communicate(b"")
    assert sqldb.em_uso(banco) == ""


def test_restauracao_compara_o_numero_de_capturas_com_o_da_copia(copia, tmp_path):
    arquivo, config, cfg, banco = copia
    alterada = str(tmp_path / "alterada.tar.gz")
    with tarfile.open(arquivo) as origem, tarfile.open(alterada, "w:gz") as destino:
        for info in origem.getmembers():
            dado = origem.extractfile(info).read()
            if info.name == backup.MANIFESTO:
                manifesto = json.loads(dado.decode("utf-8"))
                item = [i for i in manifesto["itens"] if i["papel"] == "banco"][0]
                assert item["capturas"] == 20
                item["capturas"] = 21
                dado = json.dumps(manifesto).encode("utf-8")
                info.size = len(dado)
            destino.addfile(info, io.BytesIO(dado))
    with pytest.raises(backup.ErroDeBackup) as erro:
        backup.restaurar(alterada, forcar=True, config=config, caminho_config=cfg)
    assert "21" in str(erro.value)
    assert _contar(banco) == (60, 40, "ok")


# ---------------------------------------------------------------- certificates

def _certs(destino):
    return mtls.Certificados(destino, transicao_horas=24)


def _meta(n, agente=AGENTE):
    agora = time.time()
    return {"agent_uuid": agente, "serial": n, "impressao": "f" + n, "de": agora, "ate": agora + 90 * 86400}


def _ident(n, agente=AGENTE):
    return {"agent_uuid": agente, "serial": n, "impressao": "f" + n}


def test_resposta_perdida_na_renovacao_nao_tira_o_agente_do_ar(destino):
    c, agora = _certs(destino), time.time()
    c.registrar(_meta("1"))
    c.registrar(_meta("2"))         # the answer with this one never reached the agent
    assert c.situacao("1") == mtls.ATIVO                       # it can ask again
    assert c.autorizar(_ident("1"), agora=agora + 25 * 3600)[0]
    c.registrar(_meta("3"))
    assert c.autorizar(_ident("3"), agora=agora + 60)[0]        # first use of the new one
    assert (c.situacao("1"), c.situacao("2"), c.situacao("3")) == (mtls.TROCADO, mtls.TROCADO, mtls.ATIVO)
    assert c.autorizar(_ident("1"), agora=agora + 3600)[0]
    assert not c.autorizar(_ident("1"), agora=agora + 26 * 3600)[0]


def test_revogar_atinge_todos_os_certificados_aceitos_do_agente(destino):
    c = _certs(destino)
    c.registrar(_meta("1"))
    c.registrar(_meta("2"))
    assert c.autorizar(_ident("2"))[0] and c.autorizar(_ident("1"))[0]
    c.registrar(_meta("9", "host-b"))
    assert c.revogar("2", "admin") == 2
    assert c.autorizar(_ident("1")) == (False, "certificado revogado")
    assert c.autorizar(_ident("2")) == (False, "certificado revogado")
    assert c.autorizar(_ident("9", "host-b"))[0]
    assert c.revogar("2", "admin") == 0


def test_ca_incompleta_nao_e_trocada(tmp_path):
    for falta in (0, 1):
        ca = (str(tmp_path / ("ca%d.pem" % falta)), str(tmp_path / ("ca%d.key" % falta)))
        assert mtls.garantir_ca(*ca)
        with open(ca[1 - falta], "rb") as arq:
            antes = arq.read()
        os.remove(ca[falta])
        with pytest.raises(mtls.ErroMtls) as erro:
            mtls.garantir_ca(*ca)
        assert "falta " + ca[falta] in str(erro.value)
        with open(ca[1 - falta], "rb") as arq:
            assert arq.read() == antes
        assert not os.path.exists(ca[falta])


class _Banco(object):
    agent_id = AGENTE


@pytest.fixture
def agente(tmp_path):
    """Agent side with a certificate 5 days from its end, and the CA that signs."""
    ca = (str(tmp_path / "ca.pem"), str(tmp_path / "ca.key"))
    mtls.garantir_ca(*ca)
    with open(ca[0], "rb") as a, open(ca[1], "rb") as b:
        par = (a.read(), b.read())
    w = Outbox.__new__(Outbox)
    w.db, w.server_ip, w.renew_days, w.timeout = _Banco(), "127.0.0.1", 30, 5
    w.enroll_token_file = ""
    w.client_cert, w.client_key = str(tmp_path / "agent.pem"), str(tmp_path / "agent.key")
    csr, chave = mtls.gerar_pedido(AGENTE)
    mtls.trocar_par(w.client_cert, w.client_key, mtls.assinar_pedido(csr, par[0], par[1], AGENTE, dias=5)[0], chave)
    w.par_da_ca = par
    return w


def _par_confere(cert, chave):
    from cryptography import x509
    from cryptography.hazmat.backends import default_backend
    from cryptography.hazmat.primitives import serialization
    with open(cert, "rb") as a, open(chave, "rb") as b:
        return (x509.load_pem_x509_certificate(a.read(), default_backend()).public_key().public_numbers()
                == serialization.load_pem_private_key(b.read(), None, default_backend()).public_key()
                .public_numbers())


def _assina(w):
    return lambda _rota, corpo: {"cert_pem": mtls.assinar_pedido(
        corpo["csr_pem"], w.par_da_ca[0], w.par_da_ca[1], AGENTE)[0].decode("ascii")}


def test_parada_no_meio_da_troca_do_par_e_terminada_na_volta(agente, monkeypatch):
    agente._post = _assina(agente)
    original, feitas = os.rename, []

    def para_na_segunda(de, para):
        if de.endswith(".novo"):
            feitas.append(de)
            if len(feitas) == 2:
                raise KeyboardInterrupt()
        original(de, para)
    monkeypatch.setattr(os, "rename", para_na_segunda)
    with pytest.raises(KeyboardInterrupt):
        agente.garantir_certificado()
    monkeypatch.setattr(os, "rename", original)
    assert not _par_confere(agente.client_cert, agente.client_key)
    # Inside the hour between two checks: the pair is finished anyway.
    agente.garantir_certificado()
    assert _par_confere(agente.client_cert, agente.client_key)
    with open(agente.client_cert, "rb") as arq:
        assert mtls.dias_restantes(arq.read()) > 80


def test_certificado_de_outra_chave_nao_substitui_o_par(agente):
    outro = mtls.gerar_pedido(AGENTE)[0].decode("ascii")
    agente._post = lambda _rota, _corpo: _assina(agente)(None, {"csr_pem": outro})
    with open(agente.client_cert, "rb") as arq:
        antes = arq.read()
    assert agente.garantir_certificado() is None
    with open(agente.client_cert, "rb") as arq:
        assert arq.read() == antes
    assert _par_confere(agente.client_cert, agente.client_key)


@pytest.mark.parametrize("codigo", [401, 409])
def test_renovacao_recusada_tem_mensagem_propria(agente, caplog, codigo):
    def recusa(*_a):
        raise urllib.error.HTTPError("https://x", codigo, "no", {}, None)
    agente._post = recusa
    with caplog.at_level(logging.WARNING):
        agente.garantir_certificado()
    texto = "\n".join(r.getMessage() for r in caplog.records)
    assert "renewal refused" in texto and "Enrollment refused" not in texto


# ---------------------------------------------------------------- cold archive

def _capturas(tmp_path, quantas, tamanho):
    banco = str(tmp_path / "s.db")
    db = DatabaseManager(banco, max_snapshots=0, estado_dir=str(tmp_path))
    for i in range(quantas):
        db.insert_snapshot({"bundle": os.urandom(tamanho // 2).hex()}, agent_uuid=AGENTE,
                           custody={"digest": str(i)})
    return banco


def test_arquivo_frio_vai_ao_disco_antes_das_lapides(tmp_path, monkeypatch):
    banco, ordem = _capturas(tmp_path, 3, 2000), []
    original = os.fsync

    def fsync(fd):
        c = sqlite3.connect(banco)
        lapides = c.execute("SELECT COUNT(*) FROM snapshots WHERE archive_file IS NOT NULL").fetchone()[0]
        c.close()
        ordem.append((os.path.isdir("/proc/self/fd/%d" % fd), lapides))
        original(fd)
    monkeypatch.setattr(os, "fsync", fsync)
    r = arquivo_frio.arquivar(banco, str(tmp_path / "frio"), time.time() + 10)
    assert r["viraram_lapide"] == 3
    assert ordem == [(False, 0), (True, 0)]     # the file, then its folder, both before the bank


def test_arquivo_frio_grava_captura_a_captura(tmp_path):
    banco = _capturas(tmp_path, 20, 1000000)
    tracemalloc.start()
    try:
        r = arquivo_frio.arquivar(banco, str(tmp_path / "frio"), time.time() + 10)
        pico = tracemalloc.get_traced_memory()[1]
        assert arquivo_frio.restaurar(banco, r["arquivo"])[0] == 20
        pico_da_volta = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert r["viraram_lapide"] == 20
    assert max(pico, pico_da_volta) < 10000000     # 20 MB of captures


def test_arquivo_frio_que_falha_nao_deixa_parcial(tmp_path, monkeypatch):
    banco = _capturas(tmp_path, 2, 2000)
    monkeypatch.setattr(sqldb, "gravar_no_disco", lambda _c: (_ for _ in ()).throw(OSError("disk full")))
    with pytest.raises(OSError):
        arquivo_frio.arquivar(banco, str(tmp_path / "frio"), time.time() + 10)
    assert os.listdir(str(tmp_path / "frio")) == []
    c = sqlite3.connect(banco)
    assert c.execute("SELECT COUNT(*) FROM snapshots WHERE archive_file IS NOT NULL").fetchone()[0] == 0
    c.close()


# ------------------------------------------------------------------------------
# Login lock and certificate in force, in both databases (2026-12-29)
# ------------------------------------------------------------------------------
def test_trava_por_endereco_nos_dois_bancos(destino, tmp_path):
    a = aut.Autenticacao(destino, aut.Cofre(str(tmp_path / "k")), RegistroDeAcessos(destino), {"max_attempts": 3})
    uid = a.criar_local("ana", "senha-de-teste-123", aut.ANALISTA)
    agora = time.time()
    for _ in range(3):
        assert a.entrar("ana", "errada", endereco="192.0.2.1", agora=agora)[0] is None
    assert a.entrar("ana", "senha-de-teste-123", endereco="192.0.2.1", agora=agora) == (None, "travado")
    assert a.enderecos_travados(agora) == {uid: 1}
    assert a.entrar("ana", "senha-de-teste-123", endereco="192.0.2.2", agora=agora)[0]
    a.entrar("ana", "errada", endereco="192.0.2.3", agora=agora - 7200)
    a.abrir_sessao(a.usuario(uid), "192.0.2.2", "")
    with closing(sqldb.conectar(destino)) as conn:
        assert [l[0] for l in conn.execute("SELECT endereco FROM painel_tentativas").fetchall()] == ["192.0.2.1"]


def test_certificado_em_vigor_nos_dois_bancos(destino):
    c, agora = _certs(destino), time.time()
    assert not c.tem_valido(AGENTE)
    with closing(sqldb.conectar(destino)) as conn:
        for n, (situacao, ate, trocado) in enumerate((
                (mtls.REVOGADO, agora + 900, None), (mtls.ATIVO, agora - 1, None),
                (mtls.TROCADO, agora + 900, agora - 25 * 3600))):
            conn.execute("INSERT INTO agent_certificates (agent_uuid, serial, impressao, de, ate, situacao, emitido, "
                         "trocado_em) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                         (AGENTE, "s%d" % n, "i%d" % n, agora - 9, ate, situacao, agora - 9, trocado))
        conn.commit()
        assert not c.tem_valido(AGENTE), "revoked, expired and replaced outside the window"
        conn.execute("UPDATE agent_certificates SET trocado_em = ? WHERE serial = 's2'", (agora - 60,))
        conn.commit()
    assert c.tem_valido(AGENTE)
