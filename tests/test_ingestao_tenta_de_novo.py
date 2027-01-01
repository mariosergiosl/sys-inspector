# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_ingestao_tenta_de_novo.py
# DESCRIPTION: A capture whose write failed is tried again until it is stored, and the
#              work after the write is repeated only where it is missing.
#
# WHY: On 2026-12-29 the review of 2.1.0 showed that a FAILED entry was never read again, that the resend of the agent
#      was answered as "duplicate", that a failure after the write ended as done without the alerts, and that a "host"
#      that was a list left the capture stored without custody check. The cases marked FAILS fail on 5fb652c.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import logging
import os
import sqlite3
import time

import pytest

from src.core import custody, ingest, sqldb
from src.core.database import DatabaseManager
from src.core.entrada_do_agente import sanear_envelope
from src.core.ingest import (IngestQueue, MAXIMO_DE_TENTATIVAS, ST_DONE, ST_EXHAUSTED, ST_FAILED,
                             drenar, espera_da_tentativa, process_batch)

AG = "7daf4613-bb13-46b2-b208-69b651fc1079"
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


class _Relogio(object):
    """time.time of the module under test, moved by hand."""

    def __init__(self, monkeypatch):
        self.adiante = 0
        verdadeiro = time.time
        monkeypatch.setattr(ingest.time, "time", lambda: verdadeiro() + self.adiante)


@pytest.fixture
def relogio(monkeypatch):
    return _Relogio(monkeypatch)


@pytest.fixture
def par(tmp_path, destino):
    db = DatabaseManager(db_path=destino, max_snapshots=0, estado_dir=str(tmp_path))
    return IngestQueue(db.db_path), db


def _envelopes(n):
    """n chained deliveries; the content is in clear, which is what the checks here read."""
    saida, anterior = [], None
    for i in range(n):
        dados = {"i": i, "timestamp": 1000.0 + i}
        registro = custody.build_record(dados, AG, "t", anterior)
        anterior = registro["digest"]
        saida.append({"bundle": dados, "custody": registro, "host": {"hostname": "h1"}, "metrics": {}})
    return saida


def _sql(db, sql, params=()):
    conn = sqldb.conectar(db.db_path)
    try:
        cur = conn.execute(sql, params)
        r = [tuple(x) for x in cur.fetchall()] if sql.lstrip().upper().startswith("SELECT") else []
        conn.commit()
        return r
    finally:
        conn.close()


def _quebrar(monkeypatch, db, quando):
    """insert_snapshot answers None, as it does on a full disk, while quando() is true."""
    verdadeiro = db.insert_snapshot
    monkeypatch.setattr(db, "insert_snapshot",
                        lambda *a, **k: None if quando(k) else verdadeiro(*a, **k))


# ------------------------------------------------------------------------------
# A FAILED WRITE IS TRIED AGAIN
# ------------------------------------------------------------------------------
def test_a_falha_passageira_e_gravada_depois(par, relogio, monkeypatch):
    """FAILS: the entry stayed FAILED for ever."""
    fila, db = par
    fora = {"sim": True}
    _quebrar(monkeypatch, db, lambda k: fora["sim"])
    fila.enqueue(AG, _envelopes(1)[0])
    assert process_batch(fila, db) == 0 and fila.stats()["failed"] == 1
    fora["sim"] = False
    assert process_batch(fila, db) == 0, "tried before the wait"
    relogio.adiante = espera_da_tentativa(1) + 1
    assert process_batch(fila, db) == 1
    assert fila.stats()["failed"] == 0 and db.count_snapshots() == 1


def test_a_espera_cresce_e_tem_teto():
    esperas = [espera_da_tentativa(n) for n in range(1, MAXIMO_DE_TENTATIVAS)]
    assert esperas == sorted(esperas) and esperas[0] == 30 and esperas[-1] == 3600
    assert 20 * 3600 < sum(esperas) < 30 * 3600


def test_entrada_que_falhou_na_versao_anterior_e_gravada(tmp_path):
    """FAILS: the table of 2.0.3, with an entry left there as FAILED, content included."""
    db = DatabaseManager(db_path=str(tmp_path / "s.db"), max_snapshots=0, estado_dir=str(tmp_path))
    fila = IngestQueue(db.db_path)
    fila.enqueue(AG, _envelopes(1)[0])
    _sql(db, "UPDATE ingest_queue SET status = ?, attempts = 1, error = 'x'", (ST_FAILED,))
    for coluna in ("next_try", "stages"):
        try:
            _sql(db, "ALTER TABLE ingest_queue DROP COLUMN " + coluna)
        except sqlite3.OperationalError:
            pass            # SQLite older than 3.35: the columns stay, with NULL
    assert process_batch(IngestQueue(db.db_path), db) == 1
    assert db.count_snapshots() == 1


@pytest.mark.parametrize("estado", [ST_FAILED, ST_EXHAUSTED])
def test_o_reenvio_recoloca_na_fila_e_guarda_o_conteudo_que_chegou_primeiro(par, estado):
    """FAILS: the answer was "duplicate" and nothing changed."""
    fila, db = par
    env = _envelopes(1)[0]
    fila.enqueue(AG, env)
    _sql(db, "UPDATE ingest_queue SET status = ?, next_try = ?", (estado, time.time() + 9999))
    assert fila.enqueue(AG, dict(env, bundle={"trocado": True})) == "received"
    assert process_batch(fila, db) == 1
    assert db.pacote_guardado(1) == env["bundle"]
    # Stored: from here on it is a duplicate again.
    assert fila.enqueue(AG, env) == "duplicate"


def test_esgotada_avisa_uma_vez_aparece_na_contagem_e_volta_no_reinicio(par, relogio, monkeypatch):
    """FAILS: there was no end, no count of its own and no alert."""
    fila, db = par
    fora = {"sim": True}
    _quebrar(monkeypatch, db, lambda k: fora["sim"])
    fila.enqueue(AG, _envelopes(1)[0])
    avisos = []
    for _ in range(MAXIMO_DE_TENTATIVAS + 3):
        process_batch(fila, db, ao_esgotar=lambda *a: avisos.append(a))
        relogio.adiante += 3601
    assert len(avisos) == 1 and avisos[0][0] == AG and avisos[0][1]["host"] == {"hostname": "h1"}
    assert fila.stats()["exhausted"] == 1 and fila.stats()["failed"] == 0
    fora["sim"] = False
    assert process_batch(fila, db) == 0
    assert fila.retomar_esgotadas() == 1
    assert process_batch(fila, db) == 1 and db.count_snapshots() == 1


def test_as_esgotadas_voltam_antes_da_criacao_dos_indices():
    """[F-913] FAILS on 034c414: SQLite takes no write while an index is made, and they stayed out until another start."""
    with open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                           "src", "controllers", "server_controller.py"), encoding="utf-8") as f:
        partida = f.read().split("    def run(self):")[1].split("\n    def ")[0]
    assert partida.count("retomar_esgotadas()") == partida.count("target=_preparar_telas") == 1
    assert partida.index("retomar_esgotadas()") < partida.index("target=_preparar_telas")


def test_o_aviso_que_falha_nao_para_o_lote(par, monkeypatch):
    fila, db = par
    envs = _envelopes(2)
    for e in envs:
        fila.enqueue(AG, e)
    _sql(db, "UPDATE ingest_queue SET attempts = ? WHERE id = 1", (MAXIMO_DE_TENTATIVAS - 1,))
    _quebrar(monkeypatch, db, lambda k: k["custody"]["digest"] == envs[0]["custody"]["digest"])

    def _sem_rede(*_a):
        raise OSError("down")
    assert process_batch(fila, db, ao_esgotar=_sem_rede) == 1


# ------------------------------------------------------------------------------
# THE CHAIN OF CUSTODY WITH A CAPTURE STORED LATE
# ------------------------------------------------------------------------------
def _servidor(tmp_path, db, **outros):
    """The steps of the product, with the destinations replaced by lists."""
    from src.controllers.depois_de_gravar import DepoisDeGravar
    from src.core.chaves_agentes import ChavesDosAgentes
    from src.core.events import EventStore, SerieDeCapturas

    class _Lista(list):
        enabled = True

        def enfileirar(self, *a, **k):
            self.append((a, k))

        def acrescentar(self, *a):
            self.append(a)

    class _Scap(object):
        rodadas = []

        def add(self, *a):
            self.rodadas.append(a)

    class _C(object):
        logger = logging.getLogger("teste")
        carimbos = None
        priv_key = None
        public_url = "https://s"

        def decrypt(self, pacote):
            return pacote

        decrypt_original = decrypt
    c = _C()
    c.db, c.notifier, c.siem, c.saidas, c.scap = db, _Lista(), _Lista(), _Lista(), _Scap()
    c.chaves = ChavesDosAgentes(db.db_path)
    c.events = EventStore(db.db_path)
    c.serie = SerieDeCapturas()
    for nome, valor in outros.items():
        setattr(c, nome, valor)
    return DepoisDeGravar(c)


@pytest.fixture
def achado(monkeypatch):
    """Every capture has one serious finding."""
    srv = pytest.importorskip("src.controllers.server_controller")
    monkeypatch.setattr(srv, "itens_para_alerta",
                        lambda dados: [{"severity": "Critical", "title": "x", "fingerprint": "x"}]
                        if dados else [])


def test_captura_gravada_depois_volta_ao_lugar_na_cadeia(tmp_path, par, relogio, monkeypatch, achado):
    """Three captures, the write of the second fails, the third is stored, then the second."""
    fila, db = par
    envs = _envelopes(3)
    falha = {"digest": envs[1]["custody"]["digest"]}
    _quebrar(monkeypatch, db, lambda k: k["custody"]["digest"] == falha["digest"])
    depois = _servidor(tmp_path, db)
    for e in envs:
        fila.enqueue(AG, e)
    assert process_batch(fila, db, on_stored=depois) == 2
    falha["digest"] = None
    relogio.adiante = 31
    assert process_batch(fila, db, on_stored=depois) == 1
    linhas = db.get_custody_rows(AG)
    registros = custody.registros_na_ordem(linhas)
    assert [r["digest"] for r in registros] == [e["custody"]["digest"] for e in envs]
    ok, problemas = custody.conferir_serie(registros)
    assert ok, problemas
    elos = dict((r["custody"]["digest"], r["check"]) for r in linhas)
    for e in envs[1:]:
        check = elos[e["custody"]["digest"]]
        assert check["elo"] == "ok" and check["problemas"] == [], check
    # And the next capture links to the third, not to the one stored last.
    proximo = custody.build_record({"i": 9}, AG, "t", envs[2]["custody"]["digest"])
    fila.enqueue(AG, {"bundle": {"i": 9}, "custody": proximo})
    assert process_batch(fila, db, on_stored=depois) == 1
    assert max(db.get_custody_rows(AG), key=lambda r: r["id"])["check"]["elo"] == "ok"


# ------------------------------------------------------------------------------
# STEPS AFTER THE WRITE
# ------------------------------------------------------------------------------
def test_so_a_etapa_que_faltou_e_repetida(tmp_path, par, relogio, monkeypatch, achado):
    """FAILS: a failure in the middle ended as done, without the export row and the events."""
    fila, db = par
    depois = _servidor(tmp_path, db)
    pedidos = {"n": 0}
    por_nas_saidas = depois.por_nas_saidas

    def _na_segunda(*a):
        pedidos["n"] += 1
        if pedidos["n"] == 1:
            raise OSError("disk I/O error")
        por_nas_saidas(*a)
    depois.por_nas_saidas = _na_segunda
    fila.enqueue(AG, _envelopes(1)[0])
    assert process_batch(fila, db, on_stored=depois) == 0
    assert fila.stats()["failed"] == 1
    assert len(depois.c.notifier) == 1 and len(depois.c.siem) == 1 and depois.c.saidas == []
    relogio.adiante = 31
    assert process_batch(fila, db, on_stored=depois) == 1
    assert len(depois.c.notifier) == 1, "the alert went out twice"
    assert len(depois.c.siem) == 1 and len(depois.c.saidas) == 1
    assert db.count_snapshots() == 1


def test_esgotada_diz_se_a_captura_foi_gravada(tmp_path, par, relogio, monkeypatch, achado):
    """
    2026-12-29: with the capture stored and one step failing until the last attempt, the
    alert said "Capture received and not stored by the server".
    """
    fila, db = par
    depois = _servidor(tmp_path, db)

    def _sem_disco(*_a):
        raise OSError("disk I/O error")
    depois.por_nas_saidas = _sem_disco
    fila.enqueue(AG, _envelopes(1)[0])
    _sql(db, "UPDATE ingest_queue SET attempts = ?", (MAXIMO_DE_TENTATIVAS - 1,))
    antes = len(depois.c.notifier)
    process_batch(fila, db, on_stored=depois, ao_esgotar=depois.esgotou)
    titulos = str(depois.c.notifier[antes:])
    assert "Capture stored, with steps not done after 30 attempts: exports" in titulos
    assert "not stored" not in titulos
    assert (fila.stats()["exhausted"], fila.stats()["exhausted_stored"]) == (0, 1)
    _quebrar(monkeypatch, db, lambda k: True)
    fila.enqueue(AG, _envelopes(2)[1])
    _sql(db, "UPDATE ingest_queue SET attempts = ? WHERE status = 'PENDING'", (MAXIMO_DE_TENTATIVAS - 1,))
    process_batch(fila, db, on_stored=depois, ao_esgotar=depois.esgotou)
    assert "Capture received and not stored by the server after 30 attempts" in str(depois.c.notifier[antes:])
    assert (fila.stats()["exhausted"], fila.stats()["exhausted_stored"]) == (1, 1)


def test_parada_entre_a_conferencia_e_os_alertas_ainda_avisa(tmp_path, par, achado):
    """FAILS: with the custody check stored, the entry was closed and nobody was told."""
    fila, db = par

    class Parada(BaseException):
        """The process ends here."""
    depois = _servidor(tmp_path, db)

    def _para(*_a):
        raise Parada()
    depois.avisar = _para
    fila.enqueue(AG, _envelopes(1)[0])
    with pytest.raises(Parada):
        process_batch(fila, db, on_stored=depois)
    outro = _servidor(tmp_path, db)
    assert process_batch(IngestQueue(db.db_path), db, on_stored=outro) == 1
    assert len(outro.c.notifier) == 1 and len(outro.c.saidas) == 1
    assert db.count_snapshots() == 1


def test_entrada_interrompida_na_versao_anterior_conta_como_nao_avisada(tmp_path, par, achado):
    """Stored and checked by 2.0.3, stopped there, with no mark of the steps."""
    fila, db = par
    env = _envelopes(1)[0]
    fila.enqueue(AG, env)
    db.insert_snapshot(env["bundle"], agent_uuid=AG, custody=env["custody"])
    db.set_custody_check(1, {"conteudo": "ok", "elo": "primeira", "conferido_em": time.time() + 1})
    depois = _servidor(tmp_path, db)
    assert process_batch(fila, db, on_stored=depois) == 1
    assert len(depois.c.notifier) == 1


def test_funcao_simples_continua_valendo_como_on_stored(par):
    fila, db = par
    vistos = []
    fila.enqueue(AG, _envelopes(1)[0])
    assert drenar(fila, db, on_stored=lambda *a: vistos.append(a)) == 1
    assert vistos[0][:2] == (1, AG)


# ------------------------------------------------------------------------------
# ENVELOPE
# ------------------------------------------------------------------------------
@pytest.mark.parametrize("campo,valor", [
    ("host", ["a"]), ("host", "texto"), ("metrics", [1]), ("findings_summary", 7), ("loss", [1]),
    ("custody", "x"), ("agent_key_change", 3), ("agent_public_key", {"a": 1}), ("capture_type", [1]),
])
def test_tipo_errado_no_envelope_nao_tira_a_captura_da_conferencia(tmp_path, par, achado, campo, valor):
    """FAILS for "host": the capture was stored, with no check, no alert and no event."""
    fila, db = par
    env = dict(_envelopes(1)[0], **{campo: valor})
    assert fila.enqueue(AG, env) == "received"
    depois = _servidor(tmp_path, db)
    assert process_batch(fila, db, on_stored=depois) == 1
    assert len(depois.c.notifier) == 1
    check = db.get_custody_rows(AG)[0]["check"] if campo != "custody" else {"problemas": ["tipo invalido"]}
    assert any("tipo invalido" in p for p in check["problemas"])


def test_campos_do_host_e_da_custodia_com_tipo_errado(par):
    env = _envelopes(1)[0]
    env["host"] = {"hostname": ["x"], "clock_offset": "NaN", "cycle_seconds": 60, "hostnames": "h"}
    env["custody"] = dict(env["custody"], signature=[1])
    limpo, fora = sanear_envelope(env)
    assert limpo["host"] == {"cycle_seconds": 60} and "signature" not in limpo["custody"]
    assert sorted(fora) == ["custody.signature", "host.clock_offset", "host.hostname", "host.hostnames"]


def test_envelope_valido_passa_sem_mudanca():
    env = dict(_envelopes(1)[0], loss={"reason": "x"}, extra={"novo": 1})
    env["host"].update(clock_offset=0.5, hostnames=["a"], capabilities={"a": 1}, campo_futuro=[1])
    limpo, fora = sanear_envelope(env)
    assert limpo == dict(env, findings_summary={}) and fora == []


def test_o_agente_nao_escreve_o_que_e_do_servidor():
    limpo, _ = sanear_envelope({"perda_anterior": {"reason": "x"}, "gravada_depois": True,
                                "envelope_invalido": ["x"]})
    assert not set(limpo) & {"perda_anterior", "gravada_depois", "envelope_invalido"}
    for bruto in (None, [], "x", 3):
        assert sanear_envelope(bruto)[0]["custody"] == {}


def test_estado_final_e_done(par):
    fila, db = par
    fila.enqueue(AG, _envelopes(1)[0])
    process_batch(fila, db)
    assert _sql(db, "SELECT status, attempts FROM ingest_queue") == [(ST_DONE, 1)]
