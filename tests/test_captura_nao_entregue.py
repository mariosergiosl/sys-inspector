# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_captura_nao_entregue.py
# DESCRIPTION: The agent does not lose, in silence, a capture the server never received.
#
# WHY: On 2026-12-22 the custody screen of a lab host showed a broken chain. The count ceiling of the agent
#      (storage.max_snapshots) erased the content of captures still waiting for delivery: with the server down for 150
#      captures, 50 were lost, with no log line, and the server saw a gap in the chain.
#
# The queue tests below fail on 2.0.3.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import io
import json
import logging
import os
import sqlite3
import time
import urllib.error

import pytest

from src.core import custody, database, outbox as outbox_mod, sqldb
from src.core.database import (DatabaseManager, TOMBSTONE, PERDA_POR_CONTAGEM, PERDA_POR_DISCO,
                               PERDA_POR_TAMANHO)
from src.controllers.server_controller import custodia_anterior
from src.core.ingest import IngestQueue, process_batch, sanear_perda, ST_FAILED
from src.core.outbox import Outbox, PATH_INGEST

MEGA = 1048576


def _agente(tmp_path, teto=100, pendente_mb=1024, livre_mb=0):
    """Agent database with the protection of the undelivered queue on."""
    pasta = tmp_path / "agente"
    pasta.mkdir(exist_ok=True)
    db = DatabaseManager(db_path=str(pasta / "a.db"), max_snapshots=teto)
    db.proteger_fila(pendente_mb, livre_mb)
    return db


def _capturar(db, n, tamanho=10):
    """n chained captures, each one with a content of about 'tamanho' bytes."""
    for _ in range(n):
        conteudo = {"i": time.time(), "x": "y" * tamanho}
        db.insert_snapshot(conteudo, agent_uuid=db.agent_id, metrics={"cpu": 1.0, "pids": 7},
                           findings_summary={"High": 2},
                           custody=custody.build_record(conteudo, db.agent_id, "t",
                                                        db.get_last_digest(db.agent_id)))


def _sql(db, sql, params=()):
    conn = sqlite3.connect(db.db_path)
    try:
        r = conn.execute(sql, params).fetchall()
        conn.commit()
        return r
    finally:
        conn.close()


class _Servidor(object):
    """Server side in memory: the actual queue, storage and custody check, without the network."""

    def __init__(self, tmp_path, aceita=True):
        pasta = tmp_path / "servidor"
        pasta.mkdir(exist_ok=True)
        self.db = DatabaseManager(db_path=str(pasta / "s.db"), max_snapshots=0)
        self.fila = IngestQueue(self.db.db_path)
        self.aceita = aceita
        self.fora = False
        self.recebidos = []

    def post(self, caminho, corpo):
        if self.fora:
            raise OSError("connection refused")
        corpo = json.loads(json.dumps(corpo))
        if caminho != PATH_INGEST:
            r = self.fila.grant_slots(corpo["agent_uuid"], corpo["pending"])
            r["stored_digests"] = self.db.digests_present(corpo["confirm_digests"], corpo["agent_uuid"])
            if not self.aceita:
                r.pop("accepts_declared_loss")
            return r
        self.recebidos.append(corpo)
        r = {"status": self.fila.enqueue(corpo["agent_uuid"], corpo)}
        process_batch(self.fila, self.db)
        return r


def _caixa(db, servidor, monkeypatch):
    o = Outbox(db, {"daemon": {"server_ip": "192.0.2.10", "auth_token": "t-1"}})
    o._post = servidor.post
    monkeypatch.setattr(o, "_host_identity", lambda: {})
    monkeypatch.setattr(o, "_should_wait", lambda: False)
    monkeypatch.setattr(o, "_chave_do_agente", lambda: ("", None))
    return o


def _entregar_tudo(caixa, voltas=60):
    total = 0
    for _ in range(voltas):
        n = caixa.deliver_once()
        total += n
        if not n:
            break
    return total


def _serie(servidor, agente):
    linhas = servidor.db.get_custody_rows(agente)
    return linhas, custody.conferir_serie(custody.registros_na_ordem(linhas))


# ------------------------------------------------------------------------------
# THE COUNT CEILING NO LONGER ERASES WHAT WAS NOT DELIVERED
# ------------------------------------------------------------------------------
def test_servidor_fora_por_150_capturas_nao_perde_nenhuma(tmp_path, monkeypatch):
    """FAILS on 2.0.3: only 100 of the 150 captures were still there to deliver."""
    db, servidor = _agente(tmp_path), _Servidor(tmp_path)
    caixa = _caixa(db, servidor, monkeypatch)
    servidor.fora = True
    for _ in range(3):
        _capturar(db, 50)
        assert caixa.deliver_once() == 0
    servidor.fora = False
    assert _entregar_tudo(caixa) == 150
    linhas, (ok, problemas) = _serie(servidor, db.agent_id)
    assert len(linhas) == 150 and all(l["has_payload"] for l in linhas)
    assert ok, problemas


def test_captura_maior_que_o_servidor_aceita_nao_segura_a_fila(tmp_path, monkeypatch):
    """[F-588] FAILS on 6a05f87: refused forever, with every later capture behind it."""
    db, servidor = _agente(tmp_path), _Servidor(tmp_path)
    caixa = _caixa(db, servidor, monkeypatch)
    monkeypatch.setattr(database, "MAX_CORPO_BYTES", 50000, raising=False)
    del caixa._post

    class _Resposta(io.BytesIO):
        """What urlopen gives back: the server of the tests, with the real size limit."""

    def abrir(pedido, **_):
        if len(pedido.data) > 50000:
            raise urllib.error.HTTPError(pedido.full_url, 400, "Bad Request", {}, io.BytesIO(b"{}"))
        caminho = pedido.full_url.split("443", 1)[-1] if "443" in pedido.full_url else pedido.selector
        return _Resposta(json.dumps(servidor.post(caminho, json.loads(pedido.data.decode()))).encode())
    monkeypatch.setattr(outbox_mod.urllib.request, "urlopen", abrir)
    _capturar(db, 1)
    _capturar(db, 1, tamanho=100000)
    _capturar(db, 2)
    for _ in range(6):
        caixa.deliver_once()
    linhas, (ok, problemas) = _serie(servidor, db.agent_id)
    assert ok, problemas
    assert [(l["loss"] or {}).get("reason") for l in linhas] == [None, "capture_size", None, None]
    assert db.resumo_da_fila()["pendentes"] == 0


def test_recusa_de_outro_tipo_nao_apaga_a_captura(tmp_path, monkeypatch):
    """A proxy with a small limit answers 413: nothing is dropped, the capture waits."""
    db, servidor = _agente(tmp_path), _Servidor(tmp_path)
    caixa = _caixa(db, servidor, monkeypatch)
    original = caixa._post

    def post(caminho, corpo):
        if caminho == PATH_INGEST:
            raise urllib.error.HTTPError("https://x", 413, "Too Large", {}, io.BytesIO(b""))
        return original(caminho, corpo)
    caixa._post = post
    _capturar(db, 1)
    assert caixa.deliver_once() == 0
    assert len(_com_conteudo(db)) == 1 and db.resumo_da_fila()["perdidas"] == 0


def _com_conteudo(db):
    return [r[0] for r in _sql(db, "SELECT id FROM snapshots WHERE json_blob != ? ORDER BY id", (TOMBSTONE,))]


def test_o_entregue_e_nao_confirmado_nao_sai_pelo_teto(tmp_path):
    """
    Delivered is not stored. FAILS on 5fb652c: the count ceiling erased the content the server had received and could
    not write, and the capture was lost at both ends.
    """
    db = _agente(tmp_path, teto=5)
    _capturar(db, 8)
    ids = [r[0] for r in _sql(db, "SELECT id FROM snapshots ORDER BY id")]
    db.mark_as_synced(ids[:6])
    _capturar(db, 1)
    assert _com_conteudo(db) == ids + [ids[-1] + 1]
    # Confirmed by the server, it leaves.
    assert db.purge_confirmed(ids[:4]) == 4
    assert _com_conteudo(db) == ids[4:] + [ids[-1] + 1]
    assert _sql(db, "SELECT COUNT(*) FROM snapshots WHERE loss IS NOT NULL") == [(0,)]


def test_no_limite_em_disco_o_entregue_sai_antes_do_nao_entregue(tmp_path):
    """The server has a copy of the delivered one; the loss is declared all the same."""
    db = _agente(tmp_path, pendente_mb=3)
    _capturar(db, 2, tamanho=MEGA)
    ids = [r[0] for r in _sql(db, "SELECT id FROM snapshots ORDER BY id")]
    db.mark_as_synced(ids[1:])
    _capturar(db, 1, tamanho=MEGA)
    assert _com_conteudo(db) == [ids[0], ids[1] + 1]
    assert _sql(db, "SELECT synced, payload_bytes FROM snapshots WHERE id = ?", (ids[1],)) == [(0, 0)]
    assert json.loads(_sql(db, "SELECT loss FROM snapshots WHERE id = ?", (ids[1],))[0][0])["reason"] == \
        PERDA_POR_TAMANHO


def test_as_nunca_confirmadas_nao_seguram_as_outras(tmp_path):
    """FAILS on 5fb652c: the first ones came back in every request, and the rest was never asked."""
    db = _agente(tmp_path)
    _capturar(db, 7)
    ids = [r[0] for r in _sql(db, "SELECT id FROM snapshots ORDER BY id")]
    db.mark_as_synced(ids)
    pedidas = [c["id"] for _ in range(3) for c in db.get_confirmed_candidates(limit=3)]
    assert pedidas == ids
    assert [c["id"] for c in db.get_confirmed_candidates(limit=3)] == ids[:3]


def test_agente_sem_servidor_mantem_o_teto_de_sempre(tmp_path):
    """Nothing will ever be delivered there: the ceiling covers every capture, with no loss declared."""
    db = _agente(tmp_path, teto=3, pendente_mb=0)
    _capturar(db, 5)
    assert _sql(db, "SELECT COUNT(*) FROM snapshots WHERE json_blob != ?", (TOMBSTONE,)) == [(3,)]
    assert _sql(db, "SELECT COUNT(*) FROM snapshots WHERE loss IS NOT NULL") == [(0,)]


# ------------------------------------------------------------------------------
# PAST THE LIMIT, THE LOSS IS SAID
# ------------------------------------------------------------------------------
def test_passou_do_limite_em_disco_a_perda_vai_ao_log_e_ao_servidor(tmp_path, monkeypatch, caplog):
    """The oldest one leaves, the custody arrives and the chain still checks."""
    db, servidor = _agente(tmp_path, pendente_mb=3), _Servidor(tmp_path)
    caixa = _caixa(db, servidor, monkeypatch)
    with caplog.at_level(logging.WARNING):
        _capturar(db, 5, tamanho=MEGA - 2000)
    assert "2 undelivered capture(s) lost" in caplog.text or caplog.text.count("1 undelivered capture(s) lost") == 2
    assert db.resumo_da_fila()["pendentes"] == 3 and db.resumo_da_fila()["perdidas"] == 2
    _entregar_tudo(caixa)
    linhas, (ok, problemas) = _serie(servidor, db.agent_id)
    assert ok, problemas
    assert [l["loss"]["reason"] if l["loss"] else None for l in linhas] == [PERDA_POR_TAMANHO] * 2 + [None] * 3
    assert [l["has_payload"] for l in linhas] == [False] * 2 + [True] * 3
    # The summary of what was lost arrives too: the analyst knows there were findings.
    assert servidor.db.get_capture_meta(linhas[0]["id"])["findings_summary"]["High"] == 2


def test_a_captura_mais_nova_nunca_e_descartada(tmp_path):
    db = _agente(tmp_path, pendente_mb=1)
    _capturar(db, 2, tamanho=2 * MEGA)
    assert db.resumo_da_fila()["pendentes"] == 1
    assert _sql(db, "SELECT json_blob != ? FROM snapshots ORDER BY id DESC LIMIT 1", (TOMBSTONE,)) == [(1,)]


def test_o_arquivo_do_banco_volta_a_encolher(tmp_path, monkeypatch):
    """[F-591] FAILS on 6a05f87: the file kept its largest size for good."""
    monkeypatch.setattr(database, "SOBRA_PARA_ENCOLHER", MEGA, raising=False)
    db = _agente(tmp_path)
    _capturar(db, 8, tamanho=MEGA)
    ids = [r[0] for r in _sql(db, "SELECT id FROM snapshots ORDER BY id")]
    db.mark_as_synced(ids)
    assert db.purge_confirmed(ids) == 8
    antes = os.path.getsize(db.db_path)
    _capturar(db, 1)
    assert antes > 8 * MEGA and os.path.getsize(db.db_path) < MEGA
    assert len(_sql(db, "SELECT id FROM snapshots WHERE digest IS NOT NULL")) == 9
    # Not again at once, and never without room for the copy.
    assert db._devolver_espaco() is False
    monkeypatch.setattr(database, "INTERVALO_PARA_ENCOLHER", 0)
    monkeypatch.setattr(sqldb, "tamanho", lambda c: (100 * MEGA, 60 * MEGA))
    monkeypatch.setattr(db, "_livre_no_disco_mb", lambda: 80)
    assert db._devolver_espaco() is False
    monkeypatch.setattr(db, "_livre_no_disco_mb", lambda: 100)
    assert db._devolver_espaco() is True


def test_o_espaco_livre_do_arquivo_conta_como_disco(tmp_path, monkeypatch):
    """[F-591] FAILS on 6a05f87: with the disk short, captures were dropped although the file had room."""
    db = _agente(tmp_path, teto=2, livre_mb=5)
    monkeypatch.setattr(db, "_livre_no_disco_mb", lambda: 1)
    _capturar(db, 1, tamanho=8 * MEGA)
    ids = [r[0] for r in _sql(db, "SELECT id FROM snapshots")]
    db.mark_as_synced(ids)
    db.purge_confirmed(ids)
    _capturar(db, 4)
    assert db.resumo_da_fila()["perdidas"] == 0


@pytest.mark.parametrize("livre,esperado", [(100, 4), (9000, 7), (None, 7)])
def test_pouco_disco_livre_volta_ao_teto_por_contagem(tmp_path, monkeypatch, livre, esperado):
    """A short disk keeps what older versions kept, never less; unknown free space changes nothing."""
    db = _agente(tmp_path, teto=4, livre_mb=512)
    monkeypatch.setattr(db, "_livre_no_disco_mb", lambda: livre)
    _capturar(db, 7)
    assert db.resumo_da_fila()["pendentes"] == esperado
    motivos = [json.loads(r[0])["reason"] for r in _sql(db, "SELECT loss FROM snapshots WHERE loss IS NOT NULL")]
    assert motivos == [PERDA_POR_DISCO] * (7 - esperado)


def test_servidor_antigo_nao_recebe_captura_vazia(tmp_path, monkeypatch):
    """A 2.0.3 server would store a capture without content: the loss waits for the upgrade."""
    db, servidor = _agente(tmp_path, pendente_mb=1), _Servidor(tmp_path, aceita=False)
    caixa = _caixa(db, servidor, monkeypatch)
    _capturar(db, 3, tamanho=MEGA // 2 + 1000)
    _entregar_tudo(caixa)
    assert [c for c in servidor.recebidos if c.get("loss")] == []
    servidor.aceita = True
    _capturar(db, 1)
    _entregar_tudo(caixa)
    _capturar(db, 1)
    _entregar_tudo(caixa)
    linhas, (ok, problemas) = _serie(servidor, db.agent_id)
    assert ok, problemas
    assert sum(1 for l in linhas if l["loss"]) == 2


# ------------------------------------------------------------------------------
# WHAT 2.0.3 ALREADY LOST
# ------------------------------------------------------------------------------
def test_perda_de_versao_anterior_e_declarada_depois_da_atualizacao(tmp_path, monkeypatch):
    """The gap left by 2.0.3 becomes a declared loss, back in its place in the series."""
    db, servidor = _agente(tmp_path), _Servidor(tmp_path)
    caixa = _caixa(db, servidor, monkeypatch)
    _capturar(db, 6)
    ids = [r[0] for r in _sql(db, "SELECT id FROM snapshots ORDER BY id")]
    # State of the database as 2.0.3 left it: two captures erased before delivery, no size column filled.
    _sql(db, "UPDATE snapshots SET payload_bytes = NULL")
    _sql(db, "UPDATE snapshots SET json_blob = ?, purged_at = 1700000000 WHERE id IN (?, ?)",
         (TOMBSTONE, ids[2], ids[3]))
    _entregar_tudo(caixa)
    assert _serie(servidor, db.agent_id)[1][0] is False
    db.proteger_fila(1024)
    _capturar(db, 1)
    _entregar_tudo(caixa)
    linhas, (ok, problemas) = _serie(servidor, db.agent_id)
    assert ok, problemas
    perdas = [l for l in linhas if l["loss"]]
    assert [p["loss"]["reason"] for p in perdas] == [PERDA_POR_CONTAGEM] * 2
    # Dated by the capture: a late loss never passes for the latest capture of the host.
    historico = servidor.db.get_history(0, time.time() + 1, agent_filter=db.agent_id)
    assert historico[0]["id"] not in [p["id"] for p in perdas]
    assert db.resumo_da_fila()["pendentes"] == 0
    # The next capture is checked against the last delivered one, not against the late loss
    # stored before it (seen on 2026-12-22 with the installed package). The one after the
    # gap keeps the break found when it arrived, before the declaration.
    elos = [custody.conferir_na_ingestao(
        l["custody"], None, servidor.db.get_previous_custody(db.agent_id, l["id"]))["elo"]
        for l in linhas if not l["loss"]]
    assert elos == ["primeira captura", "ok", "quebrado", "ok", "ok"]


def test_anterior_segue_a_perda_que_continua_a_cadeia_e_pula_a_tardia(tmp_path):
    """End of the chain: a, loss b (after a), late loss z, loss c (after b)."""
    db = DatabaseManager(db_path=str(tmp_path / "s.db"), max_snapshots=0)
    ids = []
    for digest, antes, perda in (("a", "0", None), ("b", "a", 1), ("z", "y", 1), ("c", "b", 1), ("d", "x", None)):
        ids.append(db.insert_snapshot({"i": digest}, agent_uuid="g",
                                      custody={"digest": digest, "previous_digest": antes}))
        if perda:
            _sql(db, "UPDATE snapshots SET loss = '{}' WHERE id = ?", (ids[-1],))
    fins = [(db.get_previous_custody("g", i) or {}).get("digest") for i in ids]
    assert fins == [None, "a", "b", "b", "c"]
    # d points to x, which nobody declared: still a break.
    ultimo = db.get_previous_custody("g", ids[-1])
    assert custody.conferir_na_ingestao({"digest": "d", "previous_digest": "x"}, None, ultimo)["elo"] == "quebrado"


# ------------------------------------------------------------------------------
# THE CHECK STILL SEES A BREAK
# ------------------------------------------------------------------------------
def _linha(digest, anterior, perda=None):
    return {"custody": {"digest": digest, "previous_digest": anterior}, "loss": perda}


def test_captura_que_falta_sem_declaracao_continua_ruptura():
    linhas = [_linha("a", custody.GENESIS), _linha("c", "b")]
    assert custody.conferir_serie(custody.registros_na_ordem(linhas))[0] is False


def test_captura_fora_de_ordem_sem_perda_continua_ruptura():
    linhas = [_linha("a", custody.GENESIS), _linha("c", "b"), _linha("b", "a")]
    assert custody.conferir_serie(custody.registros_na_ordem(linhas))[0] is False


def test_perda_mais_antiga_que_tudo_volta_ao_comeco():
    """The first captures were lost and declared late: they go before the first one stored."""
    linhas = [_linha("c", "b"), _linha("d", "c"), _linha("a", custody.GENESIS, {"reason": "x"}),
              _linha("b", "a", {"reason": "x"})]
    ordem = custody.registros_na_ordem(linhas)
    assert [r["digest"] for r in ordem] == ["a", "b", "c", "d"]
    assert custody.conferir_serie(ordem)[0] is True


@pytest.mark.parametrize("linhas", [
    # Two losses for the same place, a loss that points nowhere and a loop between two losses.
    [_linha("a", custody.GENESIS), _linha("b", "a", {"reason": "x"}), _linha("d", "a", {"reason": "x"})],
    [_linha("a", custody.GENESIS), _linha("z", "inexistente", {"reason": "x"})],
    [_linha("a", custody.GENESIS), _linha("p", "q", {"reason": "x"}), _linha("q", "p", {"reason": "x"})],
])
def test_perda_forjada_nao_passa_por_serie_integra(linhas):
    ordem = custody.registros_na_ordem(linhas)
    assert len(ordem) == len(linhas)
    assert custody.conferir_serie(ordem)[0] is False


def _corpo(digest="d1", anterior=custody.GENESIS, **mais):
    return dict({"agent_uuid": "h1", "bundle": {"a": 1},
                 "custody": {"digest": digest, "previous_digest": anterior, "signature": "s1"}}, **mais)


def _processar(servidor, corpo):
    """One entry through the queue, as the server does; returns what the work after the write received."""
    vistos = []
    _sql(servidor.db, "DELETE FROM ingest_queue")
    servidor.fila.enqueue("h1", corpo)
    process_batch(servidor.fila, servidor.db, on_stored=lambda i, a, p: vistos.append((i, p)))
    return vistos


def test_retomada_confere_o_que_foi_gravado_e_nao_o_que_chegou(tmp_path, caplog):
    """[AUD-251] FAILS before the fix: the package that arrived again was checked in place of the stored one."""
    servidor = _Servidor(tmp_path)
    servidor.post(PATH_INGEST, _corpo())                          # stored, custody check still pending
    outro = _corpo(bundle={"a": "outro"}, perda_anterior={"reason": "x"})
    outro["custody"]["signature"] = "s2"
    with caplog.at_level(logging.WARNING):
        (ident, payload), = _processar(servidor, outro)
    assert payload["bundle"] == {"a": 1} and payload["custody"]["signature"] == "s1"
    assert payload["perda_anterior"] is None and "another custody record" in caplog.text
    # Same entry again after the check: nothing is pending.
    servidor.db.set_custody_check(ident, {"conteudo": "ok"})
    assert _processar(servidor, _corpo()) == []
    # A stamp added by the server is not a difference; content already purged is not taken from the entry.
    _sql(servidor.db, "UPDATE snapshots SET custody_check = NULL, json_blob = ?", (TOMBSTONE,))
    (_, payload), = _processar(servidor, _corpo())
    assert payload["bundle"] is None


def test_conteudo_que_chega_depois_da_perda_ocupa_a_mesma_linha(tmp_path):
    """[AUD-252] FAILS before the fix: a second row with the same digest, a break in the chain."""
    servidor = _Servidor(tmp_path)
    perda = {"reason": PERDA_POR_TAMANHO, "lost_at": 5.0}
    servidor.post(PATH_INGEST, _corpo())
    servidor.post(PATH_INGEST, _corpo("d2", "d1", bundle=None, loss=perda))
    servidor.post(PATH_INGEST, _corpo("d3", "d2"))
    (ident, payload), = _processar(servidor, _corpo("d2", "d1"))
    linhas, (ok, problemas) = _serie(servidor, "h1")
    assert [l["custody"]["digest"] for l in linhas] == ["d1", "d2", "d3"] and ok, problemas
    assert linhas[1]["has_payload"] and not linhas[1]["loss"] and linhas[1]["id"] == ident
    assert payload["bundle"] == {"a": 1} and payload["perda_anterior"]["reason"] == PERDA_POR_TAMANHO
    # The link is checked against the capture it points to, not against d3 nor any later one.
    assert custodia_anterior(servidor.db, "h1", ident, payload)["digest"] == "d1"
    # Stopped before the check: the former loss is still known at the next start.
    (_, payload), = _processar(servidor, _corpo("d2", "d1"))
    assert payload["perda_anterior"]["reason"] == PERDA_POR_TAMANHO


def test_conteudo_tardio_com_outro_registro_e_recusado_e_fica_na_fila(tmp_path):
    servidor = _Servidor(tmp_path)
    servidor.post(PATH_INGEST, _corpo(bundle=None, loss={"reason": PERDA_POR_TAMANHO, "lost_at": 5.0}))
    outro = _corpo()
    outro["custody"]["signature"] = "s2"
    assert _processar(servidor, outro) == []
    linhas = servidor.db.get_custody_rows("h1")
    assert len(linhas) == 1 and linhas[0]["loss"] and not linhas[0]["has_payload"]
    (estado, guardado), = _sql(servidor.db, "SELECT status, payload FROM ingest_queue")
    assert estado == ST_FAILED and '"s2"' in guardado


def test_entrega_sem_conteudo_nao_apaga_a_perda(tmp_path):
    """A reason the server does not know is not a loss, and it is not the content either."""
    servidor = _Servidor(tmp_path)
    servidor.post(PATH_INGEST, _corpo(bundle=None, loss={"reason": PERDA_POR_TAMANHO, "lost_at": 5.0}))
    assert _processar(servidor, _corpo(bundle=None, loss={"reason": "x"})) == []
    linha, = servidor.db.get_custody_rows("h1")
    assert linha["loss"] and not linha["has_payload"]


def test_perda_sem_conferencia_e_retomada(tmp_path):
    servidor = _Servidor(tmp_path)
    corpo = _corpo(bundle=None, loss={"reason": PERDA_POR_TAMANHO, "lost_at": 5.0})
    servidor.post(PATH_INGEST, corpo)
    (_, payload), = _processar(servidor, corpo)
    assert payload["loss"]["reason"] == PERDA_POR_TAMANHO and payload["bundle"] is None


def test_perda_de_captura_ja_guardada_nao_entra(tmp_path):
    """A compromised agent cannot declare lost what the server already has."""
    servidor = _Servidor(tmp_path)
    corpo = {"agent_uuid": "h1", "bundle": {"a": 1}, "custody": {"digest": "d1", "previous_digest": custody.GENESIS}}
    servidor.post(PATH_INGEST, corpo)
    _sql(servidor.db, "DELETE FROM ingest_queue")
    servidor.post(PATH_INGEST, dict(corpo, bundle=None, loss={"reason": PERDA_POR_TAMANHO, "lost_at": 1.0}))
    linhas = servidor.db.get_custody_rows("h1")
    assert len(linhas) == 1 and linhas[0]["has_payload"] and not linhas[0]["loss"]


@pytest.mark.parametrize("bruto,esperado", [
    (None, None), ("x", None), ({"reason": "<script>"}, None), ({}, None),
    ({"reason": PERDA_POR_DISCO, "lost_at": "x", "extra": 1}, {"reason": PERDA_POR_DISCO, "lost_at": None}),
])
def test_perda_recebida_e_reduzida_ao_conhecido(bruto, esperado):
    assert sanear_perda(bruto) == esperado


# ------------------------------------------------------------------------------
# CONFIGURATION AND SCREENS
# ------------------------------------------------------------------------------
@pytest.mark.parametrize("daemon,guarda,esperado", [
    ({"server_ip": "192.0.2.10", "auth_token": "t"}, {}, (1024.0, 512.0)),
    ({"server_ip": "192.0.2.10", "auth_token": "t"}, {"max_pending_mb": 50, "min_free_mb": 9}, (50.0, 9.0)),
    ({"server_ip": "192.0.2.10", "auth_token": "t"}, {"max_pending_mb": "x", "min_free_mb": -1}, (1024.0, 512.0)),
    ({}, {"max_pending_mb": 50}, (0, 0)),
])
def test_o_daemon_liga_a_protecao_so_com_servidor(tmp_path, daemon, guarda, esperado):
    from src.controllers.daemon_controller import DaemonController
    d = DaemonController.__new__(DaemonController)
    d.config = {"daemon": daemon, "storage": guarda}
    d.logger = logging.getLogger("t")
    d.db = _agente(tmp_path, pendente_mb=0)
    d.outbox = Outbox(d.db, d.config)
    d._proteger_fila()
    assert (d.db.max_pending_mb, d.db.min_free_mb) == esperado


def test_a_tela_de_custodia_diz_perda_e_nao_ruptura():
    from src.controllers.server_controller import estado_da_serie
    assert estado_da_serie(True, 9, 0, 0, 2) == ("#ffd166", "integra, com perda declarada pelo agente")
    assert estado_da_serie(True, 9, 0, 0, 0)[1] == "integra"
    assert "ruptura" in estado_da_serie(False, 9, 0, 0, 2)[1]


def test_a_saude_do_agente_leva_atraso_e_perdas():
    from src.core.heartbeat import sanear_saude, saude_do_agente
    s = sanear_saude(saude_do_agente(pendentes=3, perdidas=2, atraso=60))
    assert (s["fila_pendente"], s["capturas_perdidas"], s["atraso_da_entrega"]) == (3, 2, 60)
