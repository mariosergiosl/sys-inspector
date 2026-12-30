# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_limites_da_entrega.py
# DESCRIPTION: Limits of what an agent delivers: envelope (F-680), registration and renewal (F-681,
#              F-683, F-689), ingestion queue (F-682), bodies (F-684) and cleanup (F-685, F-688).
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================
import json
import threading
import time
from http.server import HTTPServer
from urllib import error, request

from src.core import entrada_do_agente, retention
from src.core.ingest import IngestQueue


# ------------------------------------------------------------------------------
# Envelope
# ------------------------------------------------------------------------------
def test_textos_e_chaves_sem_tamanho_saem_do_envelope():
    """[F-680] FAILS on 6a05f87: a 5 MB host name went to the database and to every screen."""
    grande = "h" * 5000000
    limpo, fora = entrada_do_agente.sanear_envelope(
        {"agent_uuid": "u", "bundle": grande, "novo": 1, "lixo": grande, "metrics": {"a": 1, "b": grande},
         "host": {"hostname": grande, "fqdn": "a.b", "hostnames": ["x"] * 1000, "outra": [grande], "cap": 2},
         "custody": {"digest": "ab", "x": grande}})
    assert len(json.dumps(limpo)) < len(grande) + 1000 and limpo["bundle"] == grande
    assert limpo["host"] == {"fqdn": "a.b", "cap": 2} and limpo["novo"] == 1 and limpo["metrics"] == {"a": 1}
    assert sorted(fora) == ["custody.x", "envelope.lixo", "host.hostname", "host.hostnames", "host.outra", "metrics.b"]


# ------------------------------------------------------------------------------
# Registration, renewal and queue
# ------------------------------------------------------------------------------
def test_recusas_saem_por_idade_e_nunca_todas(monkeypatch):
    """[F-689] FAILS on 6a05f87: past 5,000 addresses the list was emptied."""
    from src.controllers import agentes_mtls as am
    am._RECUSAS.clear()
    for i in range(am.MAX_RECUSAS + 50):
        assert am._registrar_recusa("a%d" % i, agora=1000.0 + i / 1000.0)
    assert not am._registrar_recusa("a%d" % (am.MAX_RECUSAS + 49), agora=1010.0)
    assert len(am._RECUSAS) == am.MAX_RECUSAS
    assert am._registrar_recusa("novo", agora=9000.0) and len(am._RECUSAS) == 1
    am._RECUSAS.clear()


class _Pedido(object):
    client_address = ("192.0.2.4", 1)
    headers = {"Authorization": "Bearer x"}

    def __init__(self):
        self.respostas = []
        self.server = type("S", (), {"papel": "agentes"})()

    def _reply(self, corpo, status=200):
        self.respostas.append(status)


class _Acessos(object):
    def __init__(self):
        self.linhas = []

    def registrar(self, *a, **k):
        self.linhas.append(k.get("detalhe"))


def _controlador(tmp_path, nome="c.db"):
    from src.core.mtls import Certificados
    c = type("C", (), {})()
    import logging
    c.logger, c.config, c.acessos = logging.getLogger("x"), {}, _Acessos()
    c.certificados = Certificados(str(tmp_path / nome))
    return c


UUID = "7daf4613-bb13-46b2-b208-69b651fc1079"


def _emite(c, n, emitido):
    from contextlib import closing
    c.certificados.registrar({"agent_uuid": UUID, "serial": "s%d" % n, "impressao": "i%d" % n,
                              "de": time.time() - 9, "ate": time.time() + 86400})
    with closing(c.certificados._conn()) as conn:
        conn.execute("UPDATE agent_certificates SET emitido = ? WHERE serial = ?", (emitido, "s%d" % n))
        conn.commit()


def test_registro_recusado_de_agente_ativo_grava_uma_vez(tmp_path, monkeypatch):
    """[F-681] FAILS on 6a05f87: every request wrote a row that is never removed."""
    from src.controllers import agentes_mtls as am
    c, h = _controlador(tmp_path), _Pedido()
    _emite(c, 1, time.time())
    am._RECUSAS.clear()
    monkeypatch.setattr(am, "_corpo", lambda _h: {"agent_uuid": UUID, "csr_pem": "x"})
    for _ in range(20):
        am.registrar_agente(h, c)
    assert h.respostas == [409] * 20 and len(c.acessos.linhas) == 1
    am._RECUSAS.clear()


def test_renovacao_tem_limite_por_hora_e_a_perdida_deixa_de_valer(tmp_path, monkeypatch):
    """[F-683] FAILS on 6a05f87: 100 requests issued 100 certificates, all of them active."""
    from src.controllers import agentes_mtls as am
    c, h = _controlador(tmp_path), _Pedido()
    _emite(c, 1, time.time() - 86400)
    _emite(c, 2, time.time() - 7200)          # issued, never used: the answer was lost
    h.agente_do_certificado = UUID
    n = [10]

    def emitir(_c, _csr, uuid):
        n[0] += 1
        _emite(c, n[0], time.time())
        return b"pem", {"serial": "s%d" % n[0], "ate": 1}
    monkeypatch.setattr(am, "autorizado_pelo_certificado", lambda _h, _c: True)
    monkeypatch.setattr(am, "_peer_der", lambda _h: b"")
    monkeypatch.setattr(am.mtls, "identidade", lambda _d: {"agent_uuid": UUID, "serial": "s1"})
    monkeypatch.setattr(am, "_corpo", lambda _h: {"csr_pem": "x"})
    monkeypatch.setattr(am, "_emitir", emitir)
    for _ in range(100):
        am.renovar_certificado(h, c)
    assert h.respostas.count(200) == am.RENOVACOES_POR_HORA and h.respostas.count(429) == 100 - am.RENOVACOES_POR_HORA
    assert c.certificados.situacao("s1") == "ativo" and c.certificados.situacao("s2") == "trocado"


def _entrega(fila, agente, n):
    return [fila.enqueue(agente, {"custody": {"digest": "%s-%d" % (agente, i)}, "bundle": "x"}) for i in range(n)]


def test_agente_que_ignora_a_concessao_nao_fecha_a_fila(tmp_path):
    """[F-682] FAILS on 6a05f87: 200 deliveries of one agent made every other one wait."""
    fila = IngestQueue(str(tmp_path / "f.db"))
    assert _entrega(fila, "mau", 230) == ["received"] * 200 + ["busy"] * 30
    assert _entrega(fila, "mau", 1) == ["duplicate"]
    assert not fila.grant_slots("mau", 5)["granted"]
    certo = fila.grant_slots("certo", 5)
    assert certo["granted"] and certo["slots"] == 5 and _entrega(fila, "certo", 5) == ["received"] * 5
    fila.mark_done(fila.next_batch(1)[0]["id"])
    assert fila.enqueue("mau", {"custody": {"digest": "novo"}}) == "received"


# ------------------------------------------------------------------------------
# Bodies and cleanup
# ------------------------------------------------------------------------------
def test_resultado_de_comando_tem_corpo_pequeno_e_a_fila_cheia_responde_429(tmp_path):
    """[F-684] FAILS on 6a05f87: up to 256 MiB were read to keep 2,000 characters."""
    from src.controllers import server_controller as srv
    from tests.test_telas_em_ingles_com_dados import _CtlComDados
    httpd = HTTPServer(("127.0.0.1", 0), srv.ServerHTTPHandler)
    ctl = httpd.controller = _CtlComDados(str(tmp_path))
    ctl.queue = IngestQueue(str(tmp_path / "f.db"), max_slots=0)
    ctl.ingest_token = "t" * 32
    th = threading.Thread(target=httpd.serve_forever)
    th.daemon = True
    th.start()

    def pede(rota, corpo):
        r = request.Request("http://127.0.0.1:%d%s" % (httpd.server_address[1], rota), data=json.dumps(corpo).encode())
        r.add_header("Authorization", "Bearer " + "t" * 32)
        try:
            return request.urlopen(r, timeout=10).getcode()
        except error.HTTPError as exc:
            return exc.code
    try:
        n = ctl.commands.enqueue(UUID, "collect", {"duration": 15})
        ident = ctl.commands.take_for(UUID)[0]["id"]
        assert n and pede("/api/v1/commands/result", {"agent_uuid": UUID, "id": ident, "ok": True, "result": "x" * 200000}) == 400
        assert pede("/api/v1/commands/result", {"agent_uuid": UUID, "id": ident, "ok": True, "result": "x" * 2000}) == 200
        assert pede("/api/v1/ingest", {"agent_uuid": UUID, "bundle": "x", "custody": {"digest": "a"}}) == 429
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_limpeza_pedida_pelo_heartbeat_roda_fora_do_pedido_e_uma_por_vez():
    """[F-685] FAILS on 6a05f87: the request of an agent waited for the whole cleanup."""
    from src.controllers.server_controller import limpar_fora_do_pedido
    solta, vezes = threading.Event(), []

    class _P(object):
        def apply(self):
            vezes.append(1)
            solta.wait(10)
    c = type("C", (), {"politica": _P()})()
    inicio = time.time()
    primeira = limpar_fora_do_pedido(c)
    assert primeira is not None and limpar_fora_do_pedido(c) is None and time.time() - inicio < 2
    solta.set()
    primeira.join(10)
    limpar_fora_do_pedido(c).join(10)
    assert len(vezes) == 2


def test_teto_de_tamanho_tira_de_quem_mais_ocupa():
    """[F-688] FAILS on 6a05f87: the oldest left first, whoever they were from."""
    linhas = [(1, "pequeno", 10), (2, "pequeno", 10)] + [(i, "grande", 100) for i in range(3, 13)]
    assert retention.saem_por_tamanho(linhas, 350) == [3, 4, 5, 6]
    assert retention.saem_por_tamanho(linhas, 0) == []
    assert sorted(retention.saem_por_tamanho(linhas, 10 ** 9)) == list(range(1, 13))
