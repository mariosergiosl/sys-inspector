# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_correcoes_rodada_17.py
# DESCRIPTION: Correcoes da rodada 17 da auditoria (F-451) e o agente ocioso
#              visivel na tela Hosts e na Linha do tempo (F-452). Cada caso
#              reprova o codigo anterior a correcao que ele cobre.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import http.client
import json
import logging
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import closing
from http.server import HTTPServer

import pytest

from src.core import heartbeat as hb

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
UUID = "7daf4613-bb13-46b2-b208-69b651fc1079"


@pytest.fixture
def banco(tmp_path):
    from src.core.database import DatabaseManager
    db = DatabaseManager(db_path=str(tmp_path / "s.db"), max_snapshots=0,
                         estado_dir=str(tmp_path))
    with closing(db._get_conn()) as conn:
        conn.execute("INSERT INTO agents (uuid, hostname) VALUES (?, ?)", (UUID, "lab"))
        conn.commit()
    return db


# ------------------------------------------------------------------------------
# AUD-111 a AUD-113: heartbeat saneado, com teto e sem JSON cortado
# ------------------------------------------------------------------------------
def test_heartbeat_torto_e_saneado():
    bruto = {"vitais": {"carga": [float("nan"), 1, 2], "cpus": "4",
                        "memoria": {"total_kb": "x", "disponivel_kb": 10},
                        "discos": {"/var": {"uso_pct": True}, "relativo": {}},
                        "boot": float("inf"), "sessoes": None},
             "saude": ["lista"], "rede": {"TCP": {"inuse": "7", "tw": 3}, 5: {}},
             "alarmes": ["x", {"caminho": "/etc/a", "mudanca": "nada"},
                         {"caminho": "/etc/b", "mudanca": "sumiu", "quando": "ontem"}],
             "boot": "qualquer", "sugestoes": "texto", "escalada": [1]}
    s = hb.sanear_heartbeat(bruto)
    assert s["vitais"]["carga"] is None and s["vitais"]["cpus"] is None
    assert s["vitais"]["memoria"] == {"disponivel_kb": 10}
    assert s["vitais"]["discos"] == {"/var": {}} and s["vitais"]["boot"] is None
    assert s["saude"] == {} and s["rede"] == {"TCP": {"tw": 3}}
    assert s["alarmes"] == [{"caminho": "/etc/b", "mudanca": "sumiu", "quando": None}]
    assert s["boot"] is None and s["sugestoes"] == []
    json.dumps(s, allow_nan=False)                  # JSON valido, sem NaN
    assert hb.sanear_heartbeat("texto") is None


def test_alarmes_com_teto_e_json_nunca_cortado(banco):
    base = [{"caminho": "/x/%d" % i, "existe": True} for i in range(200)]
    longo = "d" * 50000
    assert banco.record_heartbeat(UUID, {"alarmes_base": base, "vitais": {},
                                         "sugestoes": [{"quando": 1, "gatilho": {
                                             "regra": "r", "descricao": longo}}]})
    for lote in range(3):
        banco.record_heartbeat(UUID, {"alarmes": [
            {"caminho": "/y/%d_%d" % (lote, i), "mudanca": "alterado", "quando": 10 + i}
            for i in range(60)]})
    e = banco.get_idle_state(UUID)
    assert len(e["alarmes"]) == hb.MAX_TRIPWIRES
    assert e["heartbeat"] is not None                 # gravado inteiro, legivel
    assert len(e["sugestoes"][0]["descricao"]) == 200


def test_linha_alterada_no_banco_nao_derruba_a_tela(banco):
    from src.exporters.tela_ocioso import corpo_do_agente_ocioso
    with closing(banco._get_conn()) as conn:
        conn.execute("UPDATE agents SET heartbeat = ?, alarmes = ?, sugestoes = ? WHERE uuid = ?",
                     (json.dumps({"vitais": {"carga": [1]}, "saude": {"rss_kb": "x"},
                                  "rede": "y", "recebido_em": "z"}),
                      json.dumps({"/a": "texto", "/b": {"mudanca": "sumiu", "quando": 1}}),
                      json.dumps(["s", {"regra": 5}]), UUID))
        conn.commit()
    estado = banco.get_idle_state(UUID)
    serie = [(1, {"rede": {"TCP": {"inuse": "x"}}}), (2, "texto")]
    html = corpo_do_agente_ocioso({"uuid": UUID}, estado, serie, {}, {})
    assert "/b" in html and "/a" not in html


# ------------------------------------------------------------------------------
# AUD-116: sugestoes sob a trava; base e reboot guardados ate a entrega
# ------------------------------------------------------------------------------
def test_sugestoes_devolvidas_com_teto():
    from src.core.vigilancia import Escalada
    e = Escalada({"daemon": {"escalation": {"mode": "suggest"}}})
    for i in range(15):
        e.pedir({"regra": "r%d" % i})
    devolvidas = [{"gatilho": {"regra": "v%d" % i}} for i in range(15)]
    e.devolver_sugestoes(devolvidas)
    assert len(e.sugestoes) == 20 and e.sugestoes[-1]["gatilho"]["regra"] == "r14"


def test_base_e_reboot_sobrevivem_ao_primeiro_checkin_falho(tmp_path):
    from tests.test_agente_ocioso import _daemon
    hb.EstadoDoAgente(str(tmp_path)).avaliar_boot(1000)       # execucao anterior
    alvo = tmp_path / "alvo"
    alvo.write_text("a")
    d = _daemon(tmp_path, hb.Tripwires([str(alvo)]))
    d._preparar_heartbeat()
    primeiro = d.outbox.heartbeat
    d._depois_do_checkin()                                     # nao entregue
    d._preparar_heartbeat()
    segundo = d.outbox.heartbeat
    assert segundo["alarmes_base"] == primeiro["alarmes_base"] != []
    assert segundo["boot"] == primeiro["boot"]
    d.outbox.heartbeat = None                                  # entregue
    d._depois_do_checkin()
    d._preparar_heartbeat()
    assert "alarmes_base" not in d.outbox.heartbeat and d.outbox.heartbeat["boot"] is None


# ------------------------------------------------------------------------------
# AUD-117: limpeza com 0 dias e capturas de escalada separadas
# ------------------------------------------------------------------------------
def test_escalada_tem_tipo_proprio_na_retencao(banco):
    from src.core.retention import RetentionPolicy
    from src.core.database import CAPTURE_ESCALATION, TOMBSTONE
    banco.insert_snapshot({"a": 1}, agent_uuid=UUID, capture_type="full")
    banco.insert_snapshot({"a": 2}, agent_uuid=UUID, capture_type=CAPTURE_ESCALATION)
    with closing(banco._get_conn()) as conn:
        conn.execute("UPDATE snapshots SET timestamp = 1")
        conn.commit()
    pol = RetentionPolicy(banco.db_path, {})
    pol.definir_automatico("full", True)
    pol.apply()
    with closing(banco._get_conn()) as conn:
        linhas = dict(conn.execute("SELECT capture_type, json_blob = ? FROM snapshots",
                                   (TOMBSTONE,)).fetchall())
    assert linhas == {"full": 1, CAPTURE_ESCALATION: 0}
    assert "escalation" in pol.usage()["por_tipo"]


def test_tipo_desconhecido_na_entrega_vira_completa(tmp_path):
    from src.core.ingest import IngestQueue, process_batch
    from src.core.database import DatabaseManager
    db = DatabaseManager(db_path=str(tmp_path / "i.db"), max_snapshots=0,
                         estado_dir=str(tmp_path))
    fila = IngestQueue(db.db_path)
    fila.enqueue(UUID, {"bundle": {"x": 1}, "capture_type": "<inventado>",
                        "custody": {"digest": "d1"}})
    process_batch(fila, db)
    with closing(db._get_conn()) as conn:
        assert conn.execute("SELECT capture_type FROM snapshots").fetchone()[0] == "full"


def test_tombstone_em_lotes(banco):
    from src.core.retention import RetentionPolicy
    for i in range(1200):
        banco.insert_snapshot({"i": i}, agent_uuid=UUID)
    pol = RetentionPolicy(banco.db_path, {})
    with closing(pol._conn()) as conn:
        pol._ensure_schema(conn)
        ids = [r[0] for r in conn.execute("SELECT id FROM snapshots").fetchall()]
        pol._tombstone(conn, ids)
        conn.commit()
    assert pol.usage()["tombstones"] == 1200


# ------------------------------------------------------------------------------
# F-452: selo na tela Hosts e eventos na Linha do tempo
# ------------------------------------------------------------------------------
def test_selo_do_ocioso():
    from src.exporters.tela_ocioso import selo_do_ocioso, VERMELHO, AMBAR, CINZA
    agora = 100000
    a = {"uuid": UUID, "alarmes": {"/etc/ld.so.preload": {"mudanca": "apareceu",
                                                         "quando": agora - 60},
                                   "/etc/passwd": {"mudanca": "alterado", "quando": agora - 60}},
         "sugestoes": [{"regra": "x"}, {"regra": "y"}], "heartbeat_em": agora - 30}
    html = selo_do_ocioso(a, agora)
    assert VERMELHO in html and "2 sugestao(oes) de captura" in html and "30s" in html
    a["alarmes"] = {"/etc/passwd": {"mudanca": "alterado", "quando": agora - 60}}
    assert AMBAR in selo_do_ocioso(a, agora)
    assert CINZA in selo_do_ocioso({"uuid": UUID}, agora)
    assert "sem heartbeat" in selo_do_ocioso({"uuid": UUID}, agora)


def test_eventos_do_heartbeat():
    from src.core.events import events_from_heartbeat, EV_HOST
    s = hb.sanear_heartbeat({
        "alarmes": [{"caminho": "/etc/ld.so.preload", "mudanca": "apareceu", "quando": 50},
                    {"caminho": "/etc/passwd", "mudanca": "alterado", "quando": 60}],
        "gatilhos": [{"quando": 70, "regra": "carga_alta", "descricao": "carga"}],
        "boot": "reboot_inesperado", "vitais": {"boot": 40}})
    ev = events_from_heartbeat(s, UUID)
    assert [(e["ts"], e["severity"]) for e in ev] == [(50, "High"), (60, "Medium"),
                                                       (70, "Medium"), (40, "Medium")]
    assert all(e["type"] == EV_HOST for e in ev)
    assert events_from_heartbeat(None, UUID) == []


# ------------------------------------------------------------------------------
# HTTP: teto do check-in, guardas do painel, limpeza com 0 dias
# ------------------------------------------------------------------------------
class _Eventos(object):
    def __init__(self):
        self.gravados = []

    def add(self, eventos):
        self.gravados.extend(eventos)
        return len(eventos)


class _Ctl(object):
    def __init__(self, db, auth=False):
        self.auth_enabled = auth
        self.auth_hash = "pbkdf2:sha256:1$x$y" if auth else ""
        self.auth_user = "admin"
        self.logger = logging.getLogger("teste")
        self.db = db
        self.config = {"server": {}, "retention": {}}
        self.heartbeats_desde_limpeza = 0
        self.trava_da_limpeza = threading.Lock()
        self.ingest_token = "tok"
        self.events = _Eventos()

        class _Fila(object):
            def grant_slots(self, uuid, pendentes):
                return {"granted": True, "slots": 1}

        class _Cmd(object):
            def take_for(self, uuid):
                return []
        self.queue, self.commands = _Fila(), _Cmd()


def _servidor(ctl):
    from src.controllers import server_controller as srv
    httpd = HTTPServer(("127.0.0.1", 0), srv.ServerHTTPHandler)
    httpd.controller = ctl
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd


def _pede(httpd, metodo, caminho, corpo=b"", cab=None):
    porta = httpd.server_address[1]
    c = http.client.HTTPConnection("127.0.0.1", porta, timeout=10)
    h = {"Host": "127.0.0.1:%d" % porta, "Content-Length": str(len(corpo))}
    h.update(cab or {})
    c.request(metodo, caminho, body=corpo or None, headers=h)
    r = c.getresponse()
    dados = r.read().decode("utf-8", "replace")
    c.close()
    return r.status, r.getheader("Location"), dados


def test_checkin_acima_do_teto_e_recusado_e_eventos_gravados(banco):
    from src.core.outbox import PATH_SLOT
    ctl = _Ctl(banco)
    httpd = _servidor(ctl)
    try:
        auth = {"Authorization": "Bearer tok", "Content-Type": "application/json"}
        grande = json.dumps({"agent_uuid": UUID, "heartbeat": {"x": "y" * 70000}}).encode()
        assert _pede(httpd, "POST", PATH_SLOT, grande, auth)[0] == 400
        bom = json.dumps({"agent_uuid": UUID, "pending": 0, "heartbeat": {
            "alarmes": [{"caminho": "/etc/passwd", "mudanca": "alterado", "quando": 5}]}}).encode()
        assert _pede(httpd, "POST", PATH_SLOT, bom, auth)[0] == 200
        assert [e["subject"] for e in ctl.events.gravados] == [
            "arquivo vigiado alterado: /etc/passwd"]
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_limpeza_com_zero_dias_e_recusada(banco):
    httpd = _servidor(_Ctl(banco))
    try:
        porta = httpd.server_address[1]
        corpo = b"tipo=chaos&acao=limpar&dias=0"
        st, loc, _h = _pede(httpd, "POST", "/cmdretencao", corpo, {
            "Content-Type": "application/x-www-form-urlencoded",
            "Referer": "http://127.0.0.1:%d/retencao" % porta})
        assert st == 302 and loc == "/retencao?aviso=erro"
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_acoes_novas_exigem_mesma_origem_e_login(banco):
    httpd = _servidor(_Ctl(banco))
    try:
        corpo = b"mode=suggest"
        st, _l, _h = _pede(httpd, "POST", "/cmdescalada/" + UUID, corpo,
                           {"Content-Type": "application/x-www-form-urlencoded"})
        assert st == 403                                 # sem origem do proprio painel
        assert banco.get_agent_settings(UUID) == {}
    finally:
        httpd.shutdown()
        httpd.server_close()
    httpd = _servidor(_Ctl(banco, auth=True))
    try:
        st, _l, _h = _pede(httpd, "GET", "/retencao")
        assert st == 401
    finally:
        httpd.shutdown()
        httpd.server_close()


# ------------------------------------------------------------------------------
# AUD-108: utilitarios nao passam pela conferencia do host do agente
# ------------------------------------------------------------------------------
@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() != 0
                    or shutil.which("runuser") is None,
                    reason="precisa de root e runuser para rodar como nobody")
def test_utilitario_roda_sem_os_requisitos_do_agente():
    from src.core import requisitos as rq
    pasta = tempfile.mkdtemp(prefix="si-util-", dir="/tmp")
    try:
        os.chmod(pasta, 0o777)
        cfg = os.path.join(pasta, "c.yaml")
        with open(cfg, "w") as arq:
            arq.write("general:\n  mode: daemon\nstorage:\n  sqlite_path: \"%s/db.sqlite\"\n"
                      "security:\n  public_key_path: \"%s/pub.pem\"\n" % (pasta, pasta))
        os.chmod(cfg, 0o644)
        r = subprocess.run(["runuser", "-u", "nobody", "--", sys.executable, "main.py",
                            "--config", cfg, "--vuln-situacao"], cwd=RAIZ,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           universal_newlines=True, timeout=120)
        assert r.returncode != rq.SAIDA_HOST_SEM_SUPORTE, r.stdout[-600:]
        assert "[RECUSA]" not in r.stdout
    finally:
        shutil.rmtree(pasta)


def test_decifrar_pela_linha_de_comando_registra_o_acesso(tmp_path):
    import main
    from src.core.acessos import RegistroDeAcessos
    destino = str(tmp_path / "a.db")
    main.registrar_acesso_da_linha_de_comando(
        {"storage": {"type": "sqlite", "sqlite_path": destino}}, 7)
    linhas = RegistroDeAcessos(destino).da_captura(7)
    assert linhas[0]["acao"] == "decifrou pela linha de comando"
    assert linhas[0]["usuario"].endswith("(linha de comando)")
