# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_agente_ocioso.py
# DESCRIPTION: Agente ocioso (secao 13 do backlog): check-in sem fork a cada
#              volta (C-106), heartbeat de custo fixo (C-107 a C-110), gatilhos
#              dos vitais (C-111), ajustes da escalada por agente, modo suggest,
#              receita (C-112 a C-115) e retencao por tipo de captura com a
#              tela (C-116 a C-118). Medido nas pecas: /proc falso numa pasta,
#              o banco do servidor, a politica de retencao, o handler HTTP.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import http.client
import json
import logging
import struct
import threading
import time
import urllib.parse
from http.server import HTTPServer

import pytest

from src.core import heartbeat as hb

UUID = "7daf4613-bb13-46b2-b208-69b651fc1079"


# ------------------------------------------------------------------------------
# /proc falso
# ------------------------------------------------------------------------------
def _raiz(tmp_path, carga="0.50 1.20 0.90 1/200 999", btime=1700000000):
    proc = tmp_path / "proc"
    (proc / "net").mkdir(parents=True)
    (proc / "self" / "fd").mkdir(parents=True)
    for n in range(3):
        (proc / "self" / "fd" / str(n)).write_text("")
    (proc / "loadavg").write_text(carga + "\n")
    (proc / "meminfo").write_text("MemTotal: 2048000 kB\nMemAvailable: 1024000 kB\n"
                                  "SwapTotal: 0 kB\nSwapFree: 0 kB\n")
    (proc / "stat").write_text("cpu  1 2 3\ncpu0 1 2 3\ncpu1 1 2 3\nbtime %d\n" % btime)
    (proc / "net" / "sockstat").write_text(
        "sockets: used 120\nTCP: inuse 7 orphan 0 tw 3 alloc 9 mem 1\n"
        "UDP: inuse 2 mem 0\n")
    (proc / "self" / "status").write_text("Name: x\nVmRSS:\t  40960 kB\n")
    for ponto in ("var", "tmp"):
        (tmp_path / ponto).mkdir(exist_ok=True)
    utmp = tmp_path / "var" / "run"
    utmp.mkdir(parents=True)

    def registro(tipo):
        return struct.pack("<h", tipo) + b"\0" * 382
    (utmp / "utmp").write_bytes(registro(2) + registro(7) + registro(7) + registro(8))
    return str(tmp_path)


def test_vitais_lidos_do_proc(tmp_path):
    v = hb.ler_vitais(_raiz(tmp_path))
    assert v["carga"] == [0.5, 1.2, 0.9]
    assert v["cpus"] == 2
    assert v["memoria"]["total_kb"] == 2048000 and v["memoria"]["disponivel_kb"] == 1024000
    assert v["boot"] == 1700000000
    assert v["sessoes"] == 2                       # so os USER_PROCESS (tipo 7)
    assert set(v["discos"]) == {"/", "/var", "/tmp"}
    assert v["discos"]["/var"]["uso_pct"] is not None


def test_vital_ausente_fica_none_nunca_inventado(tmp_path):
    v = hb.ler_vitais(str(tmp_path / "nada"))
    assert v["carga"] is None and v["memoria"] is None and v["boot"] is None
    assert v["sessoes"] is None and v["discos"] == {}


def test_saude_do_agente(tmp_path):
    raiz = _raiz(tmp_path)
    banco = tmp_path / "b.db"
    banco.write_bytes(b"x" * 1048576)
    s = hb.saude_do_agente(pendentes=4, banco=str(banco), ultima_captura=100,
                           falhas=2, agora=160, raiz=raiz)
    assert s == {"fila_pendente": 4, "banco_mb": 1.0, "idade_ultima_captura": 60,
                 "rss_kb": 40960, "descritores": 3, "falhas_de_entrega": 2}


def test_sockstat(tmp_path):
    r = hb.ler_sockstat(_raiz(tmp_path))
    assert r["TCP"] == {"inuse": 7, "orphan": 0, "tw": 3, "alloc": 9, "mem": 1}
    assert r["sockets"] == {"used": 120}


# ------------------------------------------------------------------------------
# Alarmes de arquivo: so o delta
# ------------------------------------------------------------------------------
def test_alarmes_base_depois_so_o_que_mudou(tmp_path):
    etc = tmp_path / "etc"
    etc.mkdir()
    (etc / "passwd").write_text("root:x:0:0\n")
    tw = hb.Tripwires(["/etc/passwd", "/etc/ld.so.preload"], raiz=str(tmp_path))
    base, itens = tw.medir()
    assert base is True
    assert itens == [{"caminho": "/etc/ld.so.preload", "existe": False},
                     {"caminho": "/etc/passwd", "existe": True}]
    assert tw.medir() == (False, [])                   # nada mudou, nada vai
    (etc / "ld.so.preload").write_text("/tmp/x.so\n")
    (etc / "passwd").write_text("root:x:0:0\nnovo:x:1000:1000\n")
    _b, mud = tw.medir()
    assert sorted((m["caminho"], m["mudanca"]) for m in mud) == [
        ("/etc/ld.so.preload", "apareceu"), ("/etc/passwd", "alterado")]
    (etc / "ld.so.preload").unlink()
    assert tw.medir()[1] == [{"caminho": "/etc/ld.so.preload", "mudanca": "sumiu"}]


def test_lista_de_alarmes_tem_teto_e_so_caminho_absoluto():
    tw = hb.Tripwires(["relativo"] + ["/x%d" % i for i in range(200)])
    assert len(tw.caminhos) == hb.MAX_TRIPWIRES and "relativo" not in tw.caminhos


# ------------------------------------------------------------------------------
# Reboot inesperado
# ------------------------------------------------------------------------------
def test_reboot_com_e_sem_parada_limpa(tmp_path):
    e = hb.EstadoDoAgente(str(tmp_path))
    assert e.avaliar_boot(1000) is None                 # sem historico
    assert hb.EstadoDoAgente(str(tmp_path)).avaliar_boot(1001) is None   # mesmo boot
    hb.EstadoDoAgente(str(tmp_path)).marcar_parada_limpa()
    assert hb.EstadoDoAgente(str(tmp_path)).avaliar_boot(5000) == "reboot"
    # Esta execucao nao parou limpa: o proximo boot diferente e inesperado.
    assert hb.EstadoDoAgente(str(tmp_path)).avaliar_boot(9000) == "reboot_inesperado"


# ------------------------------------------------------------------------------
# Gatilhos dos vitais: na passagem do limiar
# ------------------------------------------------------------------------------
def _vitais(carga5, var_pct, cpus=2):
    return {"carga": [0, carga5, 0], "cpus": cpus,
            "discos": {"/var": {"uso_pct": var_pct}}}


def test_gatilho_dispara_na_passagem_e_rearma():
    g = hb.GatilhosDosVitais(carga_por_cpu=2.0, disco_pct=90)
    assert g.avaliar(_vitais(1.0, 50)) == []
    regras = [x["regra"] for x in g.avaliar(_vitais(5.0, 95))]
    assert regras == ["carga_alta", "disco_cheio"]
    assert g.avaliar(_vitais(5.0, 96)) == []              # continua cruzado: nada
    assert g.avaliar(_vitais(1.0, 50)) == []              # saiu: rearma
    assert [x["regra"] for x in g.avaliar(_vitais(5.0, 50))] == ["carga_alta"]


def test_gatilho_do_preload_e_do_reboot():
    g = hb.GatilhosDosVitais()
    r = g.avaliar({}, [{"caminho": "/etc/ld.so.preload", "mudanca": "apareceu"},
                       {"caminho": "/etc/passwd", "mudanca": "alterado"}],
                  boot="reboot_inesperado")
    assert [x["regra"] for x in r] == ["reboot_inesperado", "ld_so_preload"]
    assert g.avaliar({}, boot="reboot") == []


# ------------------------------------------------------------------------------
# Ajustes por agente, modo suggest e receita
# ------------------------------------------------------------------------------
def test_validar_ajustes_descarta_fora_da_faixa():
    assert hb.validar_ajustes({"mode": "suggest", "min_interval": "10",
                               "max_chain": "5", "recipe": "nenhuma",
                               "enabled": "0", "load_per_cpu": "2.5",
                               "inventada": 1, "disk_percent": ""}) == {
        "mode": "suggest", "max_chain": 5, "enabled": False, "load_per_cpu": 2.5}


def test_efetivos_dizem_a_origem():
    ef = hb.efetivos({"mode": "auto", "min_interval": 300}, {"mode": "suggest"})
    assert ef["mode"] == {"valor": "suggest", "origem": "agente"}
    assert ef["min_interval"] == {"valor": 300, "origem": "global"}
    assert ef["recipe"] == {"valor": "agora", "origem": "global"}


def test_suggest_nao_captura_e_guarda_a_sugestao():
    from src.core.vigilancia import Escalada
    e = Escalada({"daemon": {"escalation": {"mode": "suggest"}}}, agora=lambda: 50.0)
    assert e.pedir({"regra": "carga_alta", "descricao": "x"}) is False
    assert e.pronta() is None
    s = e.recolher_sugestoes()
    assert s == [{"quando": 50.0, "gatilho": {"regra": "carga_alta", "descricao": "x"}}]
    assert e.recolher_sugestoes() == []
    e.aplicar({"mode": "auto", "recipe": "rajada", "min_interval": 5})
    assert e.intervalo_minimo == 30                       # piso do intervalo
    assert e.pedir({"regra": "carga_alta"}) is True
    info = e.iniciar()
    assert info["receita"] == "rajada" and info["capturas"] == 10 and info["duracao"] == 20


# ------------------------------------------------------------------------------
# C-106: o check-in nao forka a cada volta
# ------------------------------------------------------------------------------
class _DbAgente(object):
    agent_id = UUID

    def get_confirmed_candidates(self):
        return []

    def get_pending_snapshots(self, limit=50):
        return []


def test_checkin_usa_cache_do_relogio_e_das_capacidades(monkeypatch):
    import src.core.clock as clock
    import src.core.capabilities as caps
    from src.core.outbox import Outbox
    contagem = {"relogio": 0, "caps": 0}

    def _relogio():
        contagem["relogio"] += 1
        return {"offset": 0.1, "measured": True, "source": "chrony"}

    def _caps(config=None):
        contagem["caps"] += 1
        return {"detect": {}, "generate": {}}
    monkeypatch.setattr(clock, "measure_offset", _relogio)
    monkeypatch.setattr(caps, "describe_host", _caps)
    o = Outbox(_DbAgente(), {"daemon": {}, "storage": {}})
    for _ in range(5):
        ident = o._host_identity()
    assert contagem == {"relogio": 1, "caps": 1}
    assert ident["clock_offset"] == 0.1
    o._relogio_em = 0                       # venceu o prazo: mede de novo
    o._host_identity()
    assert contagem["relogio"] == 2


def test_heartbeat_vai_no_checkin_e_ajustes_voltam(monkeypatch):
    from src.core.outbox import Outbox
    enviados = []
    o = Outbox(_DbAgente(), {"daemon": {}, "storage": {}})
    monkeypatch.setattr(o, "_host_identity", lambda: {"hostname": "h"})

    def _post(caminho, carga):
        enviados.append(carga)
        return {"slots": 1, "settings": {"mode": "suggest"}}
    monkeypatch.setattr(o, "_post", _post)
    o.heartbeat = {"vitais": {"carga": [1, 1, 1]}}
    o.request_slot(0)
    assert enviados[0]["heartbeat"] == {"vitais": {"carga": [1, 1, 1]}}
    assert o.heartbeat is None and o.ajustes_recebidos == {"mode": "suggest"}
    o.request_slot(0)
    assert "heartbeat" not in enviados[1]           # uma vez por ciclo


# ------------------------------------------------------------------------------
# Daemon: monta o heartbeat, guarda o delta nao entregue, aplica ajustes
# ------------------------------------------------------------------------------
class _OutboxFalso(object):
    _failures = 0

    def __init__(self):
        self.heartbeat = None
        self.ajustes_recebidos = None


def _daemon(tmp_path, tripwires):
    from src.controllers.daemon_controller import DaemonController
    from src.core.vigilancia import Escalada
    d = DaemonController.__new__(DaemonController)
    d.config = {"daemon": {"escalation": {"min_interval": 300, "mode": "auto"}}}
    d.logger = logging.getLogger("teste")
    d.db = _DbAgente()
    d.outbox = _OutboxFalso()
    d.heartbeat_ligado = True
    d.tripwires = tripwires
    d.gatilhos_vitais = hb.GatilhosDosVitais()
    d.estado = hb.EstadoDoAgente(str(tmp_path))
    d._boot_avaliado = False
    d._mudancas_nao_entregues = []
    d._ajustes_aplicados = None
    d._ultima_captura = None
    d.escalada = Escalada(d.config)
    d._acorda = threading.Event()
    return d


def test_daemon_heartbeat_guarda_delta_ate_entregar(tmp_path):
    alvo = tmp_path / "alvo"
    alvo.write_text("a")
    tw = hb.Tripwires([str(alvo)])
    d = _daemon(tmp_path, tw)
    d._preparar_heartbeat()
    bloco = d.outbox.heartbeat
    assert bloco["alarmes_base"] == [{"caminho": str(alvo), "existe": True}]
    assert bloco["escalada_global"] == {"min_interval": 300, "mode": "auto"}
    assert "vitais" in bloco and "saude" in bloco and "rede" in bloco
    # Servidor fora: o heartbeat nao saiu; o delta fica para a proxima vez.
    d._depois_do_checkin()
    alvo.unlink()
    d._preparar_heartbeat()
    d._depois_do_checkin()                     # de novo nao entregue
    alvo.write_text("b")
    d._preparar_heartbeat()
    mudancas = [m["mudanca"] for m in d.outbox.heartbeat["alarmes"]]
    assert mudancas == ["sumiu", "apareceu"]
    d.outbox.heartbeat = None                  # entregue
    d._depois_do_checkin()
    assert d._mudancas_nao_entregues == []


def test_daemon_aplica_ajustes_do_servidor_e_volta_ao_global(tmp_path):
    d = _daemon(tmp_path, hb.Tripwires([]))
    d.outbox.ajustes_recebidos = {"mode": "suggest", "load_per_cpu": 1.5}
    d._depois_do_checkin()
    assert d.escalada.modo == "suggest" and d.gatilhos_vitais.carga_por_cpu == 1.5
    assert d.escalada.intervalo_minimo == 300           # global mantido
    d.outbox.ajustes_recebidos = {}                     # override apagado na tela
    d._depois_do_checkin()
    assert d.escalada.modo == "auto"
    assert d.gatilhos_vitais.carga_por_cpu == hb.CARGA_POR_CPU_PADRAO


def test_daemon_gatilho_do_preload_pede_escalada(tmp_path):
    etc = tmp_path / "etc"
    etc.mkdir()
    tw = hb.Tripwires(["/etc/ld.so.preload"], raiz=str(tmp_path))
    d = _daemon(tmp_path, tw)
    d._preparar_heartbeat()
    assert d.escalada.pronta() is None
    (etc / "ld.so.preload").write_text("/tmp/x.so")
    d._preparar_heartbeat()
    assert d.escalada.pronta()["regra"] == "ld_so_preload"
    assert d._acorda.is_set()


# ------------------------------------------------------------------------------
# Servidor: banco
# ------------------------------------------------------------------------------
@pytest.fixture
def banco(tmp_path):
    from src.core.database import DatabaseManager
    db = DatabaseManager(db_path=str(tmp_path / "s.db"), max_snapshots=0,
                         estado_dir=str(tmp_path))
    with db._get_conn() as conn:
        conn.execute("INSERT INTO agents (uuid, hostname) VALUES (?, ?)", (UUID, "lab"))
        conn.commit()
    return db


def test_banco_acumula_alarmes_e_sugestoes(banco):
    banco.record_heartbeat(UUID, {"alarmes_base": [{"caminho": "/etc/passwd", "existe": True}],
                                  "alarmes": [], "vitais": {"carga": [1, 2, 3]},
                                  "rede": {"TCP": {"inuse": 4}}}, agora=100)
    banco.record_heartbeat(UUID, {"alarmes": [
        {"caminho": "/etc/passwd", "mudanca": "alterado", "quando": 150},
        {"caminho": "/x", "mudanca": "invalida"}],
        "sugestoes": [{"quando": 151, "gatilho": {"regra": "carga_alta", "descricao": "d"}}]},
        agora=160)
    e = banco.get_idle_state(UUID)
    assert e["alarmes"]["/etc/passwd"]["mudanca"] == "alterado"
    assert e["alarmes"]["/etc/passwd"]["vezes"] == 1 and "/x" not in e["alarmes"]
    assert e["sugestoes"] == [{"quando": 151.0, "regra": "carga_alta", "descricao": "d"}]
    assert e["heartbeat"]["recebido_em"] == 160
    assert [ts for ts, _d in banco.get_heartbeats(UUID, 0)] == [100, 160]
    assert banco.clear_suggestions(UUID) and banco.get_idle_state(UUID)["sugestoes"] == []


def test_banco_ajustes_por_agente(banco):
    assert banco.get_agent_settings(UUID) == {}
    banco.set_agent_settings(UUID, {"mode": "suggest"})
    assert banco.get_agent_settings(UUID) == {"mode": "suggest"}
    banco.set_agent_settings(UUID, {})
    assert banco.get_agent_settings(UUID) == {}


# ------------------------------------------------------------------------------
# Retencao por tipo (C-116 a C-118)
# ------------------------------------------------------------------------------
def _capturas(banco, n, tipo, idade_dias):
    from src.core.database import TOMBSTONE
    for i in range(n):
        banco.insert_snapshot({"i": i, "t": tipo}, agent_uuid=UUID, capture_type=tipo)
    with banco._get_conn() as conn:
        conn.execute("UPDATE snapshots SET timestamp = ? WHERE capture_type = ?",
                     (time.time() - idade_dias * 86400, tipo))
        conn.commit()
    return TOMBSTONE


def _lapides(banco, tipo):
    from src.core.database import TOMBSTONE
    with banco._get_conn() as conn:
        return conn.execute("SELECT COUNT(*) FROM snapshots WHERE capture_type = ? "
                            "AND json_blob = ?", (tipo, TOMBSTONE)).fetchone()[0]


def test_capturas_nao_saem_sozinhas_por_padrao(banco):
    from src.core.retention import RetentionPolicy
    _capturas(banco, 3, "full", 400)
    _capturas(banco, 2, "chaos", 400)
    r = RetentionPolicy(banco.db_path, {"retention": {"by_type": {}}}).apply()
    assert r["purged"] == 0 and _lapides(banco, "full") == 0


def test_automatico_ligado_na_tela_vale_so_para_o_tipo(banco):
    from src.core.retention import RetentionPolicy
    _capturas(banco, 3, "full", 400)
    _capturas(banco, 2, "chaos", 400)
    pol = RetentionPolicy(banco.db_path, {})
    assert pol.definir_automatico("full", True, quem="ana")
    assert pol.apply()["purged"] == 3
    assert _lapides(banco, "full") == 3 and _lapides(banco, "chaos") == 0
    uso = pol.usage()["por_tipo"]
    assert uso["full"]["auto"] is True and uso["full"]["origem"] == "tela"
    assert uso["chaos"]["auto"] is False and uso["chaos"]["origem"] == "config.yaml"
    assert uso["full"]["lapides"] == 3


def test_limpeza_manual_por_idade_e_por_lapide(banco):
    from src.core.retention import RetentionPolicy
    _capturas(banco, 2, "chaos", 10)
    pol = RetentionPolicy(banco.db_path, {})
    assert pol.limpar_agora("chaos", dias=30)["purged"] == 0
    assert pol.limpar_agora("chaos", dias=5)["purged"] == 2
    with banco._get_conn() as conn:
        n = conn.execute("SELECT COUNT(*) FROM snapshots").fetchone()[0]
    assert n == 2                                         # a linha fica (lapide)
    forense = RetentionPolicy(banco.db_path, {"retention": {"mode": "forensic"}})
    assert forense.limpar_agora("full", dias=0)["purged"] == 0


def test_heartbeats_saem_por_idade_automaticamente(banco):
    from src.core.retention import RetentionPolicy
    banco.record_heartbeat(UUID, {"vitais": {}}, agora=time.time() - 30 * 86400)
    banco.record_heartbeat(UUID, {"vitais": {}}, agora=time.time())
    r = RetentionPolicy(banco.db_path, {}).apply()
    assert r["heartbeats"] == 1
    assert len(banco.get_heartbeats(UUID, 0)) == 1


def test_config_no_formato_anterior_continua_automatico(banco):
    from src.core.retention import RetentionPolicy
    _capturas(banco, 2, "full", 400)
    assert RetentionPolicy(banco.db_path, {"retention": {"max_age_days": 90}}
                           ).apply()["purged"] == 2


# ------------------------------------------------------------------------------
# Telas
# ------------------------------------------------------------------------------
def test_tela_do_agente_mostra_origem_e_aviso_do_suggest():
    from src.exporters.tela_ocioso import corpo_do_agente_ocioso
    estado = {"heartbeat": {"vitais": {"carga": [1, 2, 3], "cpus": 2}, "saude": {},
                            "recebido_em": 100},
              "alarmes": {"/etc/ld.so.preload": {"mudanca": "apareceu", "quando": 990,
                                                 "existe": True},
                          "/etc/passwd": {"existe": True}},
              "sugestoes": [{"quando": 995, "regra": "carga_alta", "descricao": "<b>"}]}
    serie = [(1, {"rede": {"TCP": {"inuse": 3}}}), (2, {"rede": {"TCP": {"inuse": 9}}})]
    html = corpo_do_agente_ocioso({"uuid": UUID, "hostname": "lab"}, estado, serie,
                                  {"mode": "auto"}, {"mode": "suggest"}, agora=1000)
    assert "Modo suggest" in html
    assert "definido para este agente" in html and "vem do config.yaml" in html
    assert "#ff4d4d" in html                                  # preload apareceu
    assert "&lt;b&gt;" in html and "<b>" not in html.split("Sugest\u00f5es")[1][:400]
    assert "action='/cmd/collect/%s'" % UUID in html
    assert "<polyline" in html


def test_tela_de_retencao():
    from src.exporters.tela_ocioso import corpo_da_retencao
    html = corpo_da_retencao({"mode": "security", "por_tipo": {
        "full": {"capturas": 3, "auto": False, "origem": "config.yaml",
                 "politica": {"max_age_days": 90}},
        "idle": {"capturas": 9, "auto": True, "origem": "tela", "politica": {}}}})
    assert html.count("action='/cmdretencao'") == 8     # 4 tipos, 2 formularios cada
    assert "ligar o autom\u00e1tico" in html and "desligar o autom\u00e1tico" in html
    assert "l\u00e1pide" in html


# ------------------------------------------------------------------------------
# HTTP: check-in com heartbeat, ajustes na volta, formularios
# ------------------------------------------------------------------------------
class _Ctl(object):
    def __init__(self, db, caminho):
        self.auth_enabled = False
        self.auth_hash = self.auth_user = ""
        self.logger = logging.getLogger("teste")
        self.db = db
        self.config = {"server": {"auth_token": "tok"}, "retention": {}}
        self.heartbeats_desde_limpeza = 0
        self.ingest_token = "tok"
        self.trava_da_limpeza = threading.Lock()

        class _Fila(object):
            def grant_slots(self, uuid, pendentes):
                return {"granted": True, "slots": 1}

        class _Cmd(object):
            def take_for(self, uuid):
                return []
        self.queue, self.commands = _Fila(), _Cmd()


@pytest.fixture
def servidor(banco, tmp_path):
    from src.controllers import server_controller as srv
    httpd = HTTPServer(("127.0.0.1", 0), srv.ServerHTTPHandler)
    httpd.controller = _Ctl(banco, str(tmp_path))
    t = threading.Thread(target=httpd.serve_forever)
    t.daemon = True
    t.start()
    try:
        yield httpd
    finally:
        httpd.shutdown()
        httpd.server_close()


def _pede(httpd, metodo, caminho, campos=None, json_corpo=None, cab_extra=None):
    porta = httpd.server_address[1]
    if json_corpo is not None:
        corpo = json.dumps(json_corpo).encode("utf-8")
        tipo = "application/json"
    else:
        corpo = urllib.parse.urlencode(campos or {}).encode("utf-8")
        tipo = "application/x-www-form-urlencoded"
    cab = {"Host": "127.0.0.1:%d" % porta, "Content-Type": tipo,
           "Content-Length": str(len(corpo)),
           "Referer": "http://127.0.0.1:%d/" % porta}
    cab.update(cab_extra or {})
    c = http.client.HTTPConnection("127.0.0.1", porta, timeout=10)
    c.request(metodo, caminho, body=corpo if metodo == "POST" else None, headers=cab)
    r = c.getresponse()
    dados = r.read().decode("utf-8", "replace")
    c.close()
    return r.status, r.getheader("Location"), dados


def _checkin(servidor, hb_bloco):
    from src.core.outbox import PATH_SLOT
    return _pede(servidor, "POST", PATH_SLOT,
                 json_corpo={"agent_uuid": UUID, "pending": 0, "heartbeat": hb_bloco},
                 cab_extra={"Authorization": "Bearer tok"})


def test_checkin_grava_heartbeat_e_devolve_ajustes(servidor, banco):
    banco.set_agent_settings(UUID, {"mode": "suggest", "inventada": 1})
    st, _l, corpo = _checkin(servidor, {"vitais": {"carga": [1, 1, 1]},
                                        "alarmes_base": [{"caminho": "/etc/passwd",
                                                          "existe": True}]})
    assert st == 200, corpo
    assert json.loads(corpo)["settings"] == {"mode": "suggest"}
    assert "/etc/passwd" in banco.get_idle_state(UUID)["alarmes"]
    assert len(banco.get_heartbeats(UUID, 0)) == 1


def test_formulario_grava_ajustes_e_tela_mostra(servidor, banco):
    st, loc, _h = _pede(servidor, "POST", "/cmdescalada/" + UUID,
                        {"mode": "suggest", "min_interval": "600", "max_chain": ""})
    assert st == 302 and loc == "/ocioso/%s?aviso=escalada" % UUID
    assert banco.get_agent_settings(UUID) == {"mode": "suggest", "min_interval": 600}
    st, _l, html = _pede(servidor, "GET", "/ocioso/" + UUID)
    assert st == 200 and "Modo suggest" in html


def test_formulario_da_retencao_liga_o_automatico(servidor, banco):
    st, loc, _h = _pede(servidor, "POST", "/cmdretencao", {"tipo": "chaos", "acao": "ligar"})
    assert st == 302 and loc == "/retencao?aviso=retencao"
    st, _l, html = _pede(servidor, "GET", "/retencao")
    assert st == 200 and "autom\u00e1tico ligado" in html
    st, loc, _h = _pede(servidor, "POST", "/cmdretencao", {"tipo": "outro", "acao": "ligar"})
    assert loc == "/retencao?aviso=erro"


def test_acoes_novas_so_por_post_e_com_guarda(servidor):
    st, _l, _h = _pede(servidor, "GET", "/cmdretencao")
    assert st in (403, 405)
