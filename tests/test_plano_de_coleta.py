# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_plano_de_coleta.py
# DESCRIPTION: [C-115] Collection plan: a 2 hour plan ends by itself and survives restarts of
#              the server and of the agent, a lost window is not made later, the ceilings
#              hold, and the screen creates and cancels only for who can command.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================
import json
import logging
import os
import threading
import time
import types
from contextlib import closing

import pytest

from src.controllers import daemon_controller as dc
from src.controllers import tela_plano as tela
from src.core import commands as cm
from src.core import plano_coleta as pc
from src.core import autenticacao as aut
from src.core import sqldb
from src.core.i18n import definir as definir_idioma
from tests.test_api_publica import _Banco
from tests.test_login_perfis_e_certificados import SENHA, _login, _pedido
from tests.test_login_perfis_e_certificados import painel  # noqa: F401  (fixture)

A = "11111111-2222-3333-4444-555555555555"
B = "66666666-7777-8888-9999-000000000000"
T0 = 1800000000.0
DESTINOS = ["sqlite"] + (["postgresql"] if os.environ.get("SI_PG_DSN") and sqldb.psycopg2 else [])


class Relogio(object):
    """The clock of the queue and of the plans, moved by the test."""

    def __init__(self, mp):
        self.agora = T0
        falso = types.SimpleNamespace(**dict((n, getattr(time, n)) for n in ("localtime", "mktime", "strftime")))
        falso.time = lambda: self.agora
        mp.setattr(cm, "time", falso)
        mp.setattr(pc, "time", falso)


@pytest.fixture(params=DESTINOS)
def cena(request, tmp_path, monkeypatch):
    destino = str(tmp_path / "s.db")
    if request.param == "postgresql":
        destino = os.environ["SI_PG_DSN"]
    c = types.SimpleNamespace(destino=destino, relogio=Relogio(monkeypatch))
    with closing(sqldb.conectar(destino)) as conn:
        for tabela in ("collection_plans", "collection_bursts"):
            conn.execute("DROP TABLE IF EXISTS " + tabela)
        conn.execute("DROP TABLE IF EXISTS agent_commands")
        conn.execute("DROP TABLE IF EXISTS snapshots")
        conn.execute("CREATE TABLE snapshots (id INTEGER PRIMARY KEY, agent_uuid TEXT, json_blob TEXT)")
        conn.commit()
    c.liga = lambda **cfg: setattr(c, "planos", pc.PlanosDeColeta(
        destino, cm.CommandQueue(destino), {"collection_plan": dict({"min_free_mb": 0}, **cfg)})) or c.planos
    c.liga()
    monkeypatch.setattr(pc.PlanosDeColeta, "livre_mb", lambda self: None)
    yield c
    with closing(sqldb.conectar(destino)) as conn:       # the reduced table does not stay for the other tests
        conn.execute("DROP TABLE snapshots")
        conn.commit()


def _janela(hosts=(A,), cada=20, duracao=7200, **mais):
    return dict({"name": "incidente", "kind": "janela", "hosts": list(hosts), "every_s": cada,
                 "duration_s": duracao}, **mais)


def _agente(c, uuid, passo=5, morto=()):
    """Simulates one round of an agent: takes the burst, and answers when its time ends."""
    estado = c.__dict__.setdefault("agentes", {}).setdefault(uuid, {"cmd": None, "fim": 0, "feitas": 0})
    if any(a <= c.relogio.agora < b for a, b in morto):
        estado["cmd"] = None          # a restart forgets the burst in progress
        return estado
    fila = c.planos.comandos
    if estado["cmd"] and c.relogio.agora >= estado["fim"]:
        n = estado["cmd"]["params"]["captures"]
        estado["feitas"] += n
        fila.report(estado["cmd"]["id"], True, "%d de %d capturas" % (n, n), uuid)
        estado["cmd"] = None
    if estado["cmd"] is None:
        for cmd in fila.take_for(uuid):
            assert cmd["command"] == cm.CMD_PLAN and estado["cmd"] is None
            estado.update(cmd=cmd, fim=c.relogio.agora + (cmd["params"]["captures"] - 1) * cmd["params"]["every"] + 20)
    return estado


def _anda(c, ate, agentes=(A,), passo=5, morto=(), servidor_fora=()):
    while c.relogio.agora < ate:
        if not any(a <= c.relogio.agora < b for a, b in servidor_fora):
            c.planos.passo()
            for u in agentes:
                _agente(c, u, morto=morto)
        c.relogio.agora += passo


def _estado(c, plano=0):
    p = c.planos.listar()[plano]
    return p, c.planos.andamento(p)[0]


# ------------------------------------------------------------------------------
# ACCEPTANCE: 2 HOURS, ENDS BY ITSELF
# ------------------------------------------------------------------------------
def test_duas_horas_terminam_sozinhas(cena):
    cena.planos.criar(_janela(), "ana")
    _anda(cena, T0 + 7100)
    assert _estado(cena)[0]["status"] == pc.ATIVO
    _anda(cena, T0 + 7600)
    p, h = _estado(cena)
    assert p["status"] == pc.CONCLUIDO and p["created_by"] == "ana"
    assert h[A]["done"] == 360 and h[A]["lost"] == 0
    antes = len(cena.planos.comandos.list_for(limit=500))
    _anda(cena, T0 + 9000)
    assert len(cena.planos.comandos.list_for(limit=500)) == antes == 40


def test_plano_para_agora_nao_perde_a_primeira_captura(cena):
    """Measured on 2026-12-23: a plan of 2 hours ended with 359 of 360 captures."""
    cena.planos.criar(_janela(), "ana")
    cena.relogio.agora += 2            # the server opens the burst a moment later
    _anda(cena, T0 + 7200 + 400)
    _p, host = _estado(cena)
    assert (host[A]["done"], host[A]["lost"]) == (360, 0)


def test_servidor_reiniciado_continua_o_plano(cena):
    cena.planos.criar(_janela(), "ana")
    _anda(cena, T0 + 1000)
    cena.liga()                                   # new process over the same database
    _anda(cena, T0 + 7600, servidor_fora=[(T0 + 1000, T0 + 2000)])
    p, h = _estado(cena)
    assert p["status"] == pc.CONCLUIDO
    # What was in progress is delivered on return; the bursts of the outage are lost, never made later.
    assert h[A]["done"] + h[A]["lost"] == 360 and 50 <= h[A]["lost"] <= 68


def test_agente_reiniciado_perde_so_a_rajada(cena):
    cena.planos.criar(_janela(), "ana")
    _anda(cena, T0 + 7600, morto=[(T0 + 1000, T0 + 1030)])
    p, h = _estado(cena)
    assert p["status"] == pc.CONCLUIDO
    assert h[A]["lost"] == 9 and h[A]["done"] == 351
    assert "nao respondeu" in h[A]["note"]


def test_agente_desligado_o_tempo_todo(cena):
    cena.planos.criar(_janela(hosts=(A, B)), "ana")
    _anda(cena, T0 + 7600)
    p, h = _estado(cena)
    assert p["status"] == pc.CONCLUIDO
    assert (h[A]["done"], h[B]["done"], h[B]["lost"]) == (360, 0, 360)
    # Nothing is left waiting to run when it comes back.
    assert cena.planos.comandos.take_for(B) == []


def test_agente_que_nao_conhece_o_plano(cena):
    cena.planos.criar(_janela(duracao=900), "ana")
    cena.planos.passo()
    (cmd,) = cena.planos.comandos.take_for(A)
    cena.planos.comandos.report(cmd["id"], False, "unknown command: plan", A)
    _anda(cena, T0 + 1300, agentes=())
    p, h = _estado(cena)
    assert p["status"] == pc.CONCLUIDO and h[A]["lost"] == 45
    assert len(cena.planos.comandos.list_for(A)) == 1 and "nao conhece" in h[A]["note"]


def test_rajada_com_capturas_puladas(cena):
    cena.planos.criar(_janela(duracao=180), "ana")
    cena.planos.passo()
    (cmd,) = cena.planos.comandos.take_for(A)
    cena.planos.comandos.report(cmd["id"], True, "6 de 9 capturas; 3 puladas pela carga do host", A)
    cena.planos.passo()
    _p, h = _estado(cena)
    assert (h[A]["done"], h[A]["lost"]) == (6, 3)
    assert tela._nota(h[A]["note"]).endswith(": 3")


def test_intervalo_maior_que_a_rajada(cena):
    cena.planos.criar(_janela(cada=600, duracao=3600), "ana")
    _anda(cena, T0 + 4500)
    p, h = _estado(cena)
    assert p["status"] == pc.CONCLUIDO and h[A]["done"] == 6


# ------------------------------------------------------------------------------
# DAILY
# ------------------------------------------------------------------------------
def test_diario_uma_vez_por_dia_e_perde_o_dia_desligado(cena):
    hora = time.strftime("%H:%M", time.localtime(T0 + 3600))
    cena.planos.criar({"name": "d", "kind": "diario", "hosts": [A], "hour": hora, "days": 3}, "ana")
    inicio = cena.planos.listar()[0]["start_at"]
    assert 3540 <= inicio - T0 <= 3600
    cena.planos.passo()
    assert cena.planos.comandos.list_for() == []            # not before the hour
    _anda(cena, inicio + 3 * 86400, passo=60, morto=[(inicio + 80000, inicio + 90000)])
    p, h = _estado(cena)
    assert p["status"] == pc.CONCLUIDO
    assert (h[A]["done"], h[A]["lost"]) == (2, 1)


@pytest.mark.parametrize("hora", ["24:00", "9h", "", None, "12:60"])
def test_hora_invalida(cena, hora):
    with pytest.raises(pc.PlanoRecusado):
        cena.planos.montar({"kind": "diario", "hosts": [A], "hour": hora, "days": 1})


# ------------------------------------------------------------------------------
# CEILINGS, CANCEL
# ------------------------------------------------------------------------------
@pytest.mark.parametrize("muda,trecho", [
    ({"hosts": []}, "ao menos um host"), ({"hosts": ["h%d" % i for i in range(21)]}, "Hosts demais"),
    ({"every_s": 19}, "fora da faixa"), ({"every_s": "x"}, "inteiro"), ({"duration_s": 86401}, "fora da faixa"),
    ({"every_s": 600, "duration_s": 60}, "menor que o intervalo"), ({"kind": "outro"}, "desconhecido")])
def test_pedido_recusado(cena, muda, trecho):
    with pytest.raises(pc.PlanoRecusado) as e:
        cena.planos.criar(_janela(**muda))
    assert trecho in str(e.value) and cena.planos.listar() == []


def test_carga_soma_os_planos_em_curso(cena):
    cena.liga(max_captures_per_minute=5)
    cena.planos.criar(_janela(), "ana")
    with pytest.raises(pc.PlanoRecusado) as e:
        cena.planos.criar(_janela(hosts=(B,)), "ana")
    assert "Carga demais" in str(e.value)
    cena.planos.cancelar(cena.planos.listar()[0]["id"], "ana")
    cena.planos.criar(_janela(hosts=(B,)), "ana")


def test_espaco_e_disco(cena, monkeypatch):
    cena.liga(max_mb=10)
    with pytest.raises(pc.PlanoRecusado) as e:
        cena.planos.montar(_janela())             # 360 x 100 KB, about 35 MB
    assert "Espaco estimado de 35 MB" in str(e.value)
    cena.liga(min_free_mb=1000)
    monkeypatch.setattr(pc.PlanosDeColeta, "livre_mb", lambda self: 1020.0)
    with pytest.raises(pc.PlanoRecusado):
        cena.planos.montar(_janela())
    monkeypatch.setattr(pc.PlanosDeColeta, "livre_mb", lambda self: 5000.0)
    cena.planos.criar(_janela(), "ana")
    monkeypatch.setattr(pc.PlanosDeColeta, "livre_mb", lambda self: 999.0)
    cena.planos.passo()
    p, _h = _estado(cena)
    assert p["status"] == pc.INTERROMPIDO and tela._motivo(p["reason"])


def test_teto_de_espaco_durante_o_plano(cena, monkeypatch):
    cena.planos.criar(_janela(), "ana")
    monkeypatch.setattr(pc.PlanosDeColeta, "pesos", lambda self, hosts: dict((u, 9 * 1048576.0) for u in hosts))
    _anda(cena, T0 + 900)
    p, _h = _estado(cena)
    assert p["status"] == pc.INTERROMPIDO and p["finished_at"] < T0 + 600


def test_cancelar_retira_o_que_espera(cena):
    novo = cena.planos.criar(_janela(), "ana")
    cena.planos.passo()
    assert cena.planos.cancelar(novo, "bia") and not cena.planos.cancelar(novo, "bia")
    assert cena.planos.comandos.take_for(A) == []
    p, _h = _estado(cena)
    assert p["status"] == pc.CANCELADO and "bia" in tela._motivo(p["reason"])


def _estados(c, plano):
    with closing(sqldb.conectar(c.destino)) as conn:
        return [r[0] for r in conn.execute("SELECT state FROM collection_bursts WHERE plan_id = ? ORDER BY slot",
                                           (plano,)).fetchall()]


def test_cancelar_nao_deixa_rajada_aberta(cena):
    """[AUD-282] FAILS on c02f382: the burst on the agent stayed OPEN for ever, out of the count."""
    novo = cena.planos.criar(_janela(), "ana")
    _anda(cena, T0 + 150)                       # first burst on the agent, second in the queue
    assert _estados(cena, novo) == [pc.ABERTA, pc.ABERTA]
    cena.planos.cancelar(novo, "bia")
    assert _estados(cena, novo) == [pc.ABERTA, pc.RETIRADA], "the queued one leaves with the plan"
    _anda(cena, T0 + 260)
    assert _estados(cena, novo) == [pc.FEITA, pc.RETIRADA]
    h = _estado(cena)[1][A]
    assert (h["done"], h["lost"]) == (9, 0), "what was not due yet is not lost"
    assert cena.planos._ha_ativos is False, "nothing else to follow"


def test_cancelar_com_agente_que_nao_responde_mais(cena):
    novo = cena.planos.criar(_janela(), "ana")
    _anda(cena, T0 + 60)
    cena.planos.cancelar(novo, "bia")
    _anda(cena, T0 + 600, agentes=())
    assert _estados(cena, novo) == [pc.PERDIDA] and _estado(cena)[1][A]["lost"] == 9


def test_agente_pega_o_pedido_no_instante_em_que_ele_vence(cena, monkeypatch):
    """[AUD-283] FAILS on c02f382: the burst was written as lost, and the captures came afterwards."""
    novo = cena.planos.criar(_janela(duracao=180), "ana")
    cena.planos.passo()
    fila, original = cena.planos.comandos, cena.planos.comandos.cancel

    def cancela_tarde(comando, quem=""):
        assert len(fila.take_for(A)) == 1       # the agent gets there first
        return original(comando, quem)
    monkeypatch.setattr(fila, "cancel", cancela_tarde)
    cena.relogio.agora = T0 + 400
    cena.planos.passo()
    assert _estados(cena, novo) == [pc.ABERTA]
    monkeypatch.setattr(fila, "cancel", original)
    comando = fila.list_for(A)[0]["id"]
    fila.report(comando, True, "9 de 9 capturas", A)
    cena.planos.passo()
    assert _estados(cena, novo) == [pc.FEITA] and _estado(cena)[1][A]["done"] == 9


def test_rajada_seguinte_entra_com_a_atual_em_execucao(cena):
    fila = cena.planos.comandos
    fila.enqueue(A, cm.CMD_PLAN)
    with pytest.raises(cm.DuplicateCommand):
        fila.enqueue(A, cm.CMD_PLAN)
    fila.take_for(A)
    fila.enqueue(A, cm.CMD_PLAN)
    # The rule of the other commands did not change.
    fila.enqueue(A, cm.CMD_COLLECT)
    fila.take_for(A)
    with pytest.raises(cm.DuplicateCommand):
        fila.enqueue(A, cm.CMD_COLLECT)


# ------------------------------------------------------------------------------
# AGENT
# ------------------------------------------------------------------------------
class _Agente(dc.DaemonController):
    def __init__(self, config=None):
        self.config = config or {}
        self.logger = logging.getLogger("t")
        self.capture_duration = 15
        self.shutdown_event = threading.Event()
        self._ha_entrega = threading.Event()
        self.feitas = []

    def collect_and_store(self, engine, cycle_id, escalada=None):
        self.feitas.append((cycle_id, dict(self._plano_em_curso), self.relogio[0]))
        self.relogio[0] += self.demora


def _agente_com_relogio(monkeypatch, demora, carga=0.1, config=None):
    a = _Agente(config)
    a.relogio, a.demora = [0.0], demora
    monkeypatch.setattr(dc.time, "monotonic", lambda: a.relogio[0])
    monkeypatch.setattr(dc.os, "getloadavg", lambda: (carga, 0, 0), raising=False)
    monkeypatch.setattr(dc.os, "cpu_count", lambda: 1)

    def espera(s=None):
        a.relogio[0] += s or 0
        return False
    a.shutdown_event = types.SimpleNamespace(wait=espera, is_set=lambda: False)
    return a


def test_agente_faz_a_rajada_no_ritmo(monkeypatch):
    a = _agente_com_relogio(monkeypatch, demora=13)
    assert a._rajada_do_plano(None, {"plan": 4, "captures": 9, "every": 20}) == "9 de 9 capturas"
    assert [x[2] for x in a.feitas] == [i * 20 for i in range(9)]
    assert a.feitas[0][1] == {"id": 4, "duracao": 10} and a._plano_em_curso is None
    # The cadence does not capture between two bursts.
    a.idle_mode, a._ultima_captura = False, 1
    assert a._motivo_para_capturar() is None
    a._plano_ate = 0
    assert a._motivo_para_capturar() == "mode-off"


def test_agente_lento_nao_acumula(monkeypatch):
    a = _agente_com_relogio(monkeypatch, demora=25)
    saida = a._rajada_do_plano(None, {"plan": 4, "captures": 9, "every": 20})
    assert pc.RE_RESULTADO.match(saida) and a.relogio[0] <= 205


def test_agente_mais_lento_que_o_intervalo_encurta_a_janela_e_diz(monkeypatch):
    """Seen on 2026-12-23 with the service limited to half a processor: 3 of 6, and no reason on the screen."""
    a = _agente_com_relogio(monkeypatch, demora=0)
    original = a.collect_and_store

    def com_inventario(engine, cycle_id, escalada=None):
        original(engine, cycle_id)
        a.relogio[0] += a._plano_em_curso["duracao"] + 18        # window plus a slow inventory
    a.collect_and_store = com_inventario
    saida = a._rajada_do_plano(None, {"plan": 4, "captures": 9, "every": 20})
    assert [x[1]["duracao"] for x in a.feitas][:3] == [10, 5, 5]
    assert int(pc.RE_RESULTADO.match(saida).group(1)) >= 7, saida
    definir_idioma("pt-BR")
    assert "24 s neste host" in tela._nota(saida) and "intervalo maior" in tela._nota(saida)


def test_agente_nao_confia_nos_limites_do_servidor(monkeypatch):
    a = _agente_com_relogio(monkeypatch, demora=1)
    assert a._rajada_do_plano(None, {"plan": 1, "captures": 5000, "every": 1}) == "9 de 9 capturas"


def test_agente_pula_com_a_carga_alta(monkeypatch):
    a = _agente_com_relogio(monkeypatch, demora=1, carga=9.0)
    saida = a._rajada_do_plano(None, {"plan": 1, "captures": 3, "every": 20})
    assert a.feitas == [] and tela._nota(saida).endswith(": 3") and pc.RE_RESULTADO.match(saida).group(1) == "0"
    b = _agente_com_relogio(monkeypatch, demora=1, carga=9.0, config={"daemon": {"plan_max_load_per_cpu": 0}})
    assert b._rajada_do_plano(None, {"plan": 1, "captures": 3, "every": 20}) == "3 de 3 capturas"


# ------------------------------------------------------------------------------
# SCREEN
# ------------------------------------------------------------------------------
@pytest.fixture
def servidor(painel, tmp_path, monkeypatch):  # noqa: F811
    destino = str(tmp_path / "p.db")
    with closing(sqldb.conectar(destino)) as conn:
        conn.execute("CREATE TABLE snapshots (id INTEGER PRIMARY KEY, agent_uuid TEXT, json_blob TEXT)")
        conn.commit()
    c = painel.controller
    c.autenticacao.criar_local("analista", SENHA, aut.ANALISTA)
    c.db = _Banco()
    c.db.get_fleet_status = lambda: [{"uuid": A, "hostname": "h<1>", "cycle_seconds": 900}, {"uuid": B, "hostname": "h2"}]
    c.db.get_agent_labels = lambda: {B: {"setor": "dmz"}}
    c.commands = cm.CommandQueue(destino)
    c.planos = pc.PlanosDeColeta(destino, c.commands, {"collection_plan": {"min_free_mb": 0}})
    return painel


CAMPOS = "name=x&kind=janela&every_s=20&minutes=120&host=%s" % A
FORM = {"Content-Type": "application/x-www-form-urlencoded"}


def test_tela_calcula_cria_mostra_e_cancela(servidor):
    planos = servidor.controller.planos
    cab = dict(FORM, Cookie=_login(servidor, "analista"))
    _r, texto = _pedido(servidor, "GET", "/planos", cab=cab)
    assert "h&lt;1&gt;" in texto and "h<1>" not in texto and "setor=dmz" in texto
    _r, texto = _pedido(servidor, "GET", "/planos/confirmar?label=setor%3Ddmz&" + CAMPOS, cab=cab)
    assert "h2" in texto and "720" in texto and "70.3 MB" in texto and planos.listar() == []
    assert "%s,%s" % (A, B) in texto                # the hidden field carries both
    r, _t = _pedido(servidor, "GET", "/cmdplano/criar?" + CAMPOS, cab=cab)
    assert r.status == 405 and planos.listar() == []
    r, _t = _pedido(servidor, "POST", "/cmdplano/criar", CAMPOS, cab)
    assert r.status == 302 and "plano_criado" in r.getheader("Location")
    (p,) = planos.listar()
    assert p["hosts"] == [A] and p["duration_s"] == 7200 and p["created_by"]
    _r, texto = _pedido(servidor, "GET", "/planos", cab=cab)
    assert "0 / 360" in texto and "/cmdplano/cancelar/%d" % p["id"] in texto
    r, _t = _pedido(servidor, "POST", "/cmdplano/cancelar/%d" % p["id"], "", cab)
    assert "plano_cancelado" in r.getheader("Location")
    assert planos.listar()[0]["status"] == pc.CANCELADO


def test_leitor_ve_e_nao_cria(servidor):
    planos = servidor.controller.planos
    planos.criar(_janela(), "ana")
    cab = dict(FORM, Cookie=_login(servidor, "leitor"))
    r, texto = _pedido(servidor, "GET", "/planos", cab=cab)
    assert r.status == 200 and "/planos/confirmar" not in texto and "/cmdplano/" not in texto
    for metodo, rota in (("POST", "/cmdplano/criar"), ("POST", "/cmdplano/cancelar/1"),
                         ("GET", "/planos/confirmar?" + CAMPOS)):
        assert _pedido(servidor, metodo, rota, CAMPOS if metodo == "POST" else None, cab)[0].status == 403
    assert len(planos.listar()) == 1 and planos.listar()[0]["status"] == pc.ATIVO


def test_recusa_explicada_na_tela(servidor):
    cab = dict(FORM, Cookie=_login(servidor, "analista"))
    _r, texto = _pedido(servidor, "GET", "/planos/confirmar?" + CAMPOS.replace("=20", "=5"), cab=cab)
    assert "pl-erro" in texto and "20" in texto
    _r, texto = _pedido(servidor, "GET", "/planos/confirmar?" + CAMPOS.replace(A, "outro"), cab=cab)
    assert "pl-erro" in texto


def test_a_rajada_nao_sai_pelo_endereco_de_comando(servidor):
    cab = dict(FORM, Cookie=_login(servidor, "analista"))
    r, _t = _pedido(servidor, "POST", "/cmd/plan/" + A, "", cab)
    assert "recusado" in r.getheader("Location") and servidor.controller.commands.list_for() == []


def test_motivos_nos_dois_idiomas():
    try:
        definir_idioma("en")
        assert tela._motivo(json.dumps(["cancelado por %s", "bia"])) == "cancelled by bia"
        assert "interval" in tela._recusa(pc.PlanoRecusado("Valor fora da faixa em %s: de %d a %d", "intervalo", 1, 2))
        definir_idioma("pt-BR")
        assert "dura\u00e7\u00e3o" in tela._recusa(pc.PlanoRecusado("Campo sem numero inteiro: %s", "duracao"))
    finally:
        definir_idioma("pt-BR")
