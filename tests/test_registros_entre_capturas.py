# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_registros_entre_capturas.py
# DESCRIPTION: [F-584] The records between captures are shared by rule and by user, in the agent
#              and in the timeline of the server, and what is left out is said.
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================
import collections
import json

import pytest

from src.collectors import modulos_do_kernel as K
from src.core import events, i18n
from src.core import vigilancia as V
from src.exporters import html_report as H

DESDE = 1700000000.0


def _reg(tipo, uid=1000, arquivo="", n=0, comm="x"):
    return V.registro_do_evento(tipo, 100 + n, 1, uid, comm, arquivo, agora=DESDE + n * 0.001)


def _encher(v, uid=1000, quantos=6000, arquivo="/tmp/v", tipo="E", inicio=0):
    for i in range(quantos):
        v.registrar(_reg(tipo, uid, arquivo, inicio + i))


def _modulo(v, n=9000):
    assert v.registrar(_reg("M", 0, "", n, "insmod")) == "modulo_de_kernel"


@pytest.fixture
def vig():
    return V.Vigilancia(agora=lambda: DESDE)


def test_usuario_comum_enche_a_lista_e_o_modulo_aparece_no_achado_e_na_linha_do_tempo(vig):
    """End to end. FAILS on db906de: the load was only counted."""
    _encher(vig)
    _modulo(vig)
    bloco = json.loads(json.dumps(vig.recolher("hibrido")))
    assert len(bloco["registros"]) == V.MAX_REGISTROS and bloco["descartados"] == 1001
    estado, _p = K.cargas_tardias({}, ["xfs"], DESDE - 60, "b", True)
    _e, provas = K.cargas_tardias(estado, ["xfs", "mau"], DESDE + 30, "b", True, K.eventos_de_carga({}, bloco, DESDE))
    prova = "insmod (PID 9100, %s)" % K._data(DESDE + 9)
    achado = K.achado_de_carga("mau", provas["mau"])
    assert achado.evidence["module_loads_seen"] == [prova] and prova in achado.description
    linha = [e for e in events.events_from_capture({"timestamp": DESDE + 30, "eventos_entre_capturas": bloco}, "a")
             if e["type"] == events.EV_KERNEL and e["detail"]["tipo"] == "M"]
    assert len(linha) == 1 and linha[0]["ts"] == DESDE + 9 and "insmod" in linha[0]["subject"]
    assert linha[0]["severity"] == "Medium"


def test_servidor_2500_execucoes_e_depois_um_modulo():
    """FAILS on db906de: the list was cut at 2000, without a word."""
    regs = [dict(_reg("E", arquivo="/usr/bin/true", n=i)) for i in range(2500)] + [_reg("M", 0, n=2600)]
    saida = events.events_from_capture({"timestamp": DESDE, "eventos_entre_capturas": {"registros": regs}}, "a")
    assert collections.Counter(e["detail"].get("tipo") for e in saida)["E"] == 2500
    assert [e for e in saida if e["detail"].get("tipo") == "M"]


def test_agente_que_manda_demais_o_servidor_fica_com_os_gatilhos_e_diz_quantos_saem(monkeypatch):
    regs = [dict(_reg("E", n=i)) for i in range(events.MAX_POR_CAPTURA + 300)] + ["lixo", None]
    regs.append(dict(_reg("M", 0, n=9999), gatilho="modulo_de_kernel"))
    logs = [{"ts": DESDE + i, "fonte": "journald", "prioridade": 6, "mensagem": "m%d" % i}
            for i in range(events.MAX_POR_CAPTURA + 7)]
    logs += [{"ts": DESDE, "fonte": "journald", "prioridade": 3, "mensagem": "erro"},
             {"ts": DESDE, "fonte": "auditd", "serie": 1, "tipos": ["USER_AUTH"], "campos": {}}]
    saida = events.events_from_capture({"timestamp": DESDE, "eventos_entre_capturas": {"registros": regs},
                                        "logs_do_host": {"entradas": logs}}, "a")
    assert [e for e in saida if e["detail"].get("tipo") == "M"]
    avisos = [e["subject"] for e in saida if e["detail"].get("omitted")]
    assert avisos[0].startswith("301 registro(s) entre capturas fora") and avisos[1].startswith("9 linha(s) de log")
    assert [i18n.traduzir_frase(a, "en")[:3] for a in avisos] == ["301", "9 h"]
    assert any("erro" in e["subject"] for e in saida) and any(e["type"] == events.EV_LOG_AUDITD for e in saida)
    assert len(saida) <= 2 * events.MAX_POR_CAPTURA + 5


@pytest.mark.parametrize("valor", [None, "x", 5, {"a": 1}])
def test_servidor_aceita_lista_de_tipo_errado(valor):
    dados = {"timestamp": DESDE, "eventos_entre_capturas": {"registros": valor}, "logs_do_host": {"entradas": valor}}
    assert events.events_from_capture(dados, "a")


def test_gatilho_nao_sai_por_registro_sem_gatilho(vig):
    _encher(vig, arquivo="/usr/bin/ls", quantos=V.MAX_REGISTROS)
    _encher(vig, arquivo="/tmp/v", quantos=3000)
    _encher(vig, arquivo="/usr/bin/ls", quantos=3000)
    regs = vig.recolher("hibrido")["registros"]
    assert sum(1 for r in regs if r["arquivo"] == "/tmp/v") == 3000


def test_cada_usuario_e_cada_regra_guardam_o_que_e_seu(vig):
    _encher(vig, uid=1000, quantos=V.MAX_REGISTROS)
    for uid in (0, 1001):
        for i in range(20):
            vig.registrar(_reg("E", uid, "/tmp/outro", i))
    vig.registrar(_reg("P", 1002, n=1))
    _encher(vig, uid=1000, quantos=4000)
    por = collections.Counter((r["uid"], r["tipo"]) for r in vig.recolher("hibrido")["registros"])
    assert por[(0, "E")] == por[(1001, "E")] == 20 and por[(1002, "P")] == 1 and sum(por.values()) == V.MAX_REGISTROS


def test_milhares_de_usuarios_nao_tiram_o_modulo_nem_crescem_a_conta(vig):
    """A user namespace gives one common user thousands of UIDs."""
    vig.registrar(_reg("E", 0, "/tmp/do-root", 1))
    _modulo(vig, 2)
    for i in range(12000):
        vig.registrar(_reg("E", 100000 + i, "/tmp/v", 10 + i))
    assert all(len(u) <= V.MAX_USUARIOS_POR_REGRA + 2 for u in vig._registros.values())
    bloco = vig.recolher("hibrido")
    assert [r for r in bloco["registros"] if r["tipo"] == "M"] and [r for r in bloco["registros"] if r["uid"] == 0]
    assert len(bloco["descartados_por"]) == 1 and bloco["descartados_por"][0]["uid"] == V.OUTROS_USUARIOS


def test_o_relatorio_diz_de_quem_eram_os_descartados(vig):
    _encher(vig, quantos=V.MAX_REGISTROS + 700)
    bloco = vig.recolher("hibrido")
    assert bloco["descartados_por"] == [{"regra": "executavel_inseguro", "tipo": "", "uid": 1000, "quantos": 700}]
    antes = i18n.atual()
    try:
        i18n.definir("en")
        assert "UID 1000: 700)" in H.render_eventos_entre_capturas(bloco)
        bloco["descartados_por"] += [{"tipo": "E", "uid": -1, "quantos": 2}] * 12 + ["x", {"quantos": "<b>"}]
        html = H.render_eventos_entre_capturas(bloco)
        assert "other users: 2" in html and "others: 6" in html and "<b>&" not in html
    finally:
        i18n.definir(antes)
    vazio = vig.recolher("hibrido")
    assert vazio["registros"] == [] and "descartados_por" not in vazio


def test_ordem_de_chegada_e_argumentos_depois_da_execucao(vig):
    _encher(vig, quantos=3)
    _modulo(vig, 3)
    _encher(vig, quantos=2, arquivo="/usr/bin/ls", inicio=4)
    assert vig.completar_args(104, "-l") and not vig.completar_args(1, "-l")
    regs = vig.recolher("hibrido")["registros"]
    assert [r["pid"] for r in regs] == [100, 101, 102, 103, 104, 105] and regs[4]["args"] == "-l"
    assert not vig.completar_args(104, "x")
