# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_custodia_de_todos_os_hosts.py
# DESCRIPTION: [F-511] Custody screen of all hosts, its entry in the menu, the notice in
#              the Manager and the link in the report. [F-510] A refused key enrolled
#              later by the administrator.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================
import re
import urllib.parse as urlparse

import pytest

from src.controllers import tela_custodia as tc
from src.controllers import troca_de_chave as tela
from src.core.chaves_agentes import ErroDeChave
from src.core.custody import GENESIS, build_record
from src.core.database import DatabaseManager
from src.core.i18n import INGLES
from src.exporters import html_report
from tests.test_aprovar_chave_na_tela import AGENTE, _Chave, cena  # noqa: F401
from tests.test_login_perfis_e_certificados import _login, _pedido, painel  # noqa: F401

OUTRO = "99999999-2222-3333-4444-555555555555"


@pytest.fixture
def geral(cena, tmp_path):  # noqa: F811
    """AGENTE waits for a decision; OUTRO has one good capture."""
    db = cena.controller.db
    db.get_custody_problems = lambda desde: {"ultimo": 11, "linhas": [
        dict(l, agent_uuid=AGENTE) for l in db.linhas if l["id"] > desde and l["check"]["problemas"]]}
    db.contar_capturas_por_host = lambda: {AGENTE: 2, OUTRO: 1}
    db.get_fleet_status = lambda: [{"uuid": AGENTE, "hostname": "zeta", "ip_address": "192.0.2.1"},
                                   {"uuid": OUTRO, "hostname": "alfa", "ip_address": "192.0.2.2"}]
    return cena


def _ver(cena_, cookie, caminho="/custodia"):
    r, corpo = _pedido(cena_, "GET", caminho, cab={"Cookie": cookie})
    assert r.status == 200, r.status
    return corpo


def _linhas(pagina):
    return re.findall(r"<tr class='item'>.*?</tr>", pagina, re.S)


def test_tela_lista_todos_e_a_troca_vem_primeiro(geral):
    ctl = geral.controller
    pagina = _ver(geral, _login(geral, "chefe"))
    quadro = pagina[pagina.index("id='trocas'"):pagina.index("si-ordenavel'><thead")]
    assert ctl.uma.impressao in quadro and ctl.outra.impressao in quadro
    assert quadro.count("<form") == 2 and quadro.count("name='volta' value='lista'") == 2
    assert OUTRO not in quadro
    tabela = _linhas(pagina[pagina.index("si-ordenavel'><thead"):])
    assert len(tabela) == 2
    assert AGENTE in tabela[0] and "esperando" in tabela[0] and "/custodia/%s'" % AGENTE in tabela[0]
    assert OUTRO in tabela[1] and "nada pendente" in tabela[1]


@pytest.mark.parametrize("acao,resultado", [("", "aprovada"), ("recusar", "recusada")])
def test_decidir_na_lista_volta_para_a_lista(geral, acao, resultado):
    ctl, cookie = geral.controller, _login(geral, "chefe")
    r = _pedido(geral, "POST", tela.ROTA, urlparse.urlencode(
        {"acao": acao, "volta": "lista", "agent_uuid": AGENTE, "impressao": ctl.outra.impressao,
         "conferi": "1"}), cab={"Cookie": cookie})[0]
    assert r.status == 303 and r.getheader("Location") == "/custodia?troca=" + resultado
    assert not ctl.chaves.chave(AGENTE)["pendente_impressao"]
    pagina = _ver(geral, cookie, "/custodia?troca=" + resultado)
    assert "Troca de chave %s" % resultado in pagina and "id='trocas'" not in pagina
    da_troca = [l for l in _linhas(pagina) if AGENTE in l][0]
    # Approved: the capture that waited is settled. Refused: its problem stands.
    assert ("nada pendente" if resultado == "aprovada" else "com problema") in da_troca


def test_quem_nao_e_administrador_ve_sem_botoes(geral):
    pagina = _ver(geral, _login(geral, "leitor"))
    assert geral.controller.outra.impressao in pagina and tela.ROTA not in pagina


def test_menu_mostra_quantos_esperam(geral):
    cookie = _login(geral, "chefe")
    pagina = _ver(geral, cookie)
    menu = re.search(r"<a class='navlink atual' href='/custodia'>.*?</a>", pagina).group(0)
    assert re.search(r"class='si-trocas'[^>]*>1</span>", menu)
    assert "navlink atual' href='/custodia'" in _ver(geral, cookie, "/custodia/" + AGENTE)
    geral.controller.chaves.aprovar_pendente(AGENTE, "chefe")
    assert "si-trocas" not in _ver(geral, cookie)


def test_banco_que_nao_responde_nao_vira_nada_pendente(geral):
    geral.controller.db.get_custody_problems = lambda desde: None
    pagina = _ver(geral, _login(geral, "chefe"))
    outro = [l for l in _linhas(pagina) if OUTRO in l][0]
    assert "nada pendente" not in outro and outro.count("lido</span>") == 2


def test_pagina_do_host_nao_manda_usar_a_linha_de_comando(geral):
    assert "--approve-agent-key" not in _ver(geral, _login(geral, "chefe"), "/custodia/" + AGENTE)


def _banco(tmp_path):
    db = DatabaseManager(str(tmp_path / "s.db"))
    with db._get_conn() as conn:
        for n, (uuid, custodia, check) in enumerate((
                (AGENTE, "{}", '{"problemas": ["x"], "elo": "ok"}'),
                (AGENTE, "{}", '{"problemas": [], "elo": "ok"}'),
                (OUTRO, None, None))):
            conn.execute("INSERT INTO snapshots (agent_uuid, timestamp, custody, custody_check, json_blob) "
                         "VALUES (?, ?, ?, ?, '{}')", (uuid, 1800000000.0 + n, custodia, check))
        conn.commit()
    return db


def test_consulta_traz_so_problema_e_nao_conferida(tmp_path):
    db = _banco(tmp_path)
    lido = db.get_custody_problems()
    assert [(l["id"], l["agent_uuid"]) for l in lido["linhas"]] == [(1, AGENTE), (3, OUTRO)]
    assert lido["ultimo"] == 3 and lido["linhas"][1]["check"] is None
    assert db.get_custody_problems(1)["linhas"][0]["id"] == 3
    assert db.contar_capturas_por_host() == {AGENTE: 2, OUTRO: 1}


def test_cache_le_so_o_que_chegou_e_rele_a_janela(monkeypatch):
    """A capture whose check was written after the row leaves the list of not checked ones."""
    monkeypatch.setattr(tc, "JANELA_RELIDA", 2)
    agora, pedidos, linhas = [0.0], [], {}

    class _Db(object):
        ultimo = 10

        def get_custody_problems(self, desde):
            pedidos.append(desde)
            return {"ultimo": self.ultimo, "linhas": [l for i, l in linhas.items() if i > desde]}

    def linha(i, check=None):
        return {"id": i, "agent_uuid": AGENTE, "collected_at": 1.0, "custody": None, "check": check}

    db, cache = _Db(), tc.ProblemasDeCustodia(relogio=lambda: agora[0])
    linhas.update({3: linha(3), 10: linha(10)})
    assert [l["id"] for l in cache.por_host(db)[AGENTE]] == [3, 10]
    del linhas[10]
    db.ultimo = 11
    assert [l["id"] for l in cache.por_host(db)[AGENTE]] == [3]
    assert pedidos == [0, 8]
    agora[0] = tc.VALIDADE + 1.0
    cache.por_host(db)
    assert pedidos[-1] == 0


def test_relatorio_liga_a_cadeia_so_no_painel():
    html = html_report.render_coleta_e_custodia({"agent_uuid": AGENTE})[0]
    assert html.count("href='/custodia/%s'" % AGENTE) == 1
    assert "cadeia-painel' style='display:none'" in html
    assert "cadeia-painel" not in html_report.render_coleta_e_custodia({})[0]


def test_textos_da_tela_tem_ingles():
    for texto, _cor in tc.SITUACOES.values():
        assert texto in INGLES, texto


# --- F-510: refused key enrolled later ---

def test_chave_recusada_so_entra_com_force(cena):  # noqa: F811
    """FAILS on 14c98b8: the message did not say the key had been refused."""
    ctl = cena.controller
    ctl.chaves.recusar_pendente(AGENTE, "chefe", ctl.outra.impressao)
    with pytest.raises(ErroDeChave, match="foi recusada neste agente por chefe"):
        ctl.chaves.cadastrar(AGENTE, ctl.outra.pem, "linha de comando")
    assert ctl.chaves.chave(AGENTE)["impressao"] == ctl.uma.impressao
    ctl.chaves.cadastrar(AGENTE, ctl.outra.pem, "linha de comando", substituir=True)
    chave = ctl.chaves.chave(AGENTE)
    assert chave["impressao"] == ctl.outra.impressao and ctl.outra.impressao in chave["recusadas"]
    registro = build_record({"v": 9}, AGENTE, "2.1.0", GENESIS, signer=ctl.outra.assina,
                            key_fingerprint=ctl.outra.impressao, key_event="existing")
    assert ctl.chaves.primeiro_uso(AGENTE, ctl.outra.pem, registro) == "igual"


def test_captura_da_chave_recusada_e_cadastrada_fica_resolvida(cena):  # noqa: F811
    """FAILS on 14c98b8: the capture stayed as signed with a refused key."""
    ctl, cookie = cena.controller, _login(cena, "chefe")
    ctl.chaves.recusar_pendente(AGENTE, "chefe", ctl.outra.impressao)
    ctl.chaves.cadastrar(AGENTE, ctl.outra.pem, "linha de comando", substituir=True)
    pagina = _ver(cena, cookie, "/custodia/" + AGENTE)
    assert "Assinada com uma chave recusada em" not in pagina
    assert "Resolvido: a chave foi aprovada em" in pagina
    assert "cadastrada depois pelo administrador" in pagina and "por chefe" in pagina


@pytest.mark.parametrize("nova", [False, True])
def test_recusa_no_meio_da_entrega_vale(cena, monkeypatch, nova):  # noqa: F811
    """[AUD-288] A refusal between the reading and the writing of a delivery is not undone."""
    from src.core import identidade_agente
    ctl = cena.controller
    chaves = ctl.chaves
    if nova:
        # The waiting key was known without the place; the delivery completes it.
        assert not chaves.chave(AGENTE)["pendente_guarda"]
    antes = identidade_agente.troca_confere

    def no_meio(*args):
        monkeypatch.setattr(identidade_agente, "troca_confere", antes)
        chaves.recusar_pendente(AGENTE, "chefe", ctl.outra.impressao)
        if nova:
            with chaves._conn() as conn:   # the refusal of another reading: nothing waits
                conn.execute("DELETE FROM agent_signing_keys_refused")
                conn.commit()
        return antes(*args)
    monkeypatch.setattr(identidade_agente, "troca_confere", no_meio)
    assert chaves._receber(AGENTE, ctl.outra.pem, ctl.outra.impressao, "tofu", "tpm") == "recusada"
    assert chaves.chave(AGENTE)["pendente_impressao"] == ""


def test_chave_recusada_que_ainda_espera_nao_e_aprovada(cena):  # noqa: F811
    """[AUD-288] Row written by an older version: refused and waiting at the same time."""
    ctl = cena.controller
    ctl.chaves.recusar_pendente(AGENTE, "chefe", ctl.outra.impressao)
    with ctl.chaves._conn() as conn:
        conn.execute("UPDATE agent_signing_keys SET pendente_impressao = ?, pendente_pem = ?",
                     (ctl.outra.impressao, ctl.outra.pem if isinstance(ctl.outra.pem, str)
                      else ctl.outra.pem.decode("ascii")))
        conn.commit()
    with pytest.raises(ErroDeChave, match="recusada neste agente por chefe"):
        ctl.chaves.aprovar_pendente(AGENTE, "chefe")
    assert ctl.chaves.chave(AGENTE)["impressao"] == ctl.uma.impressao


def test_tela_geral_le_as_chaves_numa_conexao(geral, monkeypatch):
    """[AUD-290] The number of connections does not grow with the hosts; same content as chave()."""
    chaves = geral.controller.chaves
    assert chaves.todas() == {AGENTE: chaves.chave(AGENTE)}
    abertas, conectar = [], chaves._conn
    monkeypatch.setattr(chaves, "_conn", lambda: abertas.append(1) or conectar())
    hosts = tc.resumo_dos_hosts(geral.controller, tc.ProblemasDeCustodia())
    assert len(hosts) == 2 and len(abertas) == 1
    assert chaves.pendentes() == [AGENTE]


def test_tabelas_largas_rolam_dentro_da_caixa(geral):
    """[AUD-291] A narrow window scrolls the table, not the page."""
    cookie = _login(geral, "chefe")
    assert "<div style='overflow-x:auto'><table class='si-ordenavel'>" in _ver(geral, cookie)
    caixa = re.search(r"<div id='%s' style='([^']*)'" % tela.ANCORA, _ver(geral, cookie, "/custodia/" + AGENTE))
    assert "overflow-x:auto" in caixa.group(1)
