# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_aprovar_chave_na_tela.py
# DESCRIPTION: [F-506] Approval of the new signing key of an agent on the custody screen,
#              through HTTP: who may, what is approved, and what the captures that
#              waited for the approval show afterwards.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================
import re
import urllib.parse as urlparse

import pytest

from src.controllers import troca_de_chave as tela
from src.core import autenticacao as aut
from src.core import crypto
from src.core.chaves_agentes import ChavesDosAgentes, ErroDeChave
from src.core.custody import (GENESIS, SIG_CHAVE_DIVERGENTE, SIG_VERIFICADA, build_record, conferencia_viva)
from tests.test_login_perfis_e_certificados import _login, _pedido, painel  # noqa: F401

AGENTE = "11111111-2222-3333-4444-555555555555"


class _Chave(object):
    def __init__(self, pasta, nome):
        priv, pub = str(pasta / nome), str(pasta / (nome + ".pub"))
        crypto.ensure_agent_identity(priv, pub)
        self.pem = open(pub).read()
        self.impressao = crypto.agent_key_fingerprint(pub)
        privada = crypto.load_private_key(priv)
        self.assina = lambda dados: crypto.sign_bytes(dados, privada)


class _Banco(object):
    def __init__(self):
        self.linhas = []

    def get_custody_rows(self, _uuid):
        return self.linhas

    def get_fleet_status(self):
        return [{"uuid": AGENTE, "hostname": "h1", "ip": "192.0.2.1"}]

    def __getattr__(self, _nome):
        return lambda *a, **k: None


@pytest.fixture
def cena(painel, tmp_path):  # noqa: F811
    """One capture of the enrolled key and one of a new key, which waits."""
    ctl = painel.controller
    ctl.chaves, ctl.db, ctl.tsa = ChavesDosAgentes(str(tmp_path / "c.db")), _Banco(), {}
    ctl.uma, ctl.outra = _Chave(tmp_path, "a"), _Chave(tmp_path, "b")
    ctl.terceira = _Chave(tmp_path, "c")
    anterior = GENESIS
    for n, chave in enumerate((ctl.uma, ctl.outra)):
        registro = build_record({"v": n}, AGENTE, "2.1.0", anterior, signer=chave.assina,
                                key_fingerprint=chave.impressao, key_event="existing")
        anterior = registro["digest"]
        ctl.chaves.primeiro_uso(AGENTE, chave.pem, registro)
        status = conferencia_viva(registro, ctl.chaves.chave(AGENTE))["assinatura"]
        ctl.db.linhas.append({
            "id": 10 + n, "collected_at": 1800000000.0 + n, "custody": registro, "loss": None,
            "has_payload": True, "archive_file": None,
            "check": {"conteudo": "ok", "elo": "ok", "chave": "ok", "signature_status": status,
                      "conferido_em": ctl.chaves.chave(AGENTE)["pendente_desde"] or 1.0,
                      "problemas": ["a captura foi assinada com chave diferente da cadastrada "
                                    "para o agente; a troca depende de aprovacao do "
                                    "administrador"] if n else []}})
    assert ctl.db.linhas[1]["check"]["signature_status"] == SIG_CHAVE_DIVERGENTE
    return painel


def _abre(cena, cookie, extra=""):
    r, corpo = _pedido(cena, "GET", "/custodia/" + AGENTE + extra, cab={"Cookie": cookie})
    assert r.status == 200
    return corpo


def _aprova(cena, cookie, impressao, conferi="1", cab=None):
    return _pedido(cena, "POST", tela.ROTA, urlparse.urlencode(
        {"agent_uuid": AGENTE, "impressao": impressao, "conferi": conferi}),
        cab=dict({"Cookie": cookie}, **(cab or {})))[0]


def test_administrador_aprova_pela_tela(cena):
    ctl, cookie = cena.controller, _login(cena, "chefe")
    corpo = _abre(cena, cookie)
    quadro = corpo[corpo.index("id='troca-de-chave'"):corpo.index("</form>")]
    assert ctl.uma.impressao in quadro and ctl.outra.impressao in quadro
    assert "action='%s'" % tela.ROTA in quadro and "href='#troca-de-chave'" in corpo
    r = _aprova(cena, cookie, ctl.outra.impressao)
    assert r.status == 303 and r.getheader("Location") == "/custodia/%s?troca=aprovada" % AGENTE
    chave = ctl.chaves.chave(AGENTE)
    assert chave["impressao"] == ctl.outra.impressao and chave["registrada_por"] == "chefe"
    corpo = _abre(cena, cookie, "?troca=aprovada")
    assert "Troca de chave aprovada" in corpo and "id='troca-de-chave'" not in corpo
    linha = re.search(r"<tr class='item'><td><a href='/agent/%s\?capture=11'>.*?</tr>" % AGENTE,
                      corpo).group(0)
    assert "Resolvido: a chave foi aprovada em" in linha and "#ff4d4d" not in linha


@pytest.mark.parametrize("perfil", [aut.AUDITOR, aut.ANALISTA])
def test_quem_nao_e_administrador_ve_e_nao_aprova(cena, perfil):
    ctl = cena.controller
    nome = "leitor" if perfil == aut.AUDITOR else "ana"
    if nome == "ana":
        ctl.autenticacao.criar_local("ana", "senha-de-teste-123", perfil)
    cookie = _login(cena, nome)
    corpo = _abre(cena, cookie)
    assert ctl.outra.impressao in corpo and tela.ROTA not in corpo
    assert _aprova(cena, cookie, ctl.outra.impressao).status == 403
    assert ctl.chaves.chave(AGENTE)["impressao"] == ctl.uma.impressao


def test_so_aprova_a_chave_que_estava_na_tela(cena):
    ctl, cookie = cena.controller, _login(cena, "chefe")
    for impressao, conferi, resultado in ((ctl.terceira.impressao, "1", "mudou"), ("", "1", "mudou"),
                                          (ctl.outra.impressao, "", "marcar")):
        r = _aprova(cena, cookie, impressao, conferi)
        assert r.getheader("Location").endswith("?troca=" + resultado)
        assert ctl.chaves.chave(AGENTE)["impressao"] == ctl.uma.impressao
    assert _aprova(cena, cookie, ctl.outra.impressao,
                   cab={"Sec-Fetch-Site": "cross-site"}).status == 403
    assert ctl.chaves.chave(AGENTE)["impressao"] == ctl.uma.impressao
    with pytest.raises(ErroDeChave):
        ctl.chaves.aprovar_pendente(AGENTE, "x", ctl.terceira.impressao)


def test_captura_que_esperou_a_aprovacao_confere_depois_de_outra_troca(cena):
    """FAILS on 26de39c: it went back to divergent as soon as the approved key was replaced."""
    ctl = cena.controller
    ctl.chaves.aprovar_pendente(AGENTE, "chefe")
    ctl.chaves.cadastrar(AGENTE, ctl.terceira.pem, "chefe", substituir=True)
    chave, linha = ctl.chaves.chave(AGENTE), ctl.db.linhas[1]
    assert conferencia_viva(linha["custody"], chave, linha["check"])["assinatura"] == SIG_VERIFICADA
    # What arrived signed by that key after it left is not accepted.
    depois = dict(linha["check"], conferido_em=chave["anteriores"][ctl.outra.impressao]["substituida_em"] + 1)
    assert conferencia_viva(linha["custody"], chave, depois)["assinatura"] == SIG_CHAVE_DIVERGENTE
    sem_hora = dict(linha["check"], conferido_em=None)
    assert conferencia_viva(linha["custody"], chave, sem_hora)["assinatura"] == SIG_CHAVE_DIVERGENTE
