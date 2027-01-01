# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_recusar_chave_na_tela.py
# DESCRIPTION: [F-506] Refusal of the new signing key of an agent: on the custody
#              screen, through HTTP, and by --refuse-agent-key. The refused key is
#              kept with who and when, never waits again, cannot be approved later,
#              and the captures signed by it stay marked.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================
import re
import sqlite3
import urllib.parse as urlparse
from contextlib import closing

import pytest

from src.controllers import troca_de_chave as tela
from src.core import autenticacao as aut
from src.core.chaves_agentes import ChavesDosAgentes, ErroDeChave
from src.core.custody import GENESIS, SIG_CHAVE_DIVERGENTE, build_record, conferencia_viva
from tests.test_aprovar_chave_na_tela import AGENTE, _abre, cena  # noqa: F401
from tests.test_login_perfis_e_certificados import _login, _pedido, painel  # noqa: F401


def _recusa(cena, cookie, impressao, conferi="1", cab=None):  # noqa: F811
    return _pedido(cena, "POST", tela.ROTA, urlparse.urlencode(
        {"acao": "recusar", "agent_uuid": AGENTE, "impressao": impressao, "conferi": conferi}),
        cab=dict({"Cookie": cookie}, **(cab or {})))[0]


def _registro(chave, anterior=GENESIS, n=9):
    return build_record({"v": n}, AGENTE, "2.1.0", anterior, signer=chave.assina,
                        key_fingerprint=chave.impressao, key_event="existing")


def test_administrador_recusa_pela_tela(cena):  # noqa: F811
    ctl, cookie = cena.controller, _login(cena, "chefe")
    corpo = _abre(cena, cookie)
    quadro = corpo[corpo.index("id='troca-de-chave'"):]
    assert "name='acao' value='recusar'" in quadro and "Recusar a chave nova" in quadro
    r = _recusa(cena, cookie, ctl.outra.impressao)
    assert r.status == 303 and r.getheader("Location") == "/custodia/%s?troca=recusada" % AGENTE
    chave = ctl.chaves.chave(AGENTE)
    assert chave["impressao"] == ctl.uma.impressao and not chave["pendente_impressao"]
    recusa = chave["recusadas"][ctl.outra.impressao]
    assert recusa["recusada_por"] == "chefe" and recusa["recusada_em"] > 0
    corpo = _abre(cena, cookie, "?troca=recusada")
    assert "Troca de chave recusada" in corpo and "id='troca-de-chave'" not in corpo
    assert "Chave recusada: %s" % ctl.outra.impressao in corpo
    linha = re.search(r"<tr class='item'><td><a href='/agent/%s\?capture=11'>.*?</tr>" % AGENTE,
                      corpo).group(0)
    assert "Assinada com uma chave recusada em" in linha and "#ff4d4d" in linha


def test_chave_recusada_nao_volta_a_esperar_nem_pode_ser_aprovada(cena):  # noqa: F811
    ctl = cena.controller
    ctl.chaves.recusar_pendente(AGENTE, "chefe", ctl.outra.impressao)
    registro = _registro(ctl.outra)
    assert ctl.chaves.primeiro_uso(AGENTE, ctl.outra.pem, registro) == "recusada"
    chave = ctl.chaves.chave(AGENTE)
    assert not chave["pendente_impressao"]
    assert conferencia_viva(registro, chave)["assinatura"] == SIG_CHAVE_DIVERGENTE
    with pytest.raises(ErroDeChave):
        ctl.chaves.aprovar_pendente(AGENTE, "chefe")
    # Another new key still waits, and can be approved.
    assert ctl.chaves.primeiro_uso(AGENTE, ctl.terceira.pem, _registro(ctl.terceira)) == "pendente"
    assert ctl.chaves.aprovar_pendente(AGENTE, "chefe") == ctl.terceira.impressao


def test_so_recusa_a_chave_que_estava_na_tela(cena):  # noqa: F811
    ctl, cookie = cena.controller, _login(cena, "chefe")
    for impressao, conferi, resultado in ((ctl.terceira.impressao, "1", "mudou-recusa"),
                                          ("", "1", "mudou-recusa"),
                                          (ctl.outra.impressao, "", "marcar-recusa")):
        r = _recusa(cena, cookie, impressao, conferi)
        assert r.getheader("Location").endswith("?troca=" + resultado)
        assert ctl.chaves.chave(AGENTE)["pendente_impressao"] == ctl.outra.impressao
    assert _recusa(cena, cookie, ctl.outra.impressao, cab={"Sec-Fetch-Site": "cross-site"}).status == 403
    assert ctl.chaves.chave(AGENTE)["pendente_impressao"] == ctl.outra.impressao
    with pytest.raises(ErroDeChave):
        ctl.chaves.recusar_pendente(AGENTE, "x", ctl.terceira.impressao)


@pytest.mark.parametrize("perfil", [aut.AUDITOR, aut.ANALISTA])
def test_quem_nao_e_administrador_nao_recusa(cena, perfil):  # noqa: F811
    ctl = cena.controller
    nome = "leitor" if perfil == aut.AUDITOR else "ana"
    if nome == "ana":
        ctl.autenticacao.criar_local("ana", "senha-de-teste-123", perfil)
    cookie = _login(cena, nome)
    assert "Recusar a chave nova" not in _abre(cena, cookie)
    assert _recusa(cena, cookie, ctl.outra.impressao).status == 403
    assert ctl.chaves.chave(AGENTE)["pendente_impressao"] == ctl.outra.impressao


def test_recusa_sem_pendente_e_erro(tmp_path):
    chaves = ChavesDosAgentes(str(tmp_path / "c.db"))
    with pytest.raises(ErroDeChave):
        chaves.recusar_pendente(AGENTE, "x")


def test_recusa_fica_no_registro_de_acessos(cena):  # noqa: F811
    ctl, cookie = cena.controller, _login(cena, "chefe")
    vistos = []
    original = ctl.acessos.registrar

    def registrar(*args, **kwargs):
        vistos.append(args[3])
        return original(*args, **kwargs)
    ctl.acessos.registrar = registrar
    _recusa(cena, cookie, ctl.outra.impressao)
    assert "troca de chave do agente recusada" in vistos


def test_linha_de_comando_recusa(tmp_path, monkeypatch, capsys, cena):  # noqa: F811
    import main
    ctl = cena.controller
    destino = str(tmp_path / "c.db")
    monkeypatch.setattr("src.core.sqldb.destino_da_config", lambda _s: destino)
    args = main.argparse.Namespace(register_agent_key=None, approve_agent_key=None,
                                   refuse_agent_key=AGENTE, list_agent_keys=False, force=False)
    assert main.executar_chaves_dos_agentes(args, {}) == 0
    assert "Troca recusada para %s: %s" % (AGENTE, ctl.outra.impressao) in capsys.readouterr().out
    assert main.executar_chaves_dos_agentes(args, {}) == 2
    with closing(sqlite3.connect(destino)) as conn:
        assert conn.execute("SELECT recusada_por FROM agent_signing_keys_refused").fetchall() == \
            [("linha de comando",)]


def test_copia_para_o_postgresql_leva_as_recusas():
    from tools import copiar_sqlite_para_postgres as copia
    assert ("agent_signing_keys_refused", "id") in copia.TABELAS
    assert "agent_signing_keys_refused" in copia.COM_SEQUENCIA
