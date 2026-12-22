# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
"""
F-488: init-agent creates the signing key of the agent and enrolls the public
one on the server, before the first capture and with proof of possession.
"""

import base64
import http.client
import io
import json
import logging
import os
import threading
from http.server import HTTPServer

import pytest

from src.core import provisionamento as pv
from src.core.chaves_agentes import (ChavesDosAgentes, ORIGEM_PROVISIONAMENTO,
                                     impressao_do_pem, pedido_de_cadastro)

UUID = "11111111-2222-3333-4444-555555555555"


@pytest.fixture
def agente(tmp_path):
    """Configuration of an agent whose state folder does not exist yet."""
    return {"storage": {"type": "sqlite", "sqlite_path": str(tmp_path / "estado" / "agent.db")},
            "security": {"public_key_path": str(tmp_path / "public_key.pem")}}


@pytest.fixture
def chaves(tmp_path):
    return ChavesDosAgentes(str(tmp_path / "server.db"))


def test_identidade_criada_uma_vez_e_usada_pela_captura(agente, tmp_path):
    uuid, pem, impressao, _a = pv.identidade_do_agente(agente)
    assert pv.identidade_do_agente(agente)[:3] == (uuid, pem, impressao)
    privada = tmp_path / "estado" / "agent_private_key.pem"
    if os.name == "posix":
        assert os.stat(str(privada)).st_mode & 0o077 == 0
    from src.core.custody import build_for_capture
    from src.core.database import DatabaseManager
    db = DatabaseManager(agente["storage"]["sqlite_path"])
    assert db.agent_id == uuid
    primeiro = build_for_capture(db, agente, {"a": 1})
    segundo = build_for_capture(db, agente, {"a": 2})
    assert primeiro["agent_key_fingerprint"] == impressao == segundo["agent_key_fingerprint"]
    # The first capture says the key was created; the others do not repeat it.
    assert primeiro["agent_key_event"] == "created" != segundo["agent_key_event"]


def test_cadastro_com_prova_de_posse(agente, chaves):
    uuid, pem, impressao, assinatura = pv.identidade_do_agente(agente)
    assert chaves.do_provisionamento(uuid, pem, assinatura) == "registrada"
    guardada = chaves.chave(uuid)
    assert guardada["impressao"] == impressao and guardada["origem"] == ORIGEM_PROVISIONAMENTO
    assert chaves.do_provisionamento(uuid, pem, assinatura) == "igual"


def test_recusa_sem_prova(agente, chaves):
    uuid, pem, _i, assinatura = pv.identidade_do_agente(agente)
    trocada = base64.b64encode(b"x" * 384).decode("ascii")
    for args in ((UUID, pem, assinatura),        # signed for another agent
                 (uuid, pem, trocada), (uuid, pem, ""), (uuid, pem, None), (uuid, pem, 5),
                 (uuid, "nada", assinatura), (uuid, None, assinatura), (uuid, 7, assinatura),
                 (uuid, pem + u"\u00e7", assinatura)):
        assert chaves.do_provisionamento(*args) == "recusada", args
    assert chaves.listar() == []


def test_outra_chave_fica_pendente_e_nao_substitui(agente, chaves, tmp_path):
    uuid, pem, impressao, assinatura = pv.identidade_do_agente(agente)
    chaves.do_provisionamento(uuid, pem, assinatura)
    from src.core import crypto
    nova = str(tmp_path / "nova.pem")
    crypto.ensure_agent_identity(nova, nova + ".pub")
    pem2 = io.open(nova + ".pub", encoding="ascii").read()
    ass2 = base64.b64encode(crypto.sign_bytes(
        pedido_de_cadastro(uuid, impressao_do_pem(pem2)),
        crypto.load_private_key(nova))).decode("ascii")
    assert chaves.do_provisionamento(uuid, pem2, ass2) == "pendente"
    assert chaves.chave(uuid)["impressao"] == impressao
    assert chaves.chave(uuid)["pendente_impressao"] == impressao_do_pem(pem2)


@pytest.mark.parametrize("estado,trecho", [
    ("registrada", "cadastrada no servidor"), ("igual", "cadastrada no servidor"),
    ("pendente", "--approve-agent-key"), ("recusada", "primeira captura"),
    (OSError("HTTP Error 404: Not Found"), "primeira captura")])
def test_mensagem_de_cada_resultado(agente, estado, trecho):
    linhas = []

    def enviar(*_a):
        if isinstance(estado, Exception):
            raise estado
        return estado
    passos = pv.Passos(linhas.append)
    pv._cadastrar_chave(passos, agente, "srv", 443, "t", "/ca", True, enviar)
    assert trecho in "\n".join(linhas) and not passos.falhou


def test_servidor_fora_do_ar_nao_envia_e_nao_reprova(agente):
    linhas, enviados = [], []
    passos = pv.Passos(linhas.append)
    pv._cadastrar_chave(passos, agente, "srv", 443, "t", "/ca", False,
                        lambda *a: enviados.append(a))
    assert enviados == [] and not passos.falhou and "sha256:" in "\n".join(linhas)


def test_pasta_de_estado_sem_gravacao_nao_reprova(agente, tmp_path):
    (tmp_path / "estado").write_text(u"a file where the folder should be")
    linhas = []
    passos = pv.Passos(linhas.append)
    pv._cadastrar_chave(passos, agente, "srv", 443, "t", "/ca", True, lambda *a: "registrada")
    assert not passos.falhou and "nao criada agora" in "\n".join(linhas)


def test_rota_do_servidor(agente, chaves):
    from src.controllers import server_controller as srv
    uuid, pem, _i, assinatura = pv.identidade_do_agente(agente)

    class _Ctl(object):
        auth_enabled = False
        auth_hash = auth_user = ""
        logger = logging.getLogger("teste")
        ingest_token = "tok"
        config = {"server": {}}
    _Ctl.chaves = chaves
    httpd = HTTPServer(("127.0.0.1", 0), srv.ServerHTTPHandler)
    httpd.controller = _Ctl()
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    bom = {"agent_uuid": uuid, "public_key_pem": pem, "signature": assinatura}

    def pede(corpo, token="tok"):
        c = http.client.HTTPConnection("127.0.0.1", httpd.server_address[1], timeout=10)
        c.request("POST", pv.PATH_AGENT_KEY, body=json.dumps(corpo),
                  headers={"Authorization": "Bearer " + token,
                           "Content-Type": "application/json"})
        r = c.getresponse()
        return r.status, json.loads(r.read().decode("utf-8"))["status"]
    try:
        assert pede(bom, "outro")[0] == 401
        assert pede(dict(bom, agent_uuid="<b>"))[1] == "bad_agent_id"
        assert pede(dict(bom, signature="")) == (400, "recusada")
        _Ctl.config = {"server": {"allowed_agents": [UUID]}}
        assert pede(bom)[0] == 403
        assert chaves.listar() == []
        _Ctl.config = {"server": {}}
        assert pede(bom) == (200, "registrada")
        assert pede(bom) == (200, "igual")
    finally:
        httpd.shutdown()
        httpd.server_close()

