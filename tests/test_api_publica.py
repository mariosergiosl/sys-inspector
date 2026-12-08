# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_api_publica.py
# DESCRIPTION: API publica de leitura (/api/pub/v1, rodada H, 2026-12-04): token
#              criado em /conta e guardado so como SHA-256; Bearer aceito so na
#              API e a sessao do navegador recusada nela; perfil do usuario no
#              momento do uso; token revogado, vencido ou de conta desativada
#              recusado; so GET; leitura de captura no registro de acessos.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import json
import re
import sqlite3
import time

import pytest

from src.core import autenticacao as aut
from tests.test_login_perfis_e_certificados import SENHA, _login, _nucleo, _pedido
from tests.test_login_perfis_e_certificados import painel  # noqa: F401  (fixture)

ACHADOS = [{"fingerprint": "f1", "title": "Shell reverso", "severity": "High",
            "source": "ebpf", "category": "rede", "target": "bash", "evidence": {"x": 1}},
           {"fingerprint": "f2", "title": "Porta aberta", "severity": "Info",
            "source": "net", "category": "rede", "target": "22"}]


class _Banco(object):
    """Banco de mentira com uma captura do agente 'agente-a'."""

    def get_fleet_status(self):
        return [{"uuid": "agente-a", "hostname": "lab", "ip_address": "10.0.0.1",
                 "last_capture": 1000.0, "alert_score": 7, "is_alert": 1,
                 "findings": {"High": 1}}]

    def get_history(self, desde, ate, agent_filter=None, limit=None):
        if desde <= 1000.0 <= ate and agent_filter in (None, "agente-a"):
            return [{"id": 5, "timestamp": 1000.0, "agent_uuid": "agente-a",
                     "capture_type": "full", "alert_score": 7, "is_alert": 1}]
        return []

    def get_capture_meta(self, snap_id):
        if snap_id != 5:
            return None
        return {"id": 5, "timestamp": 1000.0, "agent_uuid": "agente-a", "capture_type": "full",
                "alert_score": 7, "is_alert": 1, "digest": "d", "previous_digest": "p",
                "findings_summary": {"High": 1}, "purged_at": None}

    def get_snapshot_details(self, snap_id):
        return {"cifrado": True} if snap_id == 5 else None


@pytest.fixture
def api(painel):  # noqa: F811
    painel.controller.db = _Banco()
    painel.controller.decrypt = lambda bruto: {"findings": ACHADOS} if bruto else None
    return painel


def _token(httpd, nome="chefe"):
    cookie = _login(httpd, nome)
    r, corpo = _pedido(httpd, "POST", "/conta", "acao=api_criar&nome=script&dias=30",
                       cab={"Cookie": cookie})
    assert r.status == 200
    m = re.search(r"<code style='user-select:all'>(si_[A-Za-z0-9_-]+)</code>", corpo)
    assert m, corpo[:400]
    return m.group(1), cookie


def _get(httpd, caminho, token=None, cab=None):
    cabecalhos = dict(cab or {})
    if token:
        cabecalhos["Authorization"] = "Bearer " + token
    r, corpo = _pedido(httpd, "GET", caminho, cab=cabecalhos)
    return r, (json.loads(corpo) if corpo.strip().startswith("{") else corpo)


def test_token_guardado_so_como_hash(tmp_path):
    autz, _ = _nucleo(tmp_path)
    uid = autz.criar_local("ana", SENHA, aut.ANALISTA)
    valor = autz.criar_token_api(uid, "script")
    assert valor.startswith("si_") and len(valor) > 40
    banco = open(str(tmp_path / "srv.db"), "rb").read()
    assert valor.encode() not in banco
    assert autz.principal_do_token(valor)["perfil"] == aut.ANALISTA
    with pytest.raises(ValueError):
        autz.criar_token_api(uid, "")
    with pytest.raises(ValueError):
        autz.criar_token_api(uid, "x", dias=aut.TOKEN_API_DIAS_MAXIMO + 1)


def test_token_segue_o_perfil_atual_e_cai_com_conta_desativada(tmp_path):
    autz, _ = _nucleo(tmp_path)
    uid = autz.criar_local("ana", SENHA, aut.ANALISTA)
    autz.criar_local("chefe", SENHA, aut.ADMIN)
    valor = autz.criar_token_api(uid, "script")
    autz.alterar_perfil(uid, aut.AUDITOR, "chefe")
    assert autz.principal_do_token(valor)["perfil"] == aut.AUDITOR
    autz.desativar(uid, True, "chefe")
    assert autz.principal_do_token(valor) is None


def test_token_vencido_e_revogado(tmp_path):
    autz, _ = _nucleo(tmp_path)
    uid = autz.criar_local("ana", SENHA, aut.ANALISTA)
    valor = autz.criar_token_api(uid, "script", dias=1)
    assert autz.principal_do_token(valor, agora=time.time() + 2 * 86400) is None
    outro = autz.criar_local("bia", SENHA, aut.ANALISTA)
    tid = autz.tokens_api(uid)[0]["id"]
    assert autz.revogar_token_api(tid, outro, "bia") is False
    assert autz.revogar_token_api(tid, uid, "ana") is True
    assert autz.principal_do_token(valor) is None
    assert autz.principal_do_token("si_inexistente") is None
    assert autz.principal_do_token("sem-prefixo") is None


def test_api_de_ponta_a_ponta(api):
    token, cookie = _token(api)
    r, dados = _get(api, "/api/pub/v1", token)
    assert r.status == 200 and dados["version"] == "1"
    assert r.getheader("Cache-Control").startswith("no-store")
    r, dados = _get(api, "/api/pub/v1/hosts", token)
    assert r.status == 200 and dados["hosts"][0]["uuid"] == "agente-a"
    r, dados = _get(api, "/api/pub/v1/captures?since=0&until=2000", token)
    assert r.status == 200 and [c["id"] for c in dados["captures"]] == [5]
    r, dados = _get(api, "/api/pub/v1/captures/5", token)
    assert r.status == 200 and len(dados["findings"]) == 2
    assert "evidence" not in dados["findings"][0]
    r, dados = _get(api, "/api/pub/v1/findings?min_severity=High", token)
    assert r.status == 200
    assert [f["fingerprint"] for f in dados["hosts"][0]["findings"]] == ["f1"]
    r, dados = _get(api, "/api/pub/v1/captures/9", token)
    assert r.status == 404
    r, dados = _get(api, "/api/pub/v1/captures?agent=../x", token)
    assert r.status == 400
    r, dados = _get(api, "/api/pub/v1/findings?min_severity=Grave", token)
    assert r.status == 400
    # A leitura do conteudo entrou no registro de acessos, com o usuario.
    linhas = api.controller.acessos.recentes(limite=50)
    assert any(l.get("acao") == "leu os achados pela API" and l.get("usuario") == "chefe"
               and l.get("capture_id") == 5 for l in linhas), linhas[:5]


def test_api_recusa_sem_token_e_com_sessao_do_navegador(api):
    token, cookie = _token(api)
    r, dados = _get(api, "/api/pub/v1/hosts")
    assert r.status == 401 and r.getheader("WWW-Authenticate", "").startswith("Bearer")
    r, dados = _get(api, "/api/pub/v1/hosts", cab={"Cookie": cookie})
    assert r.status == 401
    r, dados = _get(api, "/api/pub/v1/hosts", "si_falso")
    assert r.status == 401
    # O token nao abre as telas.
    r, _ = _get(api, "/conta", token)
    assert r.status == 303 and r.getheader("Location").startswith("/login")


def test_api_so_leitura(api):
    token, _ = _token(api)
    r, corpo = _pedido(api, "POST", "/api/pub/v1/hosts", "",
                       cab={"Authorization": "Bearer " + token})
    assert r.status in (404, 405)
    assert "agente-a" not in corpo


def test_api_revogada_pela_tela(api):
    token, cookie = _token(api)
    tid = api.controller.autenticacao.tokens_api(
        api.controller.autenticacao.usuario_pelo_nome("chefe")["id"])[0]["id"]
    r, _ = _pedido(api, "POST", "/conta", "acao=api_revogar&id=%d" % tid, cab={"Cookie": cookie})
    assert r.status == 303 and "api_revogado" in r.getheader("Location")
    r, _ = _get(api, "/api/pub/v1/hosts", token)
    assert r.status == 401


def test_auditor_le_a_api(api):
    token, _ = _token(api, "leitor")
    r, dados = _get(api, "/api/pub/v1/hosts", token)
    assert r.status == 200


def test_token_nao_fica_no_banco_em_claro(api, tmp_path):
    token, _ = _token(api)
    conn = sqlite3.connect(str(tmp_path / "srv.db"))
    hashes = [r[0] for r in conn.execute("SELECT hash FROM painel_tokens_api")]
    conn.close()
    assert token not in hashes and len(hashes[0]) == 64
