# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_custodia_assinatura_e_carimbo.py
# DESCRIPTION: Custodia com valor probatorio externo (2026-12-08): o servidor
#              confere a assinatura rsa-pss-sha256 do registro com a chave
#              publica cadastrada do agente, recusa chave divergente sem
#              aprovacao, e pede (opcional) carimbo de tempo RFC 3161 numa
#              fila propria, conferivel sem rede contra o ca_cert.
#
#              A TSA dos testes e o proprio "openssl ts -reply", com uma AC e
#              um certificado de TSA criados na pasta temporaria do teste.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import base64
import os
import shutil
import subprocess
import time
import urllib.error

import pytest
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from src.core import carimbo_tempo as ct
from src.core import custody
from src.core.chaves_agentes import ChavesDosAgentes, ErroDeChave, impressao_do_pem
from src.core.crypto import sign_bytes
from src.core.database import DatabaseManager

OPENSSL = shutil.which("openssl")
precisa_openssl = pytest.mark.skipif(not OPENSSL or os.name == "nt",
                                     reason="openssl ts do Linux")


def _par():
    chave = rsa.generate_private_key(public_exponent=65537, key_size=2048,
                                     backend=default_backend())
    pem = chave.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo).decode("ascii")
    return chave, pem


def _registro(chave, pem, payload=None):
    return custody.build_record(payload or {"x": 1}, "ag-1", "2.0.0",
                                signer=lambda d: sign_bytes(d, chave),
                                key_fingerprint=impressao_do_pem(pem), key_event="existing")


@pytest.fixture
def par():
    return _par()


@pytest.fixture
def chaves(tmp_path):
    return ChavesDosAgentes(str(tmp_path / "srv.db"))


# ------------------------------------------------------------------------------
# Assinatura do agente
# ------------------------------------------------------------------------------
def test_assinatura_valida(par, chaves):
    chave, pem = par
    reg = _registro(chave, pem)
    assert chaves.primeiro_uso("ag-1", pem, reg["agent_key_fingerprint"]) == "registrada"
    r = custody.conferir_assinatura(reg, chaves.chave("ag-1"))
    assert r["signature_status"] == custody.SIG_VERIFICADA
    assert r["impressao_verificada"] == impressao_do_pem(pem)


def test_registro_adulterado_e_invalido(par, chaves):
    chave, pem = par
    reg = _registro(chave, pem)
    chaves.cadastrar("ag-1", pem, "teste")
    reg["hostname"] = "outro-host"
    r = custody.conferir_assinatura(reg, chaves.chave("ag-1"))
    assert r["signature_status"] == custody.SIG_INVALIDA
    check = custody.conferir_na_ingestao(reg, None, None, assinatura=r)
    assert any("assinatura" in p for p in check["problemas"])


def test_chave_divergente_nunca_substitui(par, chaves):
    chave, pem = par
    chaves.cadastrar("ag-1", pem, "teste")
    chave2, pem2 = _par()
    reg2 = _registro(chave2, pem2)
    assert chaves.primeiro_uso("ag-1", pem2, reg2["agent_key_fingerprint"]) == "pendente"
    guardada = chaves.chave("ag-1")
    assert guardada["impressao"] == impressao_do_pem(pem)
    assert guardada["pendente_impressao"] == impressao_do_pem(pem2)
    r = custody.conferir_assinatura(reg2, guardada)
    assert r["signature_status"] == custody.SIG_CHAVE_DIVERGENTE
    check = custody.conferir_na_ingestao(reg2, None, None, assinatura=r)
    assert any("chave diferente da cadastrada" in p for p in check["problemas"])
    with pytest.raises(ErroDeChave):
        chaves.cadastrar("ag-1", pem2, "teste")
    # So a aprovacao do administrador troca.
    assert chaves.aprovar_pendente("ag-1", "admin") == impressao_do_pem(pem2)
    assert custody.conferir_assinatura(reg2, chaves.chave("ag-1"))["signature_status"] \
        == custody.SIG_VERIFICADA


def test_primeiro_uso_recusa_chave_que_nao_assinou(par, chaves):
    _chave, pem = par
    _c2, pem2 = _par()
    assert chaves.primeiro_uso("ag-1", pem2, impressao_do_pem(pem)) == "recusada"
    assert chaves.chave("ag-1") is None


def test_sem_chave_e_sem_assinatura(par, chaves):
    chave, pem = par
    reg = _registro(chave, pem)
    assert custody.conferir_assinatura(reg, None)["signature_status"] == custody.SIG_SEM_CHAVE
    sem = custody.build_record({"x": 1}, "ag-1", "2.0.0")
    assert custody.conferir_assinatura(sem, {"pem": pem})["signature_status"] \
        == custody.SIG_SEM_ASSINATURA


def test_carimbo_do_servidor_nao_invalida_a_assinatura(par, chaves):
    chave, pem = par
    reg = _registro(chave, pem)
    chaves.cadastrar("ag-1", pem, "teste")
    reg["timestamp_authority"] = {"status": "carimbado", "token_b64": "AAAA"}
    assert custody.conferir_assinatura(reg, chaves.chave("ag-1"))["signature_status"] \
        == custody.SIG_VERIFICADA


# ------------------------------------------------------------------------------
# Carimbo de tempo RFC 3161
# ------------------------------------------------------------------------------
def test_pedido_der_tem_versao_sha256_e_certreq():
    digest = "ab" * 32
    der, nonce = ct.montar_pedido(digest, nonce=7)
    et, ini, fim = ct._ler(der, 0)
    campos = ct._filhos(der, ini, fim)
    assert et == 0x30 and [c[0] for c in campos] == [0x02, 0x30, 0x02, 0x01]
    imp = ct._filhos(der, campos[1][1], campos[1][2])
    assert der[imp[1][1]:imp[1][2]].hex() == digest
    assert der[campos[3][1]:campos[3][2]] == b"\xff" and nonce == 7
    with pytest.raises(ct.ErroDeCarimbo):
        ct.montar_pedido("ab" * 20)


def test_url_e_configuracao():
    assert ct.url_aceita("https://tsa.exemplo/tsr")
    assert not ct.url_aceita("file:///etc/passwd") and not ct.url_aceita("ftp://x")
    cfg = ct.config_tsa({"custody": {"tsa": {"enabled": True, "url": "file:///x"}}})
    assert cfg["enabled"] is False
    padrao = ct.config_tsa({})
    assert padrao == {"enabled": False, "url": "", "ca_cert": "", "timeout": 5,
                      "verify_tls": True}


def test_redirecionamento_recusado():
    h = ct._SemRedirecionamento()

    class Req(object):
        full_url = "https://tsa/"
    with pytest.raises(urllib.error.HTTPError):
        h.redirect_request(Req(), None, 302, "x", {}, "https://outro/")


def test_tsa_fora_do_ar_vira_erro_sem_levantar(par):
    chave, pem = par
    reg = _registro(chave, pem)

    def caida(url, corpo, timeout, verify):
        raise urllib.error.URLError("connection refused")
    r = ct.obter_carimbo(reg, {"url": "https://tsa/", "timeout": 1}, enviar=caida)
    assert r["status"] == ct.ERRO and "refused" in r["erro"]
    assert ct.conferir_carimbo(dict(reg, timestamp_authority=r))["estado"] == ct.C_ERRO


def test_tsa_que_recusa(par):
    chave, pem = par
    reg = _registro(chave, pem)
    # TimeStampResp com PKIStatus 2 (rejection) e sem token.
    resposta = bytes((0x30, 0x05, 0x30, 0x03, 0x02, 0x01, 0x02))
    r = ct.obter_carimbo(reg, {"url": "https://tsa/"}, enviar=lambda *a: resposta)
    assert r["status"] == ct.RECUSADO and "PKIStatus 2" in r["erro"]


def test_sem_carimbo_e_desligado():
    assert ct.conferir_carimbo({"timestamp_authority": None})["estado"] == ct.C_DESLIGADO


@pytest.fixture
def tsa(tmp_path):
    """AC, certificado de TSA e configuracao do openssl ts -reply."""
    if not OPENSSL or os.name == "nt":
        pytest.skip("openssl ts do Linux")
    d = str(tmp_path)

    def roda(*args):
        subprocess.run([OPENSSL] + list(args), cwd=d, check=True,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    for nome in ("ca", "outra_ca"):
        roda("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", nome + ".key",
             "-out", nome + ".crt", "-subj", "/CN=" + nome, "-days", "2",
             "-addext", "basicConstraints=critical,CA:TRUE",
             "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    with open(os.path.join(d, "ext.cnf"), "w") as f:
        f.write("extendedKeyUsage=critical,timeStamping\nkeyUsage=critical,digitalSignature\n")
    roda("req", "-newkey", "rsa:2048", "-nodes", "-keyout", "tsa.key", "-out", "tsa.csr",
         "-subj", "/CN=tsa")
    roda("x509", "-req", "-in", "tsa.csr", "-CA", "ca.crt", "-CAkey", "ca.key",
         "-CAcreateserial", "-out", "tsa.crt", "-days", "2", "-extfile", "ext.cnf")
    with open(os.path.join(d, "tsa.cnf"), "w") as f:
        f.write("[ tsa ]\ndefault_tsa = t1\n[ t1 ]\ndir = %s\nserial = $dir/serial\n"
                "crypto_device = builtin\nsigner_cert = $dir/tsa.crt\ncerts = $dir/tsa.crt\n"
                "signer_key = $dir/tsa.key\nsigner_digest = sha256\n"
                "default_policy = 1.2.3.4.1\ndigests = sha256\naccuracy = secs:1\n"
                "ess_cert_id_alg = sha256\n" % d)
    with open(os.path.join(d, "serial"), "w") as f:
        f.write("01\n")

    def enviar(url, corpo, timeout, verify):
        with open(os.path.join(d, "req.tsq"), "wb") as f:
            f.write(corpo)
        roda("ts", "-reply", "-config", "tsa.cnf", "-queryfile", "req.tsq", "-out", "resp.tsr")
        with open(os.path.join(d, "resp.tsr"), "rb") as f:
            return f.read()
    return {"dir": d, "enviar": enviar, "ca": os.path.join(d, "ca.crt"),
            "outra_ca": os.path.join(d, "outra_ca.crt")}


@precisa_openssl
def test_tsa_valida_e_conferencia_offline(par, tsa):
    chave, pem = par
    reg = _registro(chave, pem)
    carimbo = ct.obter_carimbo(reg, {"url": "https://tsa/"}, enviar=tsa["enviar"])
    assert carimbo["status"] == ct.CARIMBADO, carimbo
    assert carimbo["digest_carimbado"] == ct.digest_a_carimbar(reg)
    assert carimbo["gen_time_utc"].endswith("Z") and base64.b64decode(carimbo["token_b64"])
    reg_c = dict(reg, timestamp_authority=carimbo)
    assert ct.conferir_carimbo(reg_c, tsa["ca"])["estado"] == ct.C_VALIDO
    # AC errada: a assinatura da TSA nao fecha.
    assert ct.conferir_carimbo(reg_c, tsa["outra_ca"])["estado"] == ct.C_INVALIDO
    # Sem ca_cert: o digest confere, a assinatura fica nao conferida.
    assert ct.conferir_carimbo(reg_c, "")["estado"] == ct.C_NAO_CONFERIDO
    # Registro alterado depois do carimbo: o token nao cobre mais.
    adulterado = dict(reg_c, hostname="outro")
    assert ct.conferir_carimbo(adulterado, tsa["ca"])["estado"] == ct.C_INVALIDO


@precisa_openssl
def test_tsa_com_token_de_outro_digest_e_recusada(par, tsa):
    chave, pem = par
    reg = _registro(chave, pem)
    outro = _registro(chave, pem, {"y": 2})

    def troca_pedido(url, corpo, timeout, verify):
        der, _n = ct.montar_pedido(ct.digest_a_carimbar(outro))
        return tsa["enviar"](url, der, timeout, verify)
    r = ct.obter_carimbo(reg, {"url": "https://tsa/"}, enviar=troca_pedido)
    assert r["status"] == ct.RECUSADO and "nao cobre" in r["erro"]


def test_fila_nao_trava_a_ingestao(tmp_path, par):
    chave, pem = par
    db = DatabaseManager(db_path=str(tmp_path / "srv.db"), max_snapshots=0)
    reg = _registro(chave, pem)
    sid = db.insert_snapshot({"x": 1}, agent_uuid="ag-1", custody=reg)
    db.set_custody_check(sid, {"conteudo": "ok", "carimbo": {"estado": ct.C_PENDENTE}})

    def lenta(url, corpo, timeout, verify):
        time.sleep(1.5)
        raise urllib.error.URLError("timeout")
    fila = ct.FilaDeCarimbos(db, {"url": "https://tsa/", "timeout": 1, "ca_cert": ""},
                             enviar=lenta)
    inicio = time.time()
    assert fila.pedir(sid)
    assert time.time() - inicio < 0.2
    fila.fila.join()
    registro, check = db.get_custody_of(sid)
    assert registro["timestamp_authority"]["status"] == ct.ERRO
    assert check["carimbo"]["estado"] == ct.C_ERRO and check["conteudo"] == "ok"
    assert fila.contadores["falha"] == 1
    # A captura continua la, com digest e assinatura intactos.
    chaves = ChavesDosAgentes(str(tmp_path / "srv.db"))
    chaves.cadastrar("ag-1", pem, "teste")
    assert custody.conferir_assinatura(registro, chaves.chave("ag-1"))["signature_status"] \
        == custody.SIG_VERIFICADA


# ------------------------------------------------------------------------------
# Esquema e copia SQLite -> PostgreSQL
# ------------------------------------------------------------------------------
def test_tabela_entra_na_copia_para_postgresql(tmp_path):
    import importlib.util
    raiz = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
    spec = importlib.util.spec_from_file_location(
        "copia", os.path.join(raiz, "tools", "copiar_sqlite_para_postgres.py"))
    copia = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(copia)
    assert ("agent_signing_keys", "agent_uuid") in copia.TABELAS
    assert "agent_signing_keys" in copia.CHAVE_DE_TEXTO
    destino = str(tmp_path / "novo.db")
    copia.criar_esquema(destino, str(tmp_path))
    from src.core import sqldb
    conn = sqldb.conectar(destino)
    try:
        assert "agent_signing_keys" in sqldb.tabelas(conn)
    finally:
        conn.close()


# ------------------------------------------------------------------------------
# Aba Coleta e Custodia, tela de custodia, certidao e CASE/UCO
# ------------------------------------------------------------------------------
def _linha(data, ident):
    from src.core.standards import avaliar_coleta
    return next(l for l in avaliar_coleta(data) if l["id"] == ident)


def test_aba_coleta_assinatura_e_carimbo(par):
    from src.core import standards as st
    chave, pem = par
    reg = _registro(chave, pem)

    def data(check):
        return {"custody_capture": {"record": reg, "check": check}}
    assert _linha(data({"signature_status": custody.SIG_VERIFICADA}), "assinatura")["estado"] \
        == st.ATENDIDO
    for ruim in (custody.SIG_INVALIDA, custody.SIG_CHAVE_DIVERGENTE):
        assert _linha(data({"signature_status": ruim}), "assinatura")["estado"] == st.PROBLEMA
    assert _linha(data({"signature_status": custody.SIG_SEM_CHAVE}), "assinatura")["estado"] \
        == st.NAO_MEDIDO
    # TSA desligada (ambiente isolado) nunca e problema.
    assert _linha(data({}), "carimbo")["estado"] == st.NAO_MEDIDO
    assert _linha(data({"carimbo": {"estado": ct.C_DESLIGADO}}), "carimbo")["estado"] \
        == st.NAO_MEDIDO
    assert _linha(data({"carimbo": {"estado": ct.C_VALIDO, "detalhe": "x"}}), "carimbo")[
        "estado"] == st.ATENDIDO
    assert _linha(data({"carimbo": {"estado": ct.C_ERRO, "detalhe": "x"}}), "carimbo")[
        "estado"] == st.ATENCAO
    assert _linha(data({"carimbo": {"estado": ct.C_INVALIDO, "detalhe": "x"}}), "carimbo")[
        "estado"] == st.PROBLEMA


def test_resumo_da_tela_de_custodia(par):
    from src.controllers.server_controller import (_resumo_valor_probatorio, _selo_assinatura,
                                                   _selo_carimbo)
    _chave, pem = par
    vivas = {1: {"assinatura": custody.SIG_VERIFICADA, "carimbo": "desligado"},
             2: {"assinatura": custody.SIG_CHAVE_DIVERGENTE, "carimbo": "desligado"}}
    texto = _resumo_valor_probatorio({"impressao": "sha256:abc", "origem": "tofu",
                                      "registrada_em": 1.0, "pendente_impressao": "sha256:def"},
                                     vivas, {"enabled": False})
    assert "sha256:abc" in texto and "sha256:def" in texto and "--approve-agent-key" in texto
    assert "1 de 2" in texto or "1 of 2" in texto
    assert "#ff4d4d" in _selo_assinatura(custody.SIG_CHAVE_DIVERGENTE)
    assert "#6bcB77" in _selo_assinatura(custody.SIG_VERIFICADA)
    assert "#a0a0a0" in _selo_carimbo("desligado") and "#ff4d4d" in _selo_carimbo("invalido")


def _texto(rel):
    return repr([(x.titulo, x.colunas, x.linhas) for x in rel.secoes])


class _Fontes(object):
    versao = "2.0.0"

    def __init__(self, db):
        self.db = db


def test_certidao_e_case_uco_com_assinatura(tmp_path, par):
    from src.reports import catalogo
    chave, pem = par
    caminho = str(tmp_path / "srv.db")
    db = DatabaseManager(db_path=caminho, max_snapshots=0)
    db.update_agent_status("ag-1", "ONLINE", hostname="h1", hostnames=["h1"], capture_every=300)
    boa = _registro(chave, pem)
    db.insert_snapshot({"x": 1}, agent_uuid="ag-1", custody=boa)
    ChavesDosAgentes(caminho).cadastrar("ag-1", pem, "teste")
    rel = catalogo.gerar_relatorio("custodia", _Fontes(db), {})
    texto = _texto(rel)
    assert "Assinaturas conferidas" in texto and "1 de 1" in texto
    uco = catalogo.gerar_relatorio("case_uco", _Fontes(db), {})
    facetas = [f for n in uco.anexo["@graph"] for f in n.get("uco-core:hasFacet") or []
               if f.get("@type") == "uco-observable:DigitalSignatureInfoFacet"]
    assert facetas and facetas[0]["uco-observable:signatureVerified"] is True
    # Registro adulterado depois de gravado: a certidao acusa.
    adulterado = dict(_registro(chave, pem, {"y": 2}), previous_digest=boa["digest"],
                      hostname="outro")
    db.insert_snapshot({"y": 2}, agent_uuid="ag-1", custody=adulterado)
    rel = catalogo.gerar_relatorio("custodia", _Fontes(db), {})
    texto = _texto(rel)
    assert "assinatura do agente invalida" in texto and "rompida" in texto
