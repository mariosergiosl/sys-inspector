# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# ==============================================================================
# FILE: tests/test_chave_no_tpm.py
# DESCRIPTION: [C-190] Signing key of the agent in the TPM 2.0: creation, signature,
#              change of key signed by the previous one, refusal without a TPM,
#              key taken to another machine, and the check on the server.
#
#              The TPM is replaced by programs with the names of the tpm2-tools
#              ones. The "device" is a file whose content identifies the TPM:
#              another content is another TPM, or the same one after a clear.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import base64
import copy
import io
import json
import os
import shutil
import sys
import time
from pathlib import Path

import pytest

from src.core import chave_tpm, crypto, identidade_agente as ia
from src.core.chaves_agentes import ChavesDosAgentes, ErroDeChave, impressao_do_pem
from src.core.custody import (CHAVE_TROCADA, SIG_CHAVE_DIVERGENTE, SIG_INVALIDA, SIG_VERIFICADA,
                              build_for_capture, conferencia_viva, conferir_assinatura,
                              conferir_na_ingestao, conferir_serie)

pytestmark = pytest.mark.skipif(os.name != "posix", reason="runs programs by name, as on Linux")

FERRAMENTA = '''#!%s
import os, sys
sys.path[:0] = %r
from cryptography.hazmat.backends import default_backend as b
from cryptography.hazmat.primitives import hashes, serialization as s
from cryptography.hazmat.primitives.asymmetric import ec, utils
nome, args = os.path.basename(sys.argv[0]), sys.argv[1:]
tpm = open(os.environ["TPM2TOOLS_TCTI"].split(":", 1)[1], "rb").read()
def op(letra): return args[args.index(letra) + 1]
def ler(letra): return open(op(letra), "rb").read()
def gravar(letra, dados): open(op(letra), "wb").write(dados)
def morre(texto): sys.stderr.write("ERROR: " + texto); sys.exit(1)
if b"QUEBRADO" in tpm: morre("Esys_CreatePrimary(0x921) - TPM in DA lockout mode")
if nome == "tpm2_createprimary":
    gravar("-c", tpm)
elif nome == "tpm2_create":
    assert "fixedtpm" in op("-a") and "fixedparent" in op("-a") and op("-G") == "ecc256"
    k = ec.generate_private_key(ec.SECP256R1(), b())
    gravar("-r", ler("-C") + b"|" + k.private_bytes(s.Encoding.PEM, s.PrivateFormat.PKCS8,
                                                    s.NoEncryption()))
    gravar("-u", k.public_key().public_bytes(s.Encoding.PEM, s.PublicFormat.SubjectPublicKeyInfo))
elif nome == "tpm2_load":
    dono, pem = ler("-r").split(b"|", 1)
    if dono != ler("-C"): morre("Esys_Load(0x1DF) - integrity check failed")
    gravar("-c", pem)
elif nome == "tpm2_readpublic":
    k = s.load_pem_private_key(ler("-c"), None, b())
    gravar("-o", k.public_key().public_bytes(s.Encoding.PEM, s.PublicFormat.SubjectPublicKeyInfo))
elif nome == "tpm2_sign":
    k = s.load_pem_private_key(ler("-c"), None, b())
    gravar("-o", k.sign(ler("-d"), ec.ECDSA(utils.Prehashed(hashes.SHA256()))))
'''


class _Db(object):
    def __init__(self, pasta, uuid="agente-1"):
        self.db_path = str(pasta / "agent.db")
        self.agent_id = uuid
        self.anterior = None

    def get_last_digest(self, _uuid):
        return self.anterior


class _Banco(object):
    """The only method captura_ja_encadeada uses."""

    def __init__(self, registros):
        self.registros = registros

    def get_custody_rows(self, _uuid):
        return [{"custody": r} for r in self.registros]


@pytest.fixture
def tpm(tmp_path, monkeypatch):
    pasta = tmp_path / "bin"
    pasta.mkdir()
    caminhos = [p for p in sys.path if p and os.path.isdir(p)]
    for nome in chave_tpm.FERRAMENTAS:
        arquivo = pasta / nome
        arquivo.write_text(FERRAMENTA % (sys.executable, caminhos))
        arquivo.chmod(0o755)
    dispositivo = tmp_path / "tpmrm0"
    dispositivo.write_bytes(b"tpm-A")
    monkeypatch.setattr(chave_tpm, "DISPOSITIVO", str(dispositivo))
    monkeypatch.setattr(chave_tpm, "CAMINHO_DO_SISTEMA", str(pasta))
    return dispositivo


@pytest.fixture
def host(tmp_path):
    pasta = tmp_path / "estado"
    pasta.mkdir()
    return _Db(pasta)


def _cfg(db, guarda=None):
    seg = {"public_key_path": os.path.join(os.path.dirname(db.db_path), "conf", "public_key.pem")}
    if guarda:
        seg["agent_key_store"] = guarda
    return {"security": seg}


def _captura(db, guarda=None, valor=0):
    registro = build_for_capture(db, _cfg(db, guarda), {"v": valor})
    db.anterior = registro["digest"]
    return registro


def _entrega(chaves, db, guarda, registro):
    pem, troca = ia.para_a_entrega(db, _cfg(db, guarda))
    return chaves.primeiro_uso(db.agent_id, pem, registro, troca)


def _par(db, registro):
    return ia.para_a_entrega(db, _cfg(db))[0], registro


def host_pasta(db, nome):
    """State folder of another agent, beside the one of the test."""
    pasta = Path(db.db_path).parent.parent / nome
    pasta.mkdir()
    return pasta


def _nomes(db):
    return sorted(os.listdir(os.path.dirname(db.db_path)))


@pytest.fixture
def chaves(tmp_path):
    return ChavesDosAgentes(str(tmp_path / "server.db"))


# ------------------------------------------------------------------------------
# Agent
# ------------------------------------------------------------------------------
def test_padrao_continua_em_arquivo(host, chaves):
    registro = _captura(host)
    assert registro["agent_key_store"] == "file" and "agent_key_change" not in registro
    assert registro["signature_algorithm"] == "rsa-pss-sha256"
    assert _nomes(host) == ["agent_private_key.pem", "agent_public_key.pem"]
    assert _entrega(chaves, host, None, registro) == "registrada"
    assert chaves.chave("agente-1")["guarda"] == "file"


def test_agente_novo_ja_nasce_no_tpm(host, tpm, chaves):
    um, dois = _captura(host, "tpm", 1), _captura(host, "tpm", 2)
    assert (um["agent_key_event"], dois["agent_key_event"]) == ("created", "existing")
    assert um["signature_algorithm"] == "ecdsa-p256-sha256" and um["agent_key_store"] == "tpm"
    assert "agent_private_key.pem" not in _nomes(host)
    assert _entrega(chaves, host, "tpm", um) == "registrada"
    chave = chaves.chave("agente-1")
    assert chave["guarda"] == "tpm"
    for registro in (um, dois):
        assert conferir_assinatura(registro, chave)["signature_status"] == SIG_VERIFICADA
    assert os.stat(os.path.join(os.path.dirname(host.db_path), ia.TPM_PRIVADO)).st_mode & 0o077 == 0


@pytest.mark.parametrize("estraga,trecho", [
    (lambda t: t.unlink(), "no TPM 2.0 on this host"),
    (lambda t: shutil.rmtree(str(t.parent / "bin")), "tpm2-tools"),
    (lambda t: t.write_bytes(b"QUEBRADO"), "lockout")])
def test_sem_tpm_recusa_e_nao_usa_a_chave_em_arquivo(host, tpm, estraga, trecho):
    antes = _captura(host)
    nomes = _nomes(host)
    estraga(tpm)
    with pytest.raises(ia.ErroDeIdentidade) as erro:
        ia.abrir(host, _cfg(host, "tpm"))
    assert trecho in str(erro.value)
    registro = _captura(host, "tpm")
    assert registro["signature"] is None and registro["agent_key_fingerprint"] is None
    # The key in use stays in place: turning the option off is enough to go on.
    assert _nomes(host) == nomes
    assert _captura(host)["agent_key_fingerprint"] == antes["agent_key_fingerprint"]


def test_valor_desconhecido_e_recusado(host):
    with pytest.raises(ia.ErroDeIdentidade):
        ia.guarda_pedida({"security": {"agent_key_store": "hsm"}})
    assert _captura(host, "hsm")["signature"] is None


def test_chave_levada_para_outra_maquina_nao_assina(host, tpm, tmp_path):
    _captura(host, "tpm")
    copia = tmp_path / "copia"
    shutil.copytree(os.path.dirname(host.db_path), str(copia))
    outro = _Db(copia)
    tpm.write_bytes(b"tpm-B")
    registro = _captura(outro, "tpm")
    assert registro["signature"] is None
    with pytest.raises(chave_tpm.ErroDoTPM) as erro:
        ia.abrir(outro, _cfg(outro, "tpm")).assinar(b"x")
    assert "another TPM, or TPM cleared" in str(erro.value)


def test_estado_ilegivel_nao_cria_outra_chave(host, tpm):
    _captura(host, "tpm")
    with open(os.path.join(os.path.dirname(host.db_path), ia.ARQUIVO_DE_ESTADO), "w") as arq:
        arq.write("{")
    nomes = _nomes(host)
    with pytest.raises(ia.ErroDeIdentidade):
        ia.abrir(host, _cfg(host, "tpm"))
    assert _nomes(host) == nomes


def test_init_agent_com_a_chave_no_tpm(tmp_path, tpm, chaves):
    from src.core import provisionamento as pv
    from src.core.database import DatabaseManager
    cfg = {"storage": {"sqlite_path": str(tmp_path / "e" / "agent.db")},
           "security": {"public_key_path": str(tmp_path / "p.pem"), "agent_key_store": "tpm"}}
    uuid, pem, impressao, assinatura = pv.identidade_do_agente(cfg)
    assert chaves.do_provisionamento(uuid, pem, assinatura, "tpm") == "registrada"
    assert chaves.chave(uuid)["guarda"] == "tpm"
    db = DatabaseManager(cfg["storage"]["sqlite_path"])
    registro = build_for_capture(db, cfg, {"a": 1})
    assert registro["agent_key_fingerprint"] == impressao
    assert registro["agent_key_event"] == "created" and registro["agent_uuid"] == uuid


# ------------------------------------------------------------------------------
# Change of key
# ------------------------------------------------------------------------------
def test_troca_para_o_tpm_assinada_e_a_cadeia_antiga_continua_valida(host, tpm, chaves):
    antigas = [_captura(host, None, n) for n in range(2)]
    assert _entrega(chaves, host, None, antigas[0]) == "registrada"
    nova = _captura(host, "tpm", 9)
    seguinte = _captura(host, "tpm", 10)
    assert nova["agent_key_event"] == "changed" and seguinte["agent_key_event"] == "existing"
    assert nova["agent_key_change"]["from"] == antigas[0]["agent_key_fingerprint"]
    assert "agent_key_change" not in seguinte
    # An old capture still in the queue goes along with the new public key: nothing changes.
    assert _entrega(chaves, host, "tpm", antigas[1]) == "recusada"
    antes = chaves.chave("agente-1")
    assert conferir_assinatura(antigas[1], antes, encadeada=False)["signature_status"] == \
        SIG_VERIFICADA
    assert _entrega(chaves, host, "tpm", nova) == "trocada"
    chave = chaves.chave("agente-1")
    assert chave["guarda"] == "tpm" and chave["origem"] == "troca assinada pela chave anterior"
    assert list(chave["anteriores"]) == [antigas[0]["agent_key_fingerprint"]]
    for registro in antigas + [nova, seguinte]:
        assert conferencia_viva(registro, chave, recebida=registro["captured_at"])["assinatura"] == SIG_VERIFICADA
    assert conferir_serie(antigas + [nova, seguinte]) == (True, [])
    chegada = conferir_na_ingestao(nova, {"v": 9}, antigas[1])
    assert chegada["chave"] == CHAVE_TROCADA and chegada["problemas"] == []
    # The file key is out of use, and nothing was deleted.
    nomes = _nomes(host)
    assert "agent_private_key.pem" not in nomes
    assert sum(ia.SUFIXO_TROCADA in n for n in nomes) == 2


def test_troca_aceita_mesmo_se_a_primeira_captura_nova_se_perde(host, tpm, chaves):
    _entrega(chaves, host, None, _captura(host))
    _captura(host, "tpm", 1)
    assert _entrega(chaves, host, "tpm", _captura(host, "tpm", 2)) == "trocada"


def test_troca_adulterada_ou_de_outro_agente_nao_vale(host, tpm, chaves):
    primeira = _captura(host)
    _entrega(chaves, host, None, primeira)
    nova = _captura(host, "tpm")
    pem, troca = ia.para_a_entrega(host, _cfg(host, "tpm"))
    outra = str(host.db_path) + ".outra"
    crypto.ensure_agent_identity(outra, outra + ".pub")
    de_fora = ia.Identidade("file", open(outra + ".pub").read(),
                            lambda d: crypto.sign_bytes(d, crypto.load_private_key(outra)))
    forjada = dict(troca, signature=base64.b64encode(
        de_fora.assinar(ia._bytes_da_troca(troca))).decode("ascii"))
    com_a_chave_de_fora = dict(forjada, previous_public_key=de_fora.pem)
    for ruim in (None, {}, "x", 7, dict(troca, agent_uuid="agente-2"), dict(troca, at="2020"),
                 dict(troca, to="sha256:0"), dict(troca, signature=""), dict(troca, signature=5),
                 dict(troca, previous_public_key=None), forjada, com_a_chave_de_fora):
        assert chaves.primeiro_uso("agente-1", pem, nova, ruim) == "pendente", ruim
    assert chaves.chave("agente-1")["impressao"] == primeira["agent_key_fingerprint"]
    registro = copy.deepcopy(nova)
    registro["agent_key_change"]["signature"] = forjada["signature"]
    assert conferir_serie([primeira, registro])[0] is False
    # The good one still replaces, and clears what was pending.
    assert chaves.primeiro_uso("agente-1", pem, nova, troca) == "trocada"
    assert chaves.chave("agente-1")["pendente_impressao"] == ""


def test_troca_que_sai_do_tpm_depende_do_administrador(host, tpm, chaves):
    primeira = _captura(host, "tpm")
    _entrega(chaves, host, "tpm", primeira)
    # The same key saying it is in a file does not loosen the rule.
    falsa = build_for_capture(host, _cfg(host, "tpm"), {})
    falsa.pop("signature")
    falsa.pop("signature_algorithm")
    falsa["agent_key_store"] = "file"
    from src.core.custody import canonical_bytes
    falsa["signature"] = base64.b64encode(ia.abrir(host, _cfg(host, "tpm")).assinar(
        canonical_bytes(falsa))).decode("ascii")
    falsa["signature_algorithm"] = "ecdsa-p256-sha256"
    assert _entrega(chaves, host, "tpm", falsa) == "igual"
    assert chaves.chave("agente-1")["guarda"] == "tpm"
    volta = _captura(host, "file")
    assert volta["agent_key_event"] == "changed" and volta["agent_key_store"] == "file"
    assert _entrega(chaves, host, "file", volta) == "pendente"
    chave = chaves.chave("agente-1")
    assert chave["pendente_assinada"] and chave["impressao"] == primeira["agent_key_fingerprint"]
    chaves.aprovar_pendente("agente-1", "admin")
    chave = chaves.chave("agente-1")
    assert conferencia_viva(volta, chave)["assinatura"] == SIG_VERIFICADA
    assert conferencia_viva(primeira, chave, recebida=primeira["captured_at"])["assinatura"] == SIG_VERIFICADA


def test_chave_substituida_nao_volta_nem_assina_captura_nova(host, tpm, chaves, tmp_path):
    from src.controllers.server_controller import captura_ja_encadeada
    primeira = _captura(host)
    roubada = tmp_path / "roubada"
    shutil.copytree(os.path.dirname(host.db_path), str(roubada))
    _entrega(chaves, host, None, primeira)
    ladrao = _Db(roubada)
    ladrao.anterior = primeira["digest"]
    nova = _captura(host, "tpm")
    assert _entrega(chaves, host, "tpm", nova) == "trocada"
    chave = chaves.chave("agente-1")
    # Signed with the copied old key and dated before the change.
    falsa = _captura(ladrao, None, 666)
    assert _entrega(chaves, ladrao, None, falsa) == "recusada"
    banco = _Banco([primeira, nova])
    chegada = conferir_assinatura(
        falsa, chave, encadeada=captura_ja_encadeada(banco, "agente-1", falsa, chave))
    assert chegada["signature_status"] == SIG_CHAVE_DIVERGENTE
    assert conferencia_viva(falsa, chave, chegada)["assinatura"] == SIG_CHAVE_DIVERGENTE
    with pytest.raises(ErroDeChave):
        chaves.cadastrar("agente-1", ia.para_a_entrega(ladrao, _cfg(ladrao))[0], "admin", True)
    # A loss of before the change, declared late: the stored series points to it.
    assert captura_ja_encadeada(banco, "agente-1", primeira, chave) is True
    assert conferir_assinatura(primeira, chave, encadeada=True)["signature_status"] == \
        SIG_VERIFICADA


def test_sem_conferencia_guardada_vale_a_data_da_troca(host, tpm, chaves):
    primeira = _captura(host)
    _entrega(chaves, host, None, primeira)
    _entrega(chaves, host, "tpm", _captura(host, "tpm"))
    chave = chaves.chave("agente-1")
    troca = chave["anteriores"][primeira["agent_key_fingerprint"]]["substituida_em"]
    # [F-692] FAILS on 6a05f87: the date was the one the host declares. Without the reception
    # time of the server (a declared loss, for example), an old key vouches for nothing.
    assert conferencia_viva(primeira, chave, recebida=troca - 1)["assinatura"] == SIG_VERIFICADA
    assert conferencia_viva(primeira, chave, recebida=troca + 1)["assinatura"] == SIG_CHAVE_DIVERGENTE
    assert conferencia_viva(primeira, chave)["assinatura"] == SIG_CHAVE_DIVERGENTE


def test_chave_declarada_criada_tem_de_ser_uma_cadastrada():
    """[F-693] FAILS on 6a05f87: saying "created" was enough for another key to enter the series."""
    from src.core.custody import GENESIS, compute_digest
    serie, anterior = [], GENESIS
    for n, fp in enumerate(("a", "b")):
        r = {"previous_digest": anterior, "agent_key_fingerprint": fp, "agent_key_event": "created", "n": n}
        r["digest"] = anterior = compute_digest(r)
        serie.append(r)
    assert conferir_serie(serie, {"impressao": "b", "anteriores": {"a": {}}}) == (True, [])
    ok, problemas = conferir_serie(serie, {"impressao": "a", "anteriores": {}})
    assert ok is False and "agent key changed" in problemas[0]


def test_nova_chave_depois_de_limpar_o_tpm(host, tpm, chaves):
    primeira = _captura(host, "tpm")
    _entrega(chaves, host, "tpm", primeira)
    tpm.write_bytes(b"tpm-A limpo")
    assert _captura(host, "tpm")["signature"] is None
    nova = ia.nova_chave(host, _cfg(host, "tpm"))
    assert nova.guarda == "tpm" and nova.troca is None
    registro = _captura(host, "tpm")
    assert registro["agent_key_event"] == "created" and registro["signature"]
    assert _entrega(chaves, host, "tpm", registro) == "pendente"
    assert not chaves.chave("agente-1")["pendente_assinada"]


@pytest.mark.parametrize("guarda", ["file", "tpm"])
def test_nova_chave_assinada_pela_atual(host, tpm, chaves, guarda):
    primeira = _captura(host, guarda)
    _entrega(chaves, host, guarda, primeira)
    nova = ia.nova_chave(host, _cfg(host, guarda))
    assert nova.troca["from"] == primeira["agent_key_fingerprint"] != nova.impressao
    registro = _captura(host, guarda)
    assert registro["agent_key_event"] == "changed" and registro["signature"]
    assert _entrega(chaves, host, guarda, registro) == \
        {"file": "trocada", "tpm": "pendente"}[guarda]
    assert conferir_serie([primeira, registro])[0] is True


def test_chave_do_tpm_aprovada_nao_autoriza_troca_antes_da_proxima_captura(host, tpm, chaves):
    _entrega(chaves, host, "tpm", _captura(host, "tpm"))
    ia.nova_chave(host, _cfg(host, "tpm"))
    assert _entrega(chaves, host, "tpm", _captura(host, "tpm")) == "pendente"
    chaves.aprovar_pendente("agente-1", "admin")
    assert chaves.chave("agente-1")["guarda"] == "tpm"
    assert _entrega(chaves, host, "file", _captura(host, "file")) == "pendente"


def test_nova_chave_sem_tpm_nao_mexe_na_atual(host, tpm):
    primeira = _captura(host)
    tpm.unlink()
    with pytest.raises(ia.ErroDeIdentidade):
        ia.nova_chave(host, _cfg(host, "tpm"))
    assert _captura(host)["agent_key_fingerprint"] == primeira["agent_key_fingerprint"]


# ------------------------------------------------------------------------------
# Server
# ------------------------------------------------------------------------------
def test_algoritmo_do_registro_tem_de_ser_o_da_chave(host, tpm, chaves):
    registro = _captura(host, "tpm")
    _entrega(chaves, host, "tpm", registro)
    chave = chaves.chave("agente-1")
    for algoritmo in ("rsa-pss-sha256", None, "", "none", 5):
        trocado = dict(registro, signature_algorithm=algoritmo)
        assert conferir_assinatura(trocado, chave)["signature_status"] == SIG_INVALIDA
    assert conferir_assinatura(dict(registro, hostname="x"), chave)["signature_status"] == \
        SIG_INVALIDA


def test_so_a_curva_p256_e_aceita():
    from cryptography.hazmat.backends import default_backend
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    for curva, aceita in ((ec.SECP256R1(), True), (ec.SECP384R1(), False),
                          (ec.SECP256K1(), False)):
        pem = ec.generate_private_key(curva, default_backend()).public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        if aceita:
            assert impressao_do_pem(pem).startswith("sha256:")
        else:
            with pytest.raises(ErroDeChave):
                impressao_do_pem(pem)


def test_banco_de_versao_anterior_ganha_as_colunas(tmp_path, host):
    import sqlite3
    pem = ia.abrir(host, _cfg(host)).pem
    destino = str(tmp_path / "velho.db")
    conn = sqlite3.connect(destino)
    conn.execute("CREATE TABLE agent_signing_keys (agent_uuid TEXT PRIMARY KEY, public_key_pem "
                 "TEXT NOT NULL, impressao TEXT NOT NULL, origem TEXT NOT NULL, registrada_em "
                 "REAL NOT NULL, registrada_por TEXT NOT NULL DEFAULT '', pendente_pem TEXT NOT "
                 "NULL DEFAULT '', pendente_impressao TEXT NOT NULL DEFAULT '', "
                 "pendente_desde REAL)")
    conn.execute("INSERT INTO agent_signing_keys (agent_uuid, public_key_pem, impressao, origem, "
                 "registrada_em) VALUES ('agente-1', ?, ?, 'tofu', ?)",
                 (pem, impressao_do_pem(pem), time.time()))
    conn.commit()
    conn.close()
    chaves = ChavesDosAgentes(destino)
    chave = ChavesDosAgentes(destino).chave("agente-1")
    assert chave["guarda"] == "" and chave["anteriores"] == {}
    registro = _captura(host)
    assert _entrega(chaves, host, None, registro) == "igual"
    assert chaves.chave("agente-1")["guarda"] == "file"


def test_tela_e_relatorio_dizem_onde_a_chave_fica(host, tpm, chaves):
    from src.controllers.server_controller import _resumo_valor_probatorio
    from src.controllers.troca_de_chave import quadro
    from src.exporters.html_report import render_custodia_da_captura
    primeira = _captura(host)
    _entrega(chaves, host, None, primeira)
    nova = _captura(host, "tpm")
    _entrega(chaves, host, "tpm", nova)
    texto = _resumo_valor_probatorio(chaves.chave("agente-1"), {}, {})
    assert "TPM 2.0 do host" in texto and primeira["agent_key_fingerprint"] in texto
    bloco = render_custodia_da_captura({"record": nova, "check": {"conteudo": "ok"}})
    assert "TPM 2.0 do host" in bloco and "TROCADA" in bloco
    assert primeira["agent_key_fingerprint"] in bloco
    ia.nova_chave(host, _cfg(host, "tpm"))
    _entrega(chaves, host, "tpm", _captura(host, "tpm"))
    chave = chaves.chave("agente-1")
    assert chave["pendente_impressao"] in _resumo_valor_probatorio(chave, {}, {})
    aviso = quadro("agente-1", chave, None, str)
    assert "pode pedir assinaturas ao TPM" in aviso and aviso.count("TPM 2.0 do host") == 2


# ------------------------------------------------------------------------------
# Start of the agent
# ------------------------------------------------------------------------------
class _Args(object):
    new_agent_key = False


def test_partida_do_agente(host, tpm, capsys):
    import main
    assert main.conferir_chave_do_agente(_Args(), _cfg(host), host) is None
    assert _nomes(host) == []
    assert main.conferir_chave_do_agente(_Args(), _cfg(host, "tpm"), host) is None
    # The check at the start does not consume the event of the first capture.
    assert _captura(host, "tpm")["agent_key_event"] == "created"
    tpm.unlink()
    assert main.conferir_chave_do_agente(_Args(), _cfg(host, "tpm"), host) == 78
    assert "no TPM 2.0 on this host" in capsys.readouterr().out


def test_comando_de_chave_nova(host, tpm, capsys):
    import main
    _captura(host)
    pedido = _Args()
    pedido.new_agent_key = True
    assert main.conferir_chave_do_agente(pedido, _cfg(host, "tpm"), host) == 0
    saida = capsys.readouterr().out
    assert "signed by the previous key" in saida and "--approve-agent-key" not in saida
    assert _captura(host, "tpm")["agent_key_event"] == "changed"
    # From a key in the TPM the server waits for the approval, and the command says so.
    assert main.conferir_chave_do_agente(pedido, _cfg(host, "tpm"), host) == 0
    saida = capsys.readouterr().out
    assert "signed by the previous key" in saida and "--approve-agent-key agente-1" in saida


def test_tpm_que_nao_responde(host, tpm, monkeypatch):
    (tpm.parent / "bin" / "tpm2_createprimary").write_text(
        "#!%s\nimport time\ntime.sleep(20)\n" % sys.executable)
    monkeypatch.setattr(chave_tpm, "PRAZO", 1)
    with pytest.raises(ia.ErroDeIdentidade) as erro:
        ia.abrir(host, _cfg(host, "tpm"))
    assert "did not answer in 1 s" in str(erro.value)


# ------------------------------------------------------------------------------
# Audit of 2026-12-23
# ------------------------------------------------------------------------------
def test_init_agent_diz_ao_servidor_onde_a_chave_fica(tmp_path, tpm):
    """[AUD-285]"""
    from src.core import provisionamento as pv
    cfg = {"storage": {"sqlite_path": str(tmp_path / "e" / "agent.db")},
           "security": {"public_key_path": str(tmp_path / "p.pem"), "agent_key_store": "tpm"}}
    enviados = []

    class _Passos(object):
        feito = aviso = staticmethod(lambda _texto: None)

    def abrir(req, _ctx):
        enviados.append(json.loads(req.data.decode("utf-8")))
        return io.BytesIO(b'{"status": "registrada"}')
    antigo, pv.contexto_tls = pv.contexto_tls, lambda _ca: None
    try:
        pv._cadastrar_chave(_Passos, cfg, "s.test", 443, "t", None, True,
                            lambda *a: pv.enviar_chave_do_agente(*a, abrir=abrir))
    finally:
        pv.contexto_tls = antigo
    assert [e.get("agent_key_store") for e in enviados] == ["tpm"]


@pytest.mark.parametrize("como", ["init-agent sem dizer o lugar", "cadastro manual"])
def test_chave_do_tpm_sem_lugar_informado_nao_autoriza_troca(host, tpm, chaves, como):
    """[AUD-285] FAILS on 48f4349: the change to a file key was accepted by itself."""
    import base64
    from src.core.chaves_agentes import pedido_de_cadastro
    no_tpm = ia.abrir(host, _cfg(host, "tpm"))
    if como == "cadastro manual":
        chaves.cadastrar("agente-1", no_tpm.pem, "linha de comando")
    else:
        prova = no_tpm.assinar(pedido_de_cadastro("agente-1", no_tpm.impressao))
        assert chaves.do_provisionamento("agente-1", no_tpm.pem,
                                         base64.b64encode(prova).decode("ascii")) == "registrada"
    assert _entrega(chaves, host, "file", _captura(host, "file")) == "pendente"
    assert chaves.chave("agente-1")["impressao"] == no_tpm.impressao


def test_lugar_da_chave_pendente_chega_depois(host, tpm, chaves):
    """[AUD-285] FAILS on 48f4349: the place of a waiting key stayed empty after the approval."""
    chaves.primeiro_uso("agente-1", *_par(host, _captura(host)))
    fora = _Db(host_pasta(host, "outro"))
    registro = _captura(fora, "tpm")
    pem = ia.para_a_entrega(fora, _cfg(fora, "tpm"))[0]
    chaves._receber("agente-1", pem, registro["agent_key_fingerprint"], "tofu")
    antes = chaves.chave("agente-1")
    assert antes["pendente_guarda"] == ""
    assert chaves.primeiro_uso("agente-1", pem, registro) == "pendente"
    chaves._receber("agente-1", pem, registro["agent_key_fingerprint"], "tofu", "file")
    depois = chaves.chave("agente-1")
    assert depois["pendente_guarda"] == "tpm" and depois["pendente_desde"] == antes["pendente_desde"]
    chaves.aprovar_pendente("agente-1", "admin")
    assert chaves.chave("agente-1")["guarda"] == "tpm"


def test_chave_em_arquivo_perdida_e_anunciada_na_primeira_captura(host, tpm):
    """[AUD-286] FAILS on 48f4349: the start of the agent consumed the event."""
    _captura(host, "tpm")
    _captura(host, "file")
    _captura(host, "file")
    os.remove(os.path.join(os.path.dirname(host.db_path), "agent_private_key.pem"))
    ia.abrir(host, _cfg(host, "file"))
    ia.abrir(host, _cfg(host, "file"))
    assert [_captura(host, "file")["agent_key_event"] for _ in range(2)] == ["created", "existing"]


def test_duas_aprovacoes_ao_mesmo_tempo(host, chaves, tmp_path):
    """[AUD-287] FAILS on 48f4349: the second one wrote over who approved and when."""
    chaves.primeiro_uso("agente-1", *_par(host, _captura(host)))
    fora = _Db(host_pasta(host, "outro"))
    chaves.primeiro_uso("agente-1", *_par(fora, _captura(fora)))
    lenta = ChavesDosAgentes(chaves.destino)
    ler = lenta.chave

    def le_e_perde_a_vez(uuid):
        lido = ler(uuid)
        if lido["pendente_impressao"]:
            chaves.aprovar_pendente(uuid, "primeira")
        return lido
    lenta.chave = le_e_perde_a_vez
    with pytest.raises(ErroDeChave):
        lenta.aprovar_pendente("agente-1", "segunda")
    chave = chaves.chave("agente-1")
    assert chave["registrada_por"] == "primeira" and len(chave["anteriores"]) == 1
