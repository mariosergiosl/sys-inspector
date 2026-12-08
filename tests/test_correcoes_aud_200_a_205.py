# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_correcoes_aud_200_a_205.py
# DESCRIPTION: Correcoes da auditoria dos commits a5ec3e2..c26c4f3
#              (2026-12-08): nonce do carimbo RFC 3161 (AUD-200), gerenciador
#              de pacotes fora do diretorio do sistema no bit setid (AUD-201),
#              prova de posse da chave no primeiro uso (AUD-202), RSA abaixo de
#              2048 bits (AUD-203), leitura limitada e sem travar no
#              utilitario renomeado (AUD-204) e as robustezes do AUD-205.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import os
import stat
import threading

import pytest
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from src.core import carimbo_tempo as ct
from src.core import custody
from src.core.chaves_agentes import ChavesDosAgentes, ErroDeChave, impressao_do_pem
from src.core.crypto import sign_bytes
from src.detections import bit_setid
from src.detections import utilitario_renomeado as ur
from tests.test_custodia_assinatura_e_carimbo import _par, _registro, precisa_openssl
from tests.test_custodia_assinatura_e_carimbo import par, tsa  # noqa: F401  (fixtures)


# ------------------------------------------------------------------------------
# AUD-200: nonce
# ------------------------------------------------------------------------------
@precisa_openssl
def test_aud200_token_com_o_nonce_do_pedido_e_aceito(par, tsa):  # noqa: F811
    chave, pem = par
    reg = _registro(chave, pem)
    r = ct.obter_carimbo(reg, {"url": "https://tsa/"}, enviar=tsa["enviar"])
    assert r["status"] == ct.CARIMBADO, r
    import base64
    assert ct.ler_tstinfo(base64.b64decode(r["token_b64"]))["nonce"] == int(r["nonce"])


@precisa_openssl
def test_aud200_token_com_outro_nonce_e_recusado(par, tsa):  # noqa: F811
    chave, pem = par
    reg = _registro(chave, pem)

    def repete_com_outro_nonce(url, corpo, timeout, verify):
        # Mesmo digest, outro nonce: a resposta e de outro pedido.
        der, _n = ct.montar_pedido(ct.digest_a_carimbar(reg), nonce=12345)
        return tsa["enviar"](url, der, timeout, verify)
    r = ct.obter_carimbo(reg, {"url": "https://tsa/"}, enviar=repete_com_outro_nonce)
    assert r["status"] == ct.RECUSADO and "nonce" in r["erro"]


@precisa_openssl
def test_aud200_token_sem_nonce_e_recusado(par, tsa):  # noqa: F811
    chave, pem = par
    reg = _registro(chave, pem)

    def pedido_sem_nonce(url, corpo, timeout, verify):
        der, _n = ct.montar_pedido(ct.digest_a_carimbar(reg), nonce=1)
        # Tira o INTEGER do nonce (02 01 01) e corrige o tamanho da SEQUENCE.
        sem = der.replace(b"\x02\x01\x01\x01\x01\xff", b"\x01\x01\xff")
        sem = bytes([sem[0], sem[1] - 3]) + sem[2:]
        return tsa["enviar"](url, sem, timeout, verify)
    r = ct.obter_carimbo(reg, {"url": "https://tsa/"}, enviar=pedido_sem_nonce)
    assert r["status"] == ct.RECUSADO and "nonce" in r["erro"]


# ------------------------------------------------------------------------------
# AUD-205: TSTInfo malformado vira ErroDeCarimbo
# ------------------------------------------------------------------------------
def _token_com_tstinfo(tst):
    def tlv(t, c):
        n = len(c)
        if n < 128:
            return bytes([t, n]) + c
        b = n.to_bytes((n.bit_length() + 7) // 8, "big")
        return bytes([t, 0x80 | len(b)]) + b + c
    oid_sd = bytes([0x06, 9, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02])
    oid_tst = bytes([0x06, 11, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x10, 0x01, 0x04])
    eci = tlv(0x30, oid_tst + tlv(0xA0, tlv(0x04, tst)))
    sd = tlv(0x30, tlv(0x02, b"\x03") + tlv(0x31, b"") + eci)
    return tlv(0x30, oid_sd + tlv(0xA0, sd))


@pytest.mark.parametrize("imprint", [b"\x30\x00", b"\x30\x02\x30\x00", b"\x04\x00"])
def test_aud205_tstinfo_malformado_levanta_erro_de_carimbo(imprint):
    tst = (b"\x02\x01\x01" + b"\x06\x03\x2a\x03\x04" + imprint + b"\x02\x01\x05"
           + b"\x18\x0f20261208120000Z")
    tst = bytes([0x30, len(tst)]) + tst
    with pytest.raises(ct.ErroDeCarimbo):
        ct.ler_tstinfo(_token_com_tstinfo(tst))


def test_aud205_contadores_da_fila_com_trava(tmp_path):
    class Banco(object):
        def get_custody_of(self, snap_id):
            return None, None
    fila = ct.FilaDeCarimbos(Banco(), {"url": "https://tsa/"}, teto=1)
    # Fila nova e cheia: a thread segue presa no get() da fila anterior e nao
    # consome desta, entao todo pedido e descartado.
    import queue
    fila.fila = queue.Queue(maxsize=1)
    fila.fila.put_nowait(0)
    assert isinstance(fila._trava, type(threading.Lock()))
    threads = [threading.Thread(target=lambda: [fila.pedir(1) for _ in range(200)])
               for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert fila.contadores["descartado"] == 800


def test_aud205_token_gravado_em_0600(monkeypatch, par):  # noqa: F811
    if os.name == "nt":
        pytest.skip("modo de arquivo POSIX")
    chave, pem = par
    reg = _registro(chave, pem)
    alvo = ct.digest_a_carimbar(reg)
    modos = []
    real = ct.subprocess.run

    def roda(cmd, **kw):
        modos.append(stat.S_IMODE(os.stat(cmd[cmd.index("-in") + 1]).st_mode))
        return real(["true"], **kw)
    monkeypatch.setattr(ct.subprocess, "run", roda)
    monkeypatch.setattr(ct, "ler_tstinfo", lambda token: {
        "algoritmo": "sha256", "digest": alvo, "gen_time_utc": "x", "nonce": 1})
    ca = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "LICENSE.md")
    reg_c = dict(reg, timestamp_authority={"status": ct.CARIMBADO, "token_b64": "AAAA"})
    ct.conferir_carimbo(reg_c, ca, openssl="/bin/true")
    assert modos == [0o600]


# ------------------------------------------------------------------------------
# AUD-201: gerenciador de pacotes fora do diretorio do sistema
# ------------------------------------------------------------------------------
class _Ctx(object):
    def __init__(self, processos):
        self.processos = processos


@pytest.mark.parametrize("exe", ["/tmp/rpm", "/dev/shm/dpkg", "/home/u/zypper"])
def test_aud201_gerenciador_falso_gera_achado(exe):
    no = {"exe_path": exe, "cmd": exe, "setid_changes": [{"arquivo": "/tmp/sh", "modo": "4755"}]}
    assert len(bit_setid.detectar(_Ctx({10: no}))) == 1


def test_aud201_gerenciador_instalado_fica_de_fora():
    no = {"exe_path": "/usr/bin/rpm", "cmd": "rpm -i x.rpm",
          "setid_changes": [{"arquivo": "/usr/bin/su", "modo": "4755"}]}
    assert bit_setid.detectar(_Ctx({10: no})) == []


# ------------------------------------------------------------------------------
# AUD-202 e AUD-203: chave do agente
# ------------------------------------------------------------------------------
@pytest.fixture
def chaves(tmp_path):
    return ChavesDosAgentes(str(tmp_path / "srv.db"))


def test_aud202_sem_impressao_no_registro_e_recusada(par, chaves):  # noqa: F811
    chave, pem = par
    reg = _registro(chave, pem)
    reg.pop("agent_key_fingerprint")
    assert chaves.primeiro_uso("ag-1", pem, reg) == "recusada"
    assert chaves.primeiro_uso("ag-1", pem, None) == "recusada"
    assert chaves.chave("ag-1") is None


def test_aud202_impressao_certa_sem_posse_da_chave_e_recusada(par, chaves):  # noqa: F811
    chave, pem = par
    outra, _pem_outra = _par()
    # Registro com a impressao da chave enviada, mas assinado por outra chave.
    reg = custody.build_record({"x": 1}, "ag-1", "2.0.0",
                               signer=lambda d: sign_bytes(d, outra),
                               key_fingerprint=impressao_do_pem(pem), key_event="existing")
    assert chaves.primeiro_uso("ag-1", pem, reg) == "recusada"
    assert chaves.chave("ag-1") is None
    sem_assinatura = custody.build_record({"x": 1}, "ag-1", "2.0.0",
                                          key_fingerprint=impressao_do_pem(pem))
    assert chaves.primeiro_uso("ag-1", pem, sem_assinatura) == "recusada"
    # Pendente tambem exige posse: nao marca troca com registro forjado.
    chaves.cadastrar("ag-1", _pem_outra, "teste")
    assert chaves.primeiro_uso("ag-1", pem, reg) == "recusada"
    assert not chaves.chave("ag-1")["pendente_impressao"]


def test_aud202_corrida_que_apaga_a_linha_nao_quebra(par, chaves, monkeypatch):  # noqa: F811
    chave, pem = par
    reg = _registro(chave, pem)
    from src.core import sqldb

    def falha(*a, **k):
        erro = sqldb.ErroDeIntegridade
        raise (erro[0] if isinstance(erro, tuple) else erro)("corrida")
    monkeypatch.setattr(chaves, "_gravar", falha)
    assert chaves.primeiro_uso("ag-1", pem, reg) == "recusada"


@pytest.mark.parametrize("bits", [1024])
def test_aud203_rsa_fraca_e_recusada(bits, chaves):
    fraca = rsa.generate_private_key(public_exponent=65537, key_size=bits,
                                     backend=default_backend())
    pem = fraca.public_key().public_bytes(serialization.Encoding.PEM,
                                          serialization.PublicFormat.SubjectPublicKeyInfo)
    with pytest.raises(ErroDeChave):
        impressao_do_pem(pem)
    with pytest.raises(ErroDeChave):
        chaves.cadastrar("ag-1", pem.decode("ascii"), "teste")


def test_aud205_register_agent_key_recusa_arquivo_maior_que_16k(tmp_path, par):  # noqa: F811
    import main
    _c, pem = par
    arq = tmp_path / "grande.pem"
    arq.write_text(pem + " " * (16 * 1024))

    class Args(object):
        register_agent_key = ("ag-1", str(arq))
        approve_agent_key = None
        force = False
    cfg = {"storage": {"sqlite_path": str(tmp_path / "srv.db")}}
    assert main.executar_chaves_dos_agentes(Args(), cfg) == 2


# ------------------------------------------------------------------------------
# AUD-204: leitura do binario
# ------------------------------------------------------------------------------
def test_aud204_fifo_nao_trava(tmp_path):
    if not hasattr(os, "mkfifo"):
        pytest.skip("sem FIFO")
    fifo = str(tmp_path / "fifo")
    os.mkfifo(fifo)
    resultado = []
    t = threading.Thread(target=lambda: resultado.append(_tenta(fifo)), daemon=True)
    t.start()
    t.join(5)
    assert not t.is_alive() and resultado == ["OSError"]


def _tenta(arquivo):
    try:
        ur._sha256(arquivo)
        return "leu"
    except OSError:
        return "OSError"


def test_aud204_arquivo_acima_do_teto_nao_e_lido(tmp_path, monkeypatch):
    arq = tmp_path / "grande"
    arq.write_bytes(b"x" * 100)
    monkeypatch.setattr(ur, "MAX_BYTES", 50)
    assert _tenta(str(arq)) == "OSError"
    monkeypatch.setattr(ur, "MAX_BYTES", 100)
    import hashlib
    assert ur._sha256(str(arq)) == hashlib.sha256(b"x" * 100).hexdigest()
