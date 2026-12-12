# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_certificado_tls.py
# DESCRIPTION: Self-signed server certificate (AUD-102, 2026-11-27): the machine name and addresses in the SAN, extra
#              names
# from the configuration, key usage and server extended usage, 398-day validity and regeneration that keeps the previous
# pair. Before, the CN was a fixed "sys-inspector", validity was 825 days and the browser refused access through the VM
# IP.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

import io
import os
import socket

from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.x509.oid import ExtendedKeyUsageOID

from src.core import tls


def _ler(caminho):
    with io.open(caminho, "rb") as arq:
        return x509.load_pem_x509_certificate(arq.read(), default_backend())


def _san(cert):
    v = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    return ([str(n) for n in v.get_values_for_type(x509.DNSName)],
            [str(n) for n in v.get_values_for_type(x509.IPAddress)])


def test_nome_enderecos_e_extras_no_san(tmp_path):
    cert, chave = str(tmp_path / "c.pem"), str(tmp_path / "k.pem")
    assert tls.ensure_self_signed_cert(cert, chave, extras=["alias.lab", "10.9.8.7"],
                                       ips=["192.168.56.161", "fd00::5"])
    c = _ler(cert)
    dns, ips = _san(c)
    assert socket.gethostname() in dns and "localhost" in dns and "alias.lab" in dns
    for ip in ("127.0.0.1", "::1", "192.168.56.161", "fd00::5", "10.9.8.7"):
        assert ip in ips, ip
    cn = c.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)[0].value
    # The CN is cut at 64 characters (RFC 5280); the whole name stays in the SAN.
    assert cn == tls.nome_da_maquina()[:64] and cn != "sys-inspector"
    assert tls.nome_da_maquina() in dns


def test_uso_da_chave_e_validade(tmp_path):
    cert, chave = str(tmp_path / "c.pem"), str(tmp_path / "k.pem")
    tls.ensure_self_signed_cert(cert, chave, ips=[])
    c = _ler(cert)
    ku = c.extensions.get_extension_for_class(x509.KeyUsage).value
    assert ku.digital_signature and ku.key_encipherment and not ku.key_cert_sign
    eku = c.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    assert list(eku) == [ExtendedKeyUsageOID.SERVER_AUTH]
    dias = (c.not_valid_after - c.not_valid_before).days
    assert dias <= 398


def test_enderecos_lidos_do_kernel(tmp_path):
    fib = tmp_path / "fib_trie"
    fib.write_text("Main:\n  +-- 0.0.0.0/0 3 0 5\n     |-- 192.168.56.161\n"
                   "        /32 host LOCAL\n     |-- 127.0.0.1\n        /32 host LOCAL\n"
                   "     |-- 192.168.56.255\n        /32 link BROADCAST\n")
    inet6 = tmp_path / "if_inet6"
    inet6.write_text("00000000000000000000000000000001 01 80 10 80       lo\n"
                     "fe800000000000000a0027fffeb5e174 02 40 20 80     eth0\n"
                     "fd000000000000000000000000000005 02 40 00 80     eth0\n")
    assert tls.ips_locais(str(fib), str(inet6)) == ["192.168.56.161", "fd00::5"]


def test_regerar_guarda_o_par_anterior(tmp_path):
    cert, chave = str(tmp_path / "c.pem"), str(tmp_path / "k.pem")
    tls.ensure_self_signed_cert(cert, chave, ips=[])
    antes = io.open(cert, "rb").read()
    guardados, nomes, impressao = tls.regerar_certificado(cert, chave, ips=["10.0.0.9"])
    assert len(guardados) == 2 and all(os.path.exists(g) for g in guardados)
    assert io.open(guardados[0], "rb").read() == antes
    assert io.open(cert, "rb").read() != antes
    assert "10.0.0.9" in nomes and len(impressao) == 64


def test_nomes_extras_da_configuracao_e_comando(tmp_path, capsys):
    from src.controllers.server_controller import nomes_extras_tls
    assert nomes_extras_tls({"server": {"tls_san": ["a.lab", " ", "10.1.1.1"]}}) == \
        ["a.lab", "10.1.1.1"]
    assert nomes_extras_tls({"server": {"tls_san": "b.lab"}}) == ["b.lab"]
    assert nomes_extras_tls({}) == []
    import main
    cfg = {"server": {"ssl_cert": str(tmp_path / "c.pem"), "ssl_key": str(tmp_path / "k.pem"),
                      "tls_san": ["c.lab"]}}
    assert main.regerar_par_tls(cfg) == 0
    saida = capsys.readouterr().out
    assert "certificado novo" in saida and "c.lab" in saida


# ------------------------------------------------------------------------------
# AUD-104 (2026-11-30): regeneration edges. Validity 1 minute over the cap, copy of the pair overwritten by two
# regenerations within the same second, server without a pair when generation failed, and a message with the wrong key.
# ------------------------------------------------------------------------------
def test_vida_total_nao_passa_de_398_dias(tmp_path):
    cert, chave = str(tmp_path / "c.pem"), str(tmp_path / "k.pem")
    tls.ensure_self_signed_cert(cert, chave, ips=[])
    c = _ler(cert)
    assert (c.not_valid_after - c.not_valid_before).total_seconds() <= 398 * 86400


def test_duas_regeracoes_no_mesmo_segundo_guardam_as_duas_copias(tmp_path, monkeypatch):
    # Fixes only the suffix format: the cryptography library on Python 3.6 uses time.strftime with other formats when
    # building the certificate.
    real = tls.time.strftime
    monkeypatch.setattr(tls.time, "strftime",
                        lambda f, *a: "20261130-120000" if f == "%Y%m%d-%H%M%S" else real(f, *a))
    cert, chave = str(tmp_path / "c.pem"), str(tmp_path / "k.pem")
    tls.ensure_self_signed_cert(cert, chave, ips=[])
    primeiro = io.open(cert, "rb").read()
    g1, _, _ = tls.regerar_certificado(cert, chave, ips=[])
    segundo = io.open(cert, "rb").read()
    g2, _, _ = tls.regerar_certificado(cert, chave, ips=[])
    assert set(g1).isdisjoint(g2)
    assert io.open(g1[0], "rb").read() == primeiro
    assert io.open(g2[0], "rb").read() == segundo


def test_falha_na_geracao_devolve_o_par_anterior(tmp_path, monkeypatch):
    cert, chave = str(tmp_path / "c.pem"), str(tmp_path / "k.pem")
    tls.ensure_self_signed_cert(cert, chave, ips=[])
    antes = (io.open(cert, "rb").read(), io.open(chave, "rb").read())

    def falha(c, k, **_kw):
        io.open(k, "wb").write(b"metade")  # half written
        raise ValueError("tls_san invalido")
    monkeypatch.setattr(tls, "ensure_self_signed_cert", falha)
    try:
        tls.regerar_certificado(cert, chave, ips=[])
        assert False, "a falha precisa subir"
    except ValueError:
        pass
    assert (io.open(cert, "rb").read(), io.open(chave, "rb").read()) == antes
    assert sorted(os.listdir(str(tmp_path))) == ["c.pem", "k.pem"]


def test_mensagem_cita_a_chave_do_agente():
    import inspect
    import main
    fonte = inspect.getsource(main.regerar_par_tls)
    assert "daemon.verify_tls" in fonte and "network.verify_tls" not in fonte
