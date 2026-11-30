# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_certificado_tls.py
# DESCRIPTION: Certificado autoassinado do servidor (AUD-102, 2026-11-27): o
#              nome e os enderecos da maquina no SAN, nomes extras pela
#              configuracao, uso da chave e uso estendido de servidor, validade
#              de 398 dias e a regeneracao que guarda o par anterior. Antes, o
#              CN era fixo "sys-inspector", a validade era de 825 dias e o
#              navegador recusava o acesso pelo IP da VM.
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
    assert cn == tls.nome_da_maquina() and cn != "sys-inspector"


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
