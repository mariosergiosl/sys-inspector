# -*- coding: utf-8 -*-
# ==============================================================================
# FILE: tests/test_certificado_nome_longo.py
# DESCRIPTION: Em 2026-12-04 o servidor nao subiu na esteira do GitHub: o nome
#              da maquina tinha 65 caracteres e o CN do certificado autoassinado
#              aceita no maximo 64. O CN passa a ser cortado; o nome inteiro
#              continua no SAN, que e o que o cliente confere.
#
# AUTHOR: Mario Luz (Sys-Inspector Project)
# ==============================================================================

from cryptography import x509
from cryptography.x509.oid import NameOID

NOME = "runner-" + "a" * 50 + ".cloudapp.net"


def test_certificado_com_nome_de_65_caracteres(tmp_path):
    from src.core import tls
    assert len(NOME) > 64
    cert, chave = str(tmp_path / "c.pem"), str(tmp_path / "k.pem")
    tls.ensure_self_signed_cert(cert, chave, common_name=NOME)
    lido = x509.load_pem_x509_certificate(open(cert, "rb").read())
    cn = lido.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
    assert cn == NOME[:64]
    san = lido.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert NOME in san.get_values_for_type(x509.DNSName)


def test_ca_com_nome_de_65_caracteres(tmp_path):
    from src.core import mtls
    assert mtls.garantir_ca(str(tmp_path / "ca.pem"), str(tmp_path / "ca.key"), nome=NOME)
