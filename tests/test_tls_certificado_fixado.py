# -*- coding: utf-8 -*-
"""O agente aceita o certificado fixado do servidor como ancora (CA:FALSE).

Em 2026-12-09 o agente da .174 (Leap 15.3, OpenSSL 1.1.1d, Python 3.6) recusava
o certificado autoassinado do servidor com CERTIFICATE_VERIFY_FAILED e nunca
entregava capturas; o mesmo arquivo passava nos hosts com Python 3.13, que liga
VERIFY_X509_PARTIAL_CHAIN sozinho.
"""

import ssl

from src.core import tls
from src.core.tls import PARTIAL_CHAIN, ensure_self_signed_cert


def _par(tmp_path):
    """Certificado autoassinado como o servidor gera."""
    cert = tmp_path / "c.pem"
    chave = tmp_path / "k.pem"
    ensure_self_signed_cert(str(cert), str(chave), common_name="srv.lab")
    return str(cert)


def test_constante_e_a_do_openssl():
    """0x80000 e X509_V_FLAG_PARTIAL_CHAIN; o nome so existe no ssl a partir do 3.10."""
    assert PARTIAL_CHAIN == 0x80000


def test_outbox_liga_partial_chain_com_ca_fixado(tmp_path):
    """A entrega confia no certificado fixado mesmo sem CA:TRUE."""
    from src.core.outbox import Outbox
    ob = Outbox.__new__(Outbox)
    ob.verify_tls = True
    ob.ca_cert = _par(tmp_path)
    ob.client_cert = ""
    ctx = ob._ssl_context()
    assert ctx.verify_flags & PARTIAL_CHAIN
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname


def test_provisionamento_liga_partial_chain(tmp_path):
    """O provisionamento usa o mesmo certificado fixado."""
    from src.core.provisionamento import contexto_tls
    ctx = contexto_tls(_par(tmp_path))
    assert ctx.verify_flags & PARTIAL_CHAIN


def test_sem_ca_fixado_nao_relaxa_a_cadeia():
    """Sem ca_cert, vale a cadeia completa do sistema."""
    ctx = tls.confia_no_fixado(ssl.create_default_context())
    assert ctx.verify_flags & PARTIAL_CHAIN
    from src.core.outbox import Outbox
    ob = Outbox.__new__(Outbox)
    ob.verify_tls = True
    ob.ca_cert = None
    ob.client_cert = ""
    ctx = ob._ssl_context()
    padrao = ssl.create_default_context()
    assert (ctx.verify_flags & PARTIAL_CHAIN) == (padrao.verify_flags & PARTIAL_CHAIN)
